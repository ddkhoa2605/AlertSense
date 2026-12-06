"""6.9 — bảng assets / allowlist (0010), nạp bằng scripts/import_assets.py, đọc qua PostgresAssetRepository."""

from __future__ import annotations

import importlib.util
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from cryptography.fernet import Fernet

from src.agents.triage.guard import EncryptedMappingStore
from src.agents.triage.guard.service import pseudonymize_ip
from src.api.assets.repository import InMemoryAssetRepository, PostgresAssetRepository
from tests.test_db.fixtures import ROOT, rejected

ASSET_HEADER = "host,ip,asset_role,criticality,owner,zone,crown_jewel\n"
ALLOW_HEADER = "kind,entity,reason,owner,expires\n"
HOST = "HOST_0123456789AB"
SHA = "0" * 64


def _load_cli():
    spec = importlib.util.spec_from_file_location("import_assets", ROOT / "scripts" / "import_assets.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def store(monkeypatch, tmp_path) -> EncryptedMappingStore:
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("ALERTSENSE_PSEUDONYM_KEY", key)
    monkeypatch.setenv("ALERTSENSE_PSEUDONYM_MAP", str(tmp_path / "map.enc"))
    return EncryptedMappingStore(path=tmp_path / "map.enc", key=key)


@pytest.fixture
def fresh_db(create_db, migrate_mod) -> str:
    """DB riêng cho test CLI: script tự commit nên không dùng chung DB của phiên."""
    url = create_db()
    migrate_mod.migrate(url)
    return url


def _insert_asset(conn, **over):
    row = {"host": HOST, "ips": [], "asset_role": "web_server", "criticality": "HIGH", "owner": None,
           "zone": "dmz", "crown_jewel": False, "source_file_sha256": SHA, **over}  # fmt: skip
    conn.execute(
        """INSERT INTO assets (host, ips, asset_role, criticality, owner, zone, crown_jewel, source_file_sha256)
           VALUES (%(host)s, %(ips)s, %(asset_role)s, %(criticality)s, %(owner)s, %(zone)s, %(crown_jewel)s,
                   %(source_file_sha256)s)""",
        row,
    )


def _insert_allow(conn, **over):
    row = {"kind": "authorized_scanner", "entity_type": "ip", "entity": "NET_A.50.10", "reason": "Quét",
           "owner": None, "expires_at": None, "source_file_sha256": SHA, **over}  # fmt: skip
    conn.execute(
        """INSERT INTO allowlist (kind, entity_type, entity, reason, owner, expires_at, source_file_sha256)
           VALUES (%(kind)s, %(entity_type)s, %(entity)s, %(reason)s, %(owner)s, %(expires_at)s,
                   %(source_file_sha256)s)""",
        row,
    )


# ---------------------------------------------------------------- ràng buộc 0010


def test_valid_rows_accepted(conn):
    _insert_asset(conn, ips=["NET_A.10.5", "NET_0123456789AB.1.2", "203.0.113.7", "2001:db8::1"])
    _insert_allow(conn)
    _insert_allow(conn, kind="trusted_admin", entity_type="host", entity=HOST)


@pytest.mark.parametrize(
    "over",
    [
        {"host": "web-01.corp.example"},  # host gốc, chưa qua guard
        {"host": "USER_0123456789AB"},
        {"criticality": "URGENT"},
        {"zone": "  "},
        {"asset_role": ""},
        {"ips": ["192.168.10.5"]},  # IP nội bộ gốc: guard phải che
        {"ips": ["10.0.0.0/8"]},
        {"ips": ["NET_A.10"]},
        {"source_file_sha256": "abc"},
    ],
)
def test_asset_constraints(conn, over):
    rejected(conn, lambda c: _insert_asset(c, **over))


@pytest.mark.parametrize(
    "over",
    [
        {"kind": "pentest"},
        {"entity_type": "cidr"},
        {"entity_type": "ip", "entity": HOST},
        {"entity_type": "host", "entity": "NET_A.50.10"},
        {"entity": "192.168.50.10"},
        {"entity": "192.168.50.0/24"},
        {"reason": "   "},
    ],
)
def test_allowlist_constraints(conn, over):
    rejected(conn, lambda c: _insert_allow(c, **over))


def test_unique_host_and_allowlist_entry(conn):
    _insert_asset(conn)
    rejected(conn, lambda c: _insert_asset(c, criticality="LOW"))
    _insert_allow(conn)
    rejected(conn, lambda c: _insert_allow(c, reason="Khác"))


def test_audit_row_written(conn):
    _insert_asset(conn)
    _insert_allow(conn)
    rows = conn.execute(
        "SELECT entity_type, entity_id, actor_role FROM audit_log WHERE entity_type IN ('assets', 'allowlist')"
        " ORDER BY id"
    ).fetchall()
    assert rows == [("assets", HOST, "system"), ("allowlist", "authorized_scanner:ip:NET_A.50.10", "system")]


def test_app_role_can_only_read(conn):
    privs = conn.execute(
        """SELECT table_name, string_agg(privilege_type, ',' ORDER BY privilege_type)
             FROM information_schema.role_table_grants
            WHERE grantee = 'alertsense_app' AND table_name IN ('assets', 'allowlist')
            GROUP BY table_name ORDER BY table_name"""
    ).fetchall()
    assert privs == [("allowlist", "SELECT"), ("assets", "SELECT")]


# ---------------------------------------------------------------- repository


def test_repository_lookup_and_expiry(conn):
    now = datetime(2026, 11, 24, 12, tzinfo=UTC)
    _insert_asset(conn, ips=["NET_A.10.5"], crown_jewel=True)
    _insert_allow(conn, expires_at=now + timedelta(days=1))
    _insert_allow(conn, entity="NET_A.50.11", expires_at=now - timedelta(seconds=1))
    _insert_allow(conn, kind="monitoring", entity_type="ip", entity="2001:db8::1")
    repo = PostgresAssetRepository(conn)

    assert repo.asset(HOST) == {
        "host": HOST, "ips": ["NET_A.10.5"], "asset_role": "web_server", "criticality": "HIGH",
        "owner": None, "zone": "dmz", "crown_jewel": True,
    }  # fmt: skip
    assert repo.asset("HOST_FFFFFFFFFFFF") is None
    assert repo.is_allowlisted("NET_A.50.10", "authorized_scanner", now) is True
    assert repo.is_allowlisted("NET_A.50.10", "authorized_scanner", now + timedelta(days=2)) is False
    assert repo.is_allowlisted("NET_A.50.10", "trusted_admin", now) is False
    assert repo.is_allowlisted("NET_A.50.11", "authorized_scanner", now) is False  # đã hết hạn
    assert repo.is_allowlisted("2001:DB8:0::1", "monitoring", now) is True  # IPv6 so theo dạng chuẩn
    with pytest.raises(ValueError):
        repo.is_allowlisted("NET_A.50.10", "pentest", now)
    with pytest.raises(ValueError):
        repo.is_allowlisted("NET_A.50.10", "authorized_scanner", datetime(2026, 11, 24))  # thiếu múi giờ


def test_in_memory_repository_matches_postgres_semantics():
    now = datetime(2026, 11, 24, 12, tzinfo=UTC)
    repo = InMemoryAssetRepository(
        assets=[{"host": HOST, "ips": [], "asset_role": "web_server", "criticality": "HIGH", "owner": None,
                 "zone": "dmz", "crown_jewel": False}],
        allowlist=[{"kind": "authorized_scanner", "entity": "NET_A.50.10", "expires_at": now},
                   {"kind": "monitoring", "entity": "NET_A.1.1", "expires_at": None}],
    )  # fmt: skip
    assert repo.asset(HOST)["zone"] == "dmz"
    assert repo.is_allowlisted("NET_A.50.10", "authorized_scanner", now) is True
    assert repo.is_allowlisted("NET_A.50.10", "authorized_scanner", now + timedelta(microseconds=1)) is False
    assert repo.is_allowlisted("NET_A.1.1", "monitoring", now) is True


# ---------------------------------------------------------------- CLI: upsert, --replace, all-or-nothing


def _files(tmp_path, assets: str, allow: str):
    a, b = tmp_path / "assets.csv", tmp_path / "allowlist.csv"
    a.write_text(ASSET_HEADER + assets, encoding="utf-8")
    b.write_text(ALLOW_HEADER + allow, encoding="utf-8")
    return str(a), str(b)


def _counts(url):
    with psycopg.connect(url) as c:
        return (
            c.execute("SELECT count(*) FROM assets").fetchone()[0],
            c.execute("SELECT count(*) FROM allowlist").fetchone()[0],
        )


def test_cli_upsert_then_replace(fresh_db, store, tmp_path, capsys):
    cli = _load_cli()
    a, b = _files(
        tmp_path,
        "web-01,192.168.10.5,web_server,HIGH,SOC,dmz,true\ndb-01,10.1.2.3,database,CRITICAL,,internal,\n",
        "authorized_scanner,192.168.50.10,Quét tuần,SecOps,2099-01-01\n",
    )
    # dry-run: in thay đổi dự kiến, không ghi
    assert cli.main(["--assets", a, "--allowlist", b, "--database-url", fresh_db, "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "dry-run" in out and "thêm 2" in out
    assert _counts(fresh_db) == (0, 0)

    assert cli.main(["--assets", a, "--allowlist", b, "--database-url", fresh_db]) == 0
    out = capsys.readouterr().out
    assert _counts(fresh_db) == (2, 1)
    for raw in ("web-01", "db-01", "192.168", "10.1.2.3"):
        assert raw not in out

    repo_conn = psycopg.connect(fresh_db)
    repo = PostgresAssetRepository(repo_conn)
    web = repo.asset(store.pseudonymize("HOST", "web-01"))
    assert web["ips"] == [pseudonymize_ip("192.168.10.5", store)]
    assert web["crown_jewel"] is True
    scanner_ip = web["ips"][0].replace(".10.5", ".50.10")
    assert repo.is_allowlisted(scanner_ip, "authorized_scanner", datetime.now(UTC))
    repo_conn.close()

    # upsert: đổi 1 dòng, thêm 1 dòng, giữ 1 dòng; db-01 không có trong file nhưng vẫn còn
    a, b = _files(
        tmp_path,
        "web-01,192.168.10.5,web_server,LOW,SOC,dmz,true\nmail-01,,mail,MEDIUM,,internal,\n",
        "authorized_scanner,192.168.50.10,Quét tuần,SecOps,2099-01-01\n",
    )
    assert cli.main(["--assets", a, "--allowlist", b, "--database-url", fresh_db]) == 0
    out = capsys.readouterr().out
    assert "thêm 1" in out and "cập nhật 1" in out and "không đổi" in out
    assert _counts(fresh_db) == (3, 1)

    # --replace: bảng chỉ còn đúng nội dung file
    assert cli.main(["--assets", a, "--database-url", fresh_db, "--replace"]) == 0
    out = capsys.readouterr().out
    assert "xoá 3" in out and "thêm 2" in out
    assert _counts(fresh_db) == (2, 1)

    with psycopg.connect(fresh_db) as c:
        actions = c.execute(
            "SELECT action, count(*) FROM audit_log WHERE entity_type = 'assets' GROUP BY action ORDER BY action"
        ).fetchall()
        request_ids = c.execute("SELECT DISTINCT request_id FROM audit_log WHERE entity_type = 'assets'").fetchall()
    assert dict(actions) == {"INSERT": 2 + 1 + 2, "UPDATE": 1, "DELETE": 3}
    assert all(rid.startswith("import_assets:") for (rid,) in request_ids)


def test_cli_all_or_nothing_when_db_rejects(fresh_db, store, tmp_path, monkeypatch, capsys):
    """Lỗi giữa chừng (ở đây: allowlist bị DB từ chối) thì cả tài sản cũng không được ghi."""
    cli = _load_cli()
    a, b = _files(tmp_path, "web-01,,web_server,HIGH,,dmz,\n", "authorized_scanner,192.168.50.10,Quét,,\n")
    real = cli.importer.pseudonymize_allowlist

    def broken(rows, store_):
        return [r.__class__(**{**r.__dict__, "entity": "192.168.50.10"}) for r in real(rows, store_)]

    monkeypatch.setattr(cli.importer, "pseudonymize_allowlist", broken)
    assert cli.main(["--assets", a, "--allowlist", b, "--database-url", fresh_db]) == 1
    err = capsys.readouterr().err
    assert "Không ghi gì" in err and "192.168" not in err
    assert _counts(fresh_db) == (0, 0)
