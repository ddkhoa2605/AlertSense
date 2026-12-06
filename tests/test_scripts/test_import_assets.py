"""6.9 — đọc / kiểm tra CSV tài sản + allowlist và giả danh hoá (không cần Postgres)."""

from __future__ import annotations

import importlib.util
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from src.agents.triage.guard import EncryptedMappingStore, PrivacyInjectionGuard
from src.agents.triage.guard.service import pseudonymize_ip
from src.api.assets.importer import (
    ImportValidationError,
    pseudonymize_allowlist,
    pseudonymize_assets,
    read_allowlist,
    read_assets,
)

ROOT = Path(__file__).resolve().parents[2]
ASSET_HEADER = "host,ip,asset_role,criticality,owner,zone,crown_jewel\n"
ALLOW_HEADER = "kind,entity,reason,owner,expires\n"
NOW = datetime(2026, 11, 24, tzinfo=UTC)


def _load_cli():
    spec = importlib.util.spec_from_file_location("import_assets", ROOT / "scripts" / "import_assets.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def key(monkeypatch, tmp_path) -> str:
    value = Fernet.generate_key().decode()
    monkeypatch.setenv("ALERTSENSE_PSEUDONYM_KEY", value)
    monkeypatch.setenv("ALERTSENSE_PSEUDONYM_MAP", str(tmp_path / "map.enc"))
    return value


@pytest.fixture
def store(key, tmp_path) -> EncryptedMappingStore:
    return EncryptedMappingStore(path=tmp_path / "map.enc", key=key)


def write(tmp_path: Path, name: str, text: str, *, bom: bool = False) -> Path:
    path = tmp_path / name
    path.write_bytes((b"\xef\xbb\xbf" if bom else b"") + text.encode("utf-8"))
    return path


def errors_of(fn, *args) -> list[str]:
    with pytest.raises(ImportValidationError) as info:
        fn(*args)
    return info.value.errors


# ---------------------------------------------------------------- tài sản


def test_assets_valid_file_with_bom(tmp_path):
    path = write(
        tmp_path, "assets.csv",
        ASSET_HEADER
        + "web-01.corp.example,192.168.10.5;10.1.2.3,web_server,high,SOC Team,dmz,true\n"
        + "db-01,,database,CRITICAL,,internal,\n",
        bom=True,
    )  # fmt: skip
    rows = read_assets(path)
    assert [r.criticality for r in rows] == ["HIGH", "CRITICAL"]
    assert rows[0].ips == ("192.168.10.5", "10.1.2.3")
    assert rows[0].crown_jewel is True and rows[1].crown_jewel is False
    assert rows[1].ips == () and rows[1].owner is None


def test_assets_missing_column(tmp_path):
    path = write(tmp_path, "assets.csv", "host,ip,asset_role,criticality,zone\nweb-01,,web,HIGH,dmz\n")
    errors = errors_of(read_assets, path)
    assert len(errors) == 1 and "owner" in errors[0] and "crown_jewel" in errors[0]


def test_assets_errors_carry_line_numbers_and_are_all_reported(tmp_path):
    path = write(
        tmp_path, "assets.csv",
        ASSET_HEADER
        + "web-01,192.168.10.5,web_server,HIGH,SOC,dmz,false\n"          # dòng 2 hợp lệ
        + "web-02,192.168.10.6,web_server,URGENT,SOC,dmz,false\n"        # 3: criticality sai
        + "WEB-01,,web_server,LOW,SOC,dmz,false\n"                       # 4: trùng host (không phân biệt hoa thường)
        + "web-03,10.0.0.0/24,web_server,LOW,SOC,dmz,false\n"            # 5: CIDR
        + "web-04,999.1.1.1,web_server,LOW,SOC,dmz,maybe\n"              # 6: IP sai + crown_jewel sai
        + ",,web_server,LOW,SOC,,false\n",                               # 7: thiếu host, zone
    )  # fmt: skip
    errors = errors_of(read_assets, path)
    text = "\n".join(errors)
    for line in (3, 4, 5, 6, 7):
        assert f"assets.csv:{line}:" in text
    assert "assets.csv:2:" not in text
    assert "criticality" in text and "URGENT" not in text  # không lặp lại giá trị ô (lệch cột có thể là host / IP)
    assert "dòng 2" in text  # trùng host chỉ ra dòng đầu tiên
    # không in host / IP gốc
    for raw in ("web-0", "WEB-01", "192.168", "10.0.0.0", "999.1.1.1"):
        assert raw not in text


def test_assets_same_ip_on_two_hosts_rejected(tmp_path):
    path = write(
        tmp_path, "assets.csv",
        ASSET_HEADER + "a-01,192.168.1.1,web,LOW,,dmz,\nb-01,192.168.1.1,web,LOW,,dmz,\n",
    )  # fmt: skip
    errors = errors_of(read_assets, path)
    assert len(errors) == 1 and "assets.csv:3:" in errors[0]


def test_assets_token_as_input_rejected(tmp_path):
    path = write(tmp_path, "assets.csv", ASSET_HEADER + "HOST_0123456789AB,,web,LOW,,dmz,\n")
    assert "assets.csv:2:" in errors_of(read_assets, path)[0]


# ---------------------------------------------------------------- allowlist


def test_allowlist_valid(tmp_path):
    path = write(
        tmp_path, "allowlist.csv",
        ALLOW_HEADER
        + "authorized_scanner,192.168.50.10,Quét lỗ hổng hằng tuần,SecOps,2027-01-31\n"
        + "trusted_admin,jump-01.corp.example,Máy nhảy quản trị,,\n"
        + "monitoring,2001:DB8::0:1,Giám sát uptime,NOC,\n",
    )  # fmt: skip
    rows = read_allowlist(path, now=NOW)
    assert [(r.kind, r.entity_type) for r in rows] == [
        ("authorized_scanner", "ip"), ("trusted_admin", "host"), ("monitoring", "ip")
    ]  # fmt: skip
    assert rows[0].expires_at == datetime(2027, 1, 31, 23, 59, 59, 999999, tzinfo=UTC)
    assert rows[1].expires_at is None
    assert rows[2].entity == "2001:db8::1"  # IPv6 chuẩn hoá dạng rút gọn


def test_allowlist_errors(tmp_path):
    path = write(
        tmp_path, "allowlist.csv",
        ALLOW_HEADER
        + "authorized_scanner,192.168.50.0/24,Dải máy quét,SecOps,\n"     # 2: CIDR
        + "authorized_scanner,192.168.50.10,  ,SecOps,\n"                 # 3: reason trống
        + "authorized_scanner,192.168.50.11,Quét,SecOps,31/12/2026\n"     # 4: ngày sai
        + "pentest,192.168.50.12,Quét,SecOps,\n"                          # 5: kind sai
        + "authorized_scanner,192.168.50.13,Quét,SecOps,\n"               # 6 hợp lệ
        + "authorized_scanner,192.168.50.13,Lặp,SecOps,\n",               # 7: trùng dòng 6
    )  # fmt: skip
    errors = errors_of(read_allowlist, path, NOW)
    text = "\n".join(errors)
    for line in (2, 3, 4, 5, 7):
        assert f"allowlist.csv:{line}:" in text
    assert "allowlist.csv:6:" not in text
    assert "CIDR" in text and "hai octet cuối" in text  # nói rõ vì sao không nhận dải
    assert "192.168" not in text


def test_allowlist_expired_entry_is_a_warning_not_an_error(tmp_path):
    path = write(tmp_path, "allowlist.csv", ALLOW_HEADER + "monitoring,10.9.9.9,Giám sát,,2020-01-01\n")
    warnings: list[str] = []
    rows = read_allowlist(path, now=NOW, warnings=warnings)
    assert len(rows) == 1 and len(warnings) == 1 and "allowlist.csv:2:" in warnings[0]


# ---------------------------------------------------------------- giả danh hoá


def test_tokens_match_what_the_guard_produces(tmp_path, store):
    assets = write(tmp_path, "assets.csv", ASSET_HEADER + "Web-01.corp.example,192.168.10.5,web,HIGH,,dmz,\n")
    allow = write(
        tmp_path, "allowlist.csv",
        ALLOW_HEADER + "authorized_scanner,172.19.131.174,Quét,,\ntrusted_admin,jump-01,Jump,,\n"
        + "monitoring,203.0.113.7,Uptime,,\n",
    )  # fmt: skip
    [asset] = pseudonymize_assets(read_assets(assets), store)
    scanner, admin, public = pseudonymize_allowlist(read_allowlist(allow, now=NOW), store)

    guard = PrivacyInjectionGuard(store)
    alert = guard.process({"host": "web-01.corp.example", "src_ip": "172.19.131.174", "dst_ip": "192.168.10.5"}).alert
    assert asset.host == alert["host"]  # host so khớp không phân biệt hoa thường như guard
    assert asset.ips == (alert["dst_ip"],)
    assert scanner.entity == alert["src_ip"]
    assert admin.entity == store.pseudonymize("HOST", "jump-01")
    # IP công khai: guard không che, alert giữ nguyên nên allowlist cũng giữ nguyên để so khớp
    assert public.entity == pseudonymize_ip("203.0.113.7", store) == "203.0.113.7"


def test_cli_validation_error_exits_1_without_touching_db(tmp_path, key, capsys):
    cli = _load_cli()
    path = write(tmp_path, "assets.csv", ASSET_HEADER + "web-01,10.1.1.1,web,NOPE,,dmz,\n")
    code = cli.main(["--assets", str(path), "--database-url", "postgresql://nobody@127.0.0.1:1/none"])
    out = capsys.readouterr()
    assert code == 1
    assert "assets.csv:2:" in out.err and "Không ghi gì" in out.err
    assert "web-01" not in out.out + out.err and "10.1.1.1" not in out.out + out.err
    assert not (tmp_path / "map.enc").exists()  # chưa giả danh hoá gì khi file còn lỗi


def test_cli_requires_pseudonym_key(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ALERTSENSE_PSEUDONYM_KEY", raising=False)
    cli = _load_cli()
    monkeypatch.setattr(cli, "load_dotenv", lambda *a, **k: None)
    path = write(tmp_path, "assets.csv", ASSET_HEADER + "web-01,10.1.1.1,web,LOW,,dmz,\n")
    code = cli.main(["--assets", str(path), "--database-url", "postgresql://nobody@127.0.0.1:1/none"])
    assert code == 2
    assert "ALERTSENSE_PSEUDONYM_KEY" in capsys.readouterr().err


def test_cli_requires_at_least_one_file(capsys):
    cli = _load_cli()
    with pytest.raises(SystemExit):
        cli.main([])


def test_sample_files_are_valid():
    sample = ROOT / "examples" / "onboarding"
    assert read_assets(sample / "assets.sample.csv")
    assert read_allowlist(sample / "allowlist.sample.csv", now=NOW)
