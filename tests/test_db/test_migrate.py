"""Test scripts/migrate.py trên Postgres thật, với thư mục migration giả."""

from __future__ import annotations

import psycopg
import pytest


def _write(directory, files: dict[str, str]):
    for name, body in files.items():
        (directory / name).write_text(body, encoding="utf-8")


def _tables(url) -> set[str]:
    with psycopg.connect(url) as c:
        rows = c.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'").fetchall()
    return {r[0] for r in rows}


def _recorded(url) -> list[str]:
    with psycopg.connect(url) as c:
        return [r[0] for r in c.execute("SELECT filename FROM schema_migrations ORDER BY version").fetchall()]


@pytest.fixture
def mig_dir(tmp_path):
    _write(
        tmp_path,
        {
            "0002_b.sql": "CREATE TABLE b (y int);",
            "0001_a.sql": "CREATE TABLE a (x int);",
            "README.md": "không phải migration",
            "01_short.sql": "CREATE TABLE should_not_run (z int);",
        },
    )
    return tmp_path


def test_applies_numbered_files_in_order_and_records_them(create_db, migrate_mod, mig_dir):
    url = create_db()

    applied = migrate_mod.migrate(url, mig_dir)

    assert applied == ["0001_a.sql", "0002_b.sql"]
    assert {"a", "b", "schema_migrations"} <= _tables(url)
    assert "should_not_run" not in _tables(url)
    assert _recorded(url) == ["0001_a.sql", "0002_b.sql"]


def test_second_run_applies_nothing(create_db, migrate_mod, mig_dir):
    url = create_db()
    migrate_mod.migrate(url, mig_dir)

    assert migrate_mod.migrate(url, mig_dir) == []


def test_new_file_is_applied_on_next_run(create_db, migrate_mod, mig_dir):
    url = create_db()
    migrate_mod.migrate(url, mig_dir)
    _write(mig_dir, {"0003_c.sql": "CREATE TABLE c (z int);"})

    assert migrate_mod.migrate(url, mig_dir) == ["0003_c.sql"]


def test_edited_applied_file_raises_checksum_mismatch(create_db, migrate_mod, mig_dir):
    url = create_db()
    migrate_mod.migrate(url, mig_dir)
    _write(mig_dir, {"0001_a.sql": "CREATE TABLE a (x int, extra text);"})

    with pytest.raises(migrate_mod.ChecksumMismatchError, match="0001_a.sql"):
        migrate_mod.migrate(url, mig_dir)


def test_failing_file_leaves_no_partial_state(create_db, migrate_mod, mig_dir):
    url = create_db()
    _write(mig_dir, {"0003_bad.sql": "CREATE TABLE half_done (z int);\nSELECT 1/0;"})

    with pytest.raises(psycopg.Error):
        migrate_mod.migrate(url, mig_dir)

    assert "half_done" not in _tables(url)
    assert _recorded(url) == ["0001_a.sql", "0002_b.sql"]


def test_status_lists_applied_and_pending(create_db, migrate_mod, mig_dir):
    url = create_db()
    migrate_mod.migrate(url, mig_dir)
    _write(mig_dir, {"0003_c.sql": "CREATE TABLE c (z int);"})

    assert migrate_mod.status(url, mig_dir) == [
        ("0001_a.sql", True),
        ("0002_b.sql", True),
        ("0003_c.sql", False),
    ]


def test_crlf_checkout_keeps_same_checksum(create_db, migrate_mod, mig_dir):
    """Review #82 mục 8: DB đã migrate từ Linux / CI không được báo lệch khi chạy trên Windows (CRLF)."""
    url = create_db()
    migrate_mod.migrate(url, mig_dir)
    for path in mig_dir.glob("*.sql"):
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))

    assert migrate_mod.migrate(url, mig_dir) == []


def test_duplicate_version_is_reported_before_running(create_db, migrate_mod, mig_dir):
    """Review #82 mục 9: hai nhánh cùng thêm 0003 thì báo rõ tên hai file, không chạy gì."""
    url = create_db()
    _write(mig_dir, {"0003_from_a.sql": "CREATE TABLE c1 (z int);", "0003_from_b.sql": "CREATE TABLE c2 (z int);"})

    with pytest.raises(migrate_mod.DuplicateVersionError, match="0003_from_a.sql và 0003_from_b.sql"):
        migrate_mod.migrate(url, mig_dir)
    assert "c1" not in _tables(url) and "c2" not in _tables(url)


def test_repo_migrations_use_lf():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "db" / "migrations"
    assert all(b"\r\n" not in p.read_bytes() for p in root.glob("*.sql"))


def test_effort_migration_preserves_legacy_runs(create_db, migrate_mod, tmp_path):
    from tests.test_db.fixtures import insert_run, make_run

    for path in migrate_mod.DEFAULT_DIR.glob("*.sql"):
        if path.name < "0006":
            (tmp_path / path.name).write_bytes(path.read_bytes())
    url = create_db()
    migrate_mod.migrate(url, tmp_path)
    legacy = make_run()
    del legacy["effort"]
    legacy["temperature"] = 0
    with psycopg.connect(url) as conn:
        insert_run(conn, legacy)

    migration = migrate_mod.DEFAULT_DIR / "0006_run_effort.sql"
    (tmp_path / migration.name).write_bytes(migration.read_bytes())

    assert migrate_mod.migrate(url, tmp_path) == [migration.name]
    assert migrate_mod.migrate(url, tmp_path) == []
    with psycopg.connect(url) as conn:
        assert conn.execute("SELECT payload FROM runs WHERE run_id = %s", (legacy["run_id"],)).fetchone()[0] == legacy
        insert_run(conn, make_run("run-20261116-dev-D-02"))
