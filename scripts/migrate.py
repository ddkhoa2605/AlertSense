"""Chạy migration SQL đánh số trong db/migrations/ (C1.1).

    python scripts/migrate.py                 # chạy các file chưa chạy
    python scripts/migrate.py --status        # liệt kê file đã chạy / chưa chạy
    python scripts/migrate.py --database-url postgresql://...

Quy tắc:
- Chỉ nhận file tên `NNNN_<mô tả>.sql` (4 chữ số), chạy theo thứ tự tên.
- Mỗi file chạy trong một transaction, cùng với dòng ghi vào schema_migrations:
  file lỗi thì không để lại gì.
- File đã chạy mà nội dung đổi (sha256 khác) → ChecksumMismatchError, dừng hẳn.
  Muốn sửa schema thì viết file migration mới.
- Advisory lock để hai tiến trình không chạy migration cùng lúc.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DIR = ROOT / "db" / "migrations"
DEFAULT_URL = "postgresql://alertsense:alertsense@localhost:5432/alertsense"
FILENAME = re.compile(r"^(\d{4})_[A-Za-z0-9_-]+\.sql$")
LOCK_KEY = 0x0C11  # khoá advisory cố định cho migration của AlertSense

BOOTSTRAP = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    text PRIMARY KEY,
    filename   text NOT NULL,
    sha256     text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
)
"""


class ChecksumMismatchError(RuntimeError):
    """Một file migration đã chạy bị sửa nội dung."""


class DuplicateVersionError(RuntimeError):
    """Hai file migration cùng số thứ tự (thường do hai nhánh cùng thêm file NNNN)."""


def _files(migrations_dir: Path) -> list[tuple[str, Path]]:
    found = []
    for path in sorted(migrations_dir.iterdir()):
        m = FILENAME.match(path.name)
        if m and path.is_file():
            found.append((m.group(1), path))
    seen: dict[str, str] = {}
    for version, path in found:
        if version in seen:
            raise DuplicateVersionError(
                f"Hai migration cùng số {version}: {seen[version]} và {path.name}. "
                "Đổi số của file mới hơn (thường là file từ nhánh merge sau) rồi chạy lại."
            )
        seen[version] = path.name
    return found


def _sha256(path: Path) -> str:
    """sha256 của nội dung đã chuẩn hoá xuống dòng về LF.

    Checkout trên Windows có thể đổi LF thành CRLF; nội dung SQL không đổi nên checksum
    cũng không được đổi. Với file LF, kết quả giống hệt băm bytes gốc.
    """
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def _applied(conn: psycopg.Connection) -> dict[str, tuple[str, str]]:
    rows = conn.execute("SELECT version, filename, sha256 FROM schema_migrations").fetchall()
    return {v: (f, s) for v, f, s in rows}


def migrate(conninfo: str, migrations_dir: Path = DEFAULT_DIR) -> list[str]:
    """Chạy các migration chưa chạy; trả về tên các file vừa chạy."""
    done: list[str] = []
    with psycopg.connect(conninfo, autocommit=True) as conn:
        conn.execute("SELECT pg_advisory_lock(%s)", (LOCK_KEY,))
        try:
            conn.execute(BOOTSTRAP)
            applied = _applied(conn)
            for version, path in _files(migrations_dir):
                digest = _sha256(path)
                if version in applied:
                    filename, recorded = applied[version]
                    if recorded != digest:
                        raise ChecksumMismatchError(
                            f"{path.name}: nội dung khác bản đã chạy ({filename}). "
                            "Không sửa migration đã chạy; hãy viết file mới."
                        )
                    continue
                with conn.transaction():
                    conn.execute(path.read_text(encoding="utf-8"))
                    conn.execute(
                        "INSERT INTO schema_migrations (version, filename, sha256) VALUES (%s, %s, %s)",
                        (version, path.name, digest),
                    )
                done.append(path.name)
        finally:
            conn.execute("SELECT pg_advisory_unlock(%s)", (LOCK_KEY,))
    return done


def status(conninfo: str, migrations_dir: Path = DEFAULT_DIR) -> list[tuple[str, bool]]:
    """(tên file, đã chạy?) theo thứ tự."""
    with psycopg.connect(conninfo, autocommit=True) as conn:
        conn.execute(BOOTSTRAP)
        applied = _applied(conn)
    return [(path.name, version in applied) for version, path in _files(migrations_dir)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Chạy migration SQL của AlertSense")
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL", DEFAULT_URL))
    parser.add_argument("--dir", type=Path, default=DEFAULT_DIR)
    parser.add_argument("--status", action="store_true", help="chỉ liệt kê, không chạy")
    args = parser.parse_args(argv)

    if args.status:
        for name, done in status(args.database_url, args.dir):
            print(f"[{'x' if done else ' '}] {name}")
        return 0
    try:
        applied = migrate(args.database_url, args.dir)
    except (ChecksumMismatchError, DuplicateVersionError) as exc:
        print(f"LỖI: {exc}", file=sys.stderr)
        return 1
    print("\n".join(f"đã chạy {name}" for name in applied) or "Không có migration mới.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
