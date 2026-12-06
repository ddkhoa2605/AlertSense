"""Nạp CSV tài sản + allowlist của khách hàng vào Postgres (6.9). Hướng dẫn: README mục "Onboarding".

    python scripts/import_assets.py --assets assets.csv --allowlist allowlist.csv --dry-run
    python scripts/import_assets.py --assets assets.csv --allowlist allowlist.csv
    python scripts/import_assets.py --assets assets.csv --replace     # bảng assets chỉ còn đúng nội dung file

- Kiểm tra MỌI dòng trước; còn lỗi thì in hết (file:dòng) và thoát 1, không ghi gì.
- Host / IP đổi sang token bằng cơ chế guard (cần ALERTSENSE_PSEUDONYM_KEY, cùng khoá với lúc ingest alert).
  Không lưu và không in hostname / IP gốc, chỉ in số lượng.
- Mọi thay đổi trong một transaction; `--dry-run` chạy y như thật rồi rollback để in thay đổi dự kiến.
- Chạy bằng user chủ DB (như migration). App role chỉ có quyền đọc.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import psycopg  # noqa: E402
from dotenv import load_dotenv  # noqa: E402

from src.agents.triage.guard import EncryptedMappingStore  # noqa: E402
from src.api.assets import importer  # noqa: E402
from src.api.core import db  # noqa: E402

DEFAULT_MAP = "data/private/pseudonym_map.enc"


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Nạp CSV tài sản + allowlist (UTF-8) vào Postgres")
    p.add_argument("--assets", type=Path, help="CSV: host,ip,asset_role,criticality,owner,zone,crown_jewel")
    p.add_argument("--allowlist", type=Path, help="CSV: kind,entity,reason,owner,expires")
    p.add_argument("--database-url", help="mặc định DATABASE_URL (user chủ DB, không phải app role)")
    p.add_argument("--dry-run", action="store_true", help="kiểm tra và in thay đổi dự kiến, không ghi")
    p.add_argument("--replace", action="store_true", help="xoá mọi dòng cũ của bảng tương ứng rồi nạp lại")
    return p


def _open_store(stack: ExitStack, dry_run: bool) -> EncryptedMappingStore:
    """Dry-run dùng bản sao của pseudonym map để không ghi gì ra đĩa; token như nhau vì chỉ phụ thuộc khoá."""
    path = Path(os.getenv("ALERTSENSE_PSEUDONYM_MAP", DEFAULT_MAP))
    if dry_run:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory())) / path.name
        if path.exists():
            shutil.copy2(path, tmp)
        path = tmp
    return EncryptedMappingStore(path=path)


def _summary(result: importer.ImportResult, dry_run: bool) -> list[str]:
    verb = "sẽ " if dry_run else ""
    lines = []
    for table, r in result.tables.items():
        parts = [f"thêm {r.inserted}", f"cập nhật {r.updated}", f"không đổi {r.unchanged}"]
        if r.deleted:
            parts.insert(0, f"xoá {r.deleted} (--replace)")
        lines.append(f"  {table}: {verb}{', '.join(parts)}")
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if not args.assets and not args.allowlist:
        parser.error("cần ít nhất một trong --assets, --allowlist")
    load_dotenv()
    started = time.perf_counter()

    # 1. Kiểm tra mọi dòng của mọi file trước khi giả danh hoá hay ghi.
    errors: list[str] = []
    warnings: list[str] = []
    assets = allowlist = None
    if args.assets:
        try:
            assets = importer.read_assets(args.assets)
        except importer.ImportValidationError as exc:
            errors += exc.errors
    if args.allowlist:
        try:
            allowlist = importer.read_allowlist(args.allowlist, warnings=warnings)
        except importer.ImportValidationError as exc:
            errors += exc.errors
    if errors:
        print("\n".join(errors), file=sys.stderr)
        print(f"{len(errors)} lỗi. Không ghi gì; sửa file rồi chạy lại.", file=sys.stderr)
        return 1
    for w in warnings:
        print(f"cảnh báo: {w}")

    if not os.getenv("ALERTSENSE_PSEUDONYM_KEY"):
        print(
            "Thiếu ALERTSENSE_PSEUDONYM_KEY: cần đúng khoá Fernet đã dùng khi ingest alert (đặt trong .env), "
            "nếu không token sẽ không khớp alert.",
            file=sys.stderr,
        )
        return 2

    sha = {name: importer.sha256_file(p) for name, p in (("assets", args.assets), ("allowlist", args.allowlist)) if p}
    url = args.database_url or os.getenv("DATABASE_URL")
    if not url:
        from src.config import get_settings

        url = get_settings().database_url

    with ExitStack() as stack:
        try:
            store = _open_store(stack, args.dry_run)
        except ValueError as exc:  # khoá không phải Fernet hợp lệ
            print(f"ALERTSENSE_PSEUDONYM_KEY không hợp lệ: {exc}", file=sys.stderr)
            return 2
        # 2. Giả danh hoá bằng cơ chế của guard.
        tokens_assets = importer.pseudonymize_assets(assets, store) if assets is not None else None
        tokens_allow = importer.pseudonymize_allowlist(allowlist, store) if allowlist is not None else None

        # 3. Ghi trong một transaction; dry-run rollback.
        try:
            conn = stack.enter_context(db.connect(url))
            with conn.transaction(force_rollback=args.dry_run):
                tag = next(iter(sha.values()))[:12]
                conn.execute("SELECT set_config('app.request_id', %s, true)", (f"import_assets:{tag}",))
                result = importer.write(
                    conn, assets=tokens_assets, allowlist=tokens_allow, sha256=sha, replace=args.replace
                )
        except db.DatabaseUnavailableError as exc:
            print(f"{exc}. Không ghi gì.", file=sys.stderr)
            return 1
        except psycopg.Error as exc:
            # Chỉ in tên ràng buộc / loại lỗi: thông điệp của Postgres có thể chứa giá trị dòng.
            diag = getattr(exc, "diag", None)
            constraint = getattr(diag, "constraint_name", None) if diag else None
            detail = f"ràng buộc {constraint}" if constraint else type(exc).__name__
            print(f"Postgres từ chối ({detail}); đã rollback. Không ghi gì.", file=sys.stderr)
            if isinstance(exc, psycopg.errors.UndefinedTable):
                print("Chưa có bảng assets / allowlist: chạy `python scripts/migrate.py` trước.", file=sys.stderr)
            return 1

    elapsed = time.perf_counter() - started
    head = "dry-run (không ghi gì):" if args.dry_run else "đã nạp:"
    print("\n".join([head, *_summary(result, args.dry_run), f"thời gian: {elapsed:.2f}s"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
