"""Sinh `contracts/openapi.yaml` từ router AlertSense (không gồm API chat của template).

python -m src.api.openapi_export           # ghi file
python -m src.api.openapi_export --check   # báo lỗi nếu file lệch với code (test cũng kiểm)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml
from fastapi import FastAPI

from src.api.router import router

OPENAPI_PATH = Path("contracts/openapi.yaml")
API_VERSION = "0.1.0"


def build_schema() -> dict:
    app = FastAPI(
        title="AlertSense API",
        version=API_VERSION,
        description="API triage AlertSense. Xác thực JWT Bearer; quyền theo vai trò tier1 / tier2 / admin "
        "(docs/api_auth.md).",
    )
    app.include_router(router, prefix="/api/v1")
    return app.openapi()


def render() -> str:
    return yaml.safe_dump(build_schema(), sort_keys=False, allow_unicode=True, width=120)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--output", type=Path, default=OPENAPI_PATH)
    args = parser.parse_args(argv)
    content = render()
    if args.check:
        current = args.output.read_text(encoding="utf-8") if args.output.exists() else ""
        if current != content:
            print(f"{args.output} lệch với code; chạy: python -m src.api.openapi_export", file=sys.stderr)
            return 1
        return 0
    args.output.write_text(content, encoding="utf-8")
    print(f"Đã ghi {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
