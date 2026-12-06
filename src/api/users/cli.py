"""Tạo tài khoản từ dòng lệnh (dùng để tạo admin đầu tiên; sau đó admin tạo tài khoản qua API).

    python -m src.api.users.cli --email admin@alertsense.local --name "Admin" --role admin

Mật khẩu nhập qua prompt (không nhận qua tham số để không lưu vào lịch sử shell).
"""

from __future__ import annotations

import argparse
import getpass
import sys

from src.api.auth.rbac import Role
from src.api.auth.security import MIN_PASSWORD_LENGTH, hash_password
from src.api.core import db
from src.api.users.repository import EmailTakenError, PostgresUserRepository
from src.config import get_settings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--email", required=True)
    parser.add_argument("--name", required=True, help="Tên hiển thị")
    parser.add_argument("--role", required=True, choices=[r.value for r in Role])
    args = parser.parse_args(argv)

    password = getpass.getpass("Mật khẩu: ")
    if len(password) < MIN_PASSWORD_LENGTH:
        print(f"Mật khẩu phải dài ít nhất {MIN_PASSWORD_LENGTH} ký tự", file=sys.stderr)
        return 2
    if password != getpass.getpass("Nhập lại: "):
        print("Hai lần nhập không khớp", file=sys.stderr)
        return 2

    with db.connect(get_settings().database_url) as conn:
        try:
            user = PostgresUserRepository(conn).create(
                email=args.email,
                display_name=args.name,
                role=Role(args.role),
                password_hash=hash_password(password),
                actor=None,
            )
        except EmailTakenError:
            print(f"Email đã có tài khoản: {args.email}", file=sys.stderr)
            return 1
    print(f"Đã tạo {user.role} {user.email} (id {user.id})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
