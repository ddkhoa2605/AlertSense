"""Tạo 3 tài khoản demo (admin, tier1, tier2) cho buổi test nhóm / demo mentor. Chỉ dùng trên máy lab.

    python scripts/seed_demo_users.py

Mật khẩu lấy từ DEMO_PASSWORD (mọi tài khoản dùng chung, ≥ 12 ký tự); không đặt thì sinh ngẫu nhiên và in ra
một lần. Tài khoản đã có thì bỏ qua (không đổi mật khẩu). Production tạo tài khoản bằng `python -m src.api.users.cli`.
"""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dotenv import load_dotenv  # noqa: E402

from src.api.auth.rbac import Role  # noqa: E402
from src.api.auth.security import MIN_PASSWORD_LENGTH, hash_password  # noqa: E402
from src.api.core import db  # noqa: E402
from src.api.users.repository import EmailTakenError, PostgresUserRepository  # noqa: E402
from src.config import get_settings  # noqa: E402

DOMAIN = "alertsense.local"


def main() -> int:
    load_dotenv()
    password = os.getenv("DEMO_PASSWORD") or secrets.token_urlsafe(12)
    if len(password) < MIN_PASSWORD_LENGTH:
        print(f"DEMO_PASSWORD phải dài ít nhất {MIN_PASSWORD_LENGTH} ký tự", file=sys.stderr)
        return 2
    created = []
    with db.connect(os.getenv("DATABASE_URL") or get_settings().database_url) as conn:
        repo = PostgresUserRepository(conn)
        for role in Role:
            email = f"{role}@{DOMAIN}"
            try:
                repo.create(email=email, display_name=f"Demo {role}", role=role,
                            password_hash=hash_password(password), actor=None)  # fmt: skip
                created.append(email)
            except EmailTakenError:
                print(f"đã có {email}, bỏ qua")
    for email in created:
        print(f"tạo {email}")
    if created and not os.getenv("DEMO_PASSWORD"):
        print(f"mật khẩu chung (chỉ in lần này): {password}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
