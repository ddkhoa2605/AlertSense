"""Tạo / cập nhật role đăng nhập `alertsense_api` thuộc nhóm `alertsense_app` (quyền tối thiểu của migration 0005).

Chạy bằng tài khoản chủ DB sau `scripts/migrate.py` (service `migrate` của deploy/docker-compose.yml).
Mật khẩu lấy từ biến API_DB_PASSWORD, không in ra.
"""

import os

import psycopg
from psycopg import sql

password = os.environ["API_DB_PASSWORD"]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = 'alertsense_api'").fetchone()
    verb = "ALTER" if exists else "CREATE"
    conn.execute(sql.SQL(verb + " ROLE alertsense_api LOGIN PASSWORD {}").format(sql.Literal(password)))
    conn.execute("GRANT alertsense_app TO alertsense_api")
print(f"role alertsense_api: {'cập nhật' if exists else 'tạo mới'}")
