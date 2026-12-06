"""Fixture cho test schema Postgres (C1.1).

Mỗi phiên test tạo DB tạm `alertsense_test_<ngẫu nhiên>` rồi xoá khi xong, nên
không đụng dữ liệu của DB `alertsense`. Không kết nối được Postgres thì skip.

URL lấy theo thứ tự: TEST_DATABASE_URL → DATABASE_URL → mặc định localhost:5432.
"""

from __future__ import annotations

import importlib.util
import os
import uuid
from pathlib import Path

import pytest

psycopg = pytest.importorskip("psycopg")
from psycopg import sql  # noqa: E402
from psycopg.conninfo import make_conninfo  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_URL = "postgresql://alertsense:alertsense@localhost:5432/alertsense"


def _load_migrate():
    spec = importlib.util.spec_from_file_location("migrate", ROOT / "scripts" / "migrate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def admin_url() -> str:
    url = os.environ.get("TEST_DATABASE_URL") or os.environ.get("DATABASE_URL") or DEFAULT_URL
    if not url.startswith("postgres"):
        pytest.skip(f"DATABASE_URL không phải Postgres: {url.split(':', 1)[0]}")
    try:
        psycopg.connect(url, connect_timeout=3).close()
    except psycopg.OperationalError as exc:
        pytest.skip(f"Không kết nối được Postgres ({url.rsplit('@', 1)[-1]}): {exc}")
    return url


@pytest.fixture(scope="session")
def create_db(admin_url):
    """Factory tạo DB trống; mọi DB đã tạo bị xoá cuối phiên."""
    created: list[str] = []

    def _create() -> str:
        name = f"alertsense_test_{uuid.uuid4().hex[:10]}"
        with psycopg.connect(admin_url, autocommit=True) as c:
            c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        created.append(name)
        return make_conninfo(admin_url, dbname=name)

    yield _create
    with psycopg.connect(admin_url, autocommit=True) as c:
        for name in created:
            c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


@pytest.fixture(scope="session")
def migrate_mod():
    return _load_migrate()


@pytest.fixture(scope="session")
def db_url(create_db, migrate_mod) -> str:
    """DB tạm đã chạy toàn bộ db/migrations/."""
    url = create_db()
    migrate_mod.migrate(url)
    return url


@pytest.fixture
def conn(db_url):
    """Kết nối có transaction; mọi thay đổi bị rollback sau mỗi test.

    Mở sẵn transaction để `conn.transaction()` trong test luôn là SAVEPOINT,
    không bao giờ commit thật vào DB dùng chung của phiên.
    """
    with psycopg.connect(db_url) as c:
        c.execute("SELECT 1")
        try:
            yield c
        finally:
            c.rollback()
