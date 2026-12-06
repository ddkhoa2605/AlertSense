"""C1.2 trên Postgres thật: API kết nối bằng role `alertsense_app`, audit ghi đúng người thao tác.

DB riêng cho module này (các bản ghi được commit thật), không dùng chung DB của test schema.
"""

from __future__ import annotations

import hashlib
import json

import psycopg
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from psycopg.conninfo import make_conninfo
from pydantic import SecretStr

from src.api.auth.rbac import Actor, Role
from src.api.pseudonyms.service import PostgresPseudonymRevealer, RevealDeniedError
from src.api.users import cli as create_user
from src.config import Settings, get_settings
from src.main import app

APP_USER, APP_PASSWORD = "alertsense_app_test", "test-only-not-a-secret"
SECRET = "test-only-secret-" + "z" * 32
ADMIN_EMAIL, ADMIN_PASSWORD = "admin@alertsense.local", "admin password 123"
FERNET_KEY = Fernet.generate_key().decode()


@pytest.fixture(scope="module")
def owner_url(create_db, migrate_mod) -> str:
    url = create_db()
    migrate_mod.migrate(url)
    return url


@pytest.fixture(scope="module")
def api_url(owner_url, admin_url) -> str:
    with psycopg.connect(admin_url, autocommit=True) as c:
        c.execute(
            f"""DO $$ BEGIN
                  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_USER}') THEN
                    CREATE ROLE {APP_USER} LOGIN PASSWORD '{APP_PASSWORD}' IN ROLE alertsense_app;
                  END IF;
                END $$"""
        )
    return make_conninfo(owner_url, user=APP_USER, password=APP_PASSWORD)


@pytest.fixture(scope="module")
def admin_id(api_url) -> str:
    """Admin đầu tiên tạo bằng CLI, kết nối bằng role của API."""
    mp = pytest.MonkeyPatch()
    answers = iter([ADMIN_PASSWORD, ADMIN_PASSWORD])
    mp.setattr(create_user.getpass, "getpass", lambda _prompt="": next(answers))
    mp.setattr(create_user, "get_settings", lambda: Settings(database_url=api_url))
    try:
        assert create_user.main(["--email", ADMIN_EMAIL, "--name", "Admin", "--role", "admin"]) == 0
    finally:
        mp.undo()
    with psycopg.connect(api_url) as c:
        return str(c.execute("SELECT id FROM users WHERE email = %s", (ADMIN_EMAIL,)).fetchone()[0])


@pytest.fixture
def client(api_url, admin_id, monkeypatch):
    monkeypatch.setenv("ALERTSENSE_PSEUDONYM_KEY", FERNET_KEY)
    settings = Settings(database_url=api_url, jwt_secret=SecretStr(SECRET))
    app.dependency_overrides[get_settings] = lambda: settings
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


def _login(client, email: str, password: str) -> dict[str, str]:
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def _create(client, admin_headers, role: str, email: str) -> str:
    body = {"email": email, "display_name": role, "role": role, "password": f"{role} password 123"}
    response = client.post("/api/v1/users", json=body, headers={**admin_headers, "X-Request-ID": f"create-{role}"})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _audit(owner_url, sql: str, params) -> list[tuple]:
    with psycopg.connect(owner_url) as c:
        return c.execute(sql, params).fetchall()


def test_cli_admin_has_argon2_hash_and_system_audit(owner_url, admin_id):
    rows = _audit(
        owner_url,
        "SELECT actor_role, actor_id, after FROM audit_log WHERE entity_type = 'users' AND entity_id = %s",
        (admin_id,),
    )
    with psycopg.connect(owner_url) as c:
        password_hash = c.execute("SELECT password_hash FROM users WHERE id = %s", (admin_id,)).fetchone()[0]

    assert password_hash.startswith("$argon2")
    assert [(r[0], r[1]) for r in rows] == [("system", None)]
    assert "password_hash" not in json.dumps(rows[0][2])


def test_admin_creates_users_and_audit_records_the_admin(client, owner_url, admin_id):
    admin = _login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    tier1_id = _create(client, admin, "tier1", "t1-create@alertsense.local")

    rows = _audit(
        owner_url,
        "SELECT action, actor_id::text, actor_role, request_id, after FROM audit_log "
        "WHERE entity_type = 'users' AND entity_id = %s",
        (tier1_id,),
    )
    assert [r[:4] for r in rows] == [("INSERT", admin_id, "admin", "create-tier1")]
    assert "password_hash" not in json.dumps(rows[0][4])
    assert _login(client, "T1-CREATE@alertsense.local", "tier1 password 123")
    duplicate = client.post(
        "/api/v1/users",
        json={"email": "T1-create@ALERTSENSE.local", "display_name": "x", "role": "tier1", "password": "p" * 12},
        headers=admin,
    )
    assert duplicate.status_code == 409


def test_tier2_reveals_original_with_audit_and_tier1_is_blocked(client, owner_url, api_url):
    admin = _login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    tier1_id = _create(client, admin, "tier1", "t1-reveal@alertsense.local")
    tier2_id = _create(client, admin, "tier2", "t2-reveal@alertsense.local")
    token = "USER_A1B2C3D4E5F6"
    with psycopg.connect(api_url) as c:
        c.execute(
            "INSERT INTO pseudonym_map (token, kind, lookup_hash, original_encrypted) VALUES (%s, 'USER', %s, %s)",
            (token, hashlib.sha256(token.encode()).digest(), Fernet(FERNET_KEY).encrypt(b"jhall")),
        )

    tier1 = _login(client, "t1-reveal@alertsense.local", "tier1 password 123")
    tier2 = _login(client, "t2-reveal@alertsense.local", "tier2 password 123")
    assert client.get(f"/api/v1/pseudonyms/{token}", headers=tier1).status_code == 403
    response = client.get(f"/api/v1/pseudonyms/{token}", headers={**tier2, "X-Request-ID": "reveal-1"})

    assert response.status_code == 200, response.text
    assert response.json() == {"token": token, "kind": "USER", "original": "jhall"}
    reveals = _audit(
        owner_url,
        "SELECT actor_id::text, actor_role, request_id FROM audit_log WHERE action = 'REVEAL' AND entity_id = %s",
        (token,),
    )
    assert reveals == [(tier2_id, "tier2", "reveal-1")]
    assert client.get("/api/v1/pseudonyms/USER_FFFFFFFFFFFF", headers=tier2).status_code == 404

    # Phòng thủ nhiều lớp: bỏ qua kiểm tra của API thì DB vẫn chặn Tier-1.
    with psycopg.connect(api_url) as c:
        with pytest.raises(RevealDeniedError):
            PostgresPseudonymRevealer(c, FERNET_KEY).reveal(token, Actor(tier1_id, Role.TIER1))


def test_locking_an_account_kills_its_token(client, owner_url, admin_id):
    admin = _login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    user_id = _create(client, admin, "tier2", "t2-lock@alertsense.local")
    user = _login(client, "t2-lock@alertsense.local", "tier2 password 123")
    assert client.get("/api/v1/auth/me", headers=user).status_code == 200

    locked = client.patch(f"/api/v1/users/{user_id}", json={"active": False}, headers=admin)

    assert locked.status_code == 200 and locked.json()["active"] is False
    assert client.get("/api/v1/auth/me", headers=user).status_code == 401
    relogin = client.post(
        "/api/v1/auth/login", json={"email": "t2-lock@alertsense.local", "password": "tier2 password 123"}
    )
    assert relogin.status_code == 401
    updates = _audit(
        owner_url,
        "SELECT actor_id::text, actor_role FROM audit_log WHERE action = 'UPDATE' AND entity_id = %s",
        (user_id,),
    )
    assert updates == [(admin_id, "admin")]


def test_api_returns_503_when_database_is_not_postgres(monkeypatch):
    settings = Settings(database_url="sqlite:///./data/app.db", jwt_secret=SecretStr(SECRET))
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        with TestClient(app) as c:
            response = c.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 503
