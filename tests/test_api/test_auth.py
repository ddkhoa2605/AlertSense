"""Đăng nhập, JWT, token hết hiệu lực khi đổi vai trò / khoá tài khoản."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import jwt
import pytest
from pydantic import SecretStr

from src.api.auth.rbac import ROLE_PERMISSIONS, Actor, Role
from src.api.auth.security import JWT_ISSUER, create_access_token
from src.config import Settings, get_settings
from src.main import app
from tests.test_api.conftest import PASSWORD, SECRET, USERS, login


# ----------------------------------------------------------------- đăng nhập
def test_login_returns_jwt_and_me_lists_role_permissions(ctx):
    client, *_ = ctx
    body = client.post("/api/v1/auth/login", json={"email": "TIER2@alertsense.local", "password": PASSWORD}).json()

    assert body["role"] == "tier2" and body["token_type"] == "bearer" and body["expires_in"] == 3600
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"}).json()
    assert me["id"] == USERS["tier2"].id
    assert set(me["permissions"]) == set(ROLE_PERMISSIONS[Role.TIER2])


@pytest.mark.parametrize(
    "email,password",
    [("tier1@alertsense.local", "wrong password"), ("nobody@alertsense.local", PASSWORD)],
)
def test_login_failures_share_one_message(ctx, email, password):
    client, *_ = ctx
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})

    assert response.status_code == 401
    assert response.json()["detail"] == "Sai email hoặc mật khẩu"


def test_inactive_user_cannot_login(ctx):
    client, repo, _ = ctx
    repo.update(USERS["tier1"].id, actor=Actor(USERS["admin"].id, Role.ADMIN), active=False)

    response = client.post("/api/v1/auth/login", json={"email": "tier1@alertsense.local", "password": PASSWORD})

    assert response.status_code == 401
    assert response.json()["detail"] == "Sai email hoặc mật khẩu"


def test_missing_jwt_secret_fails_closed(ctx):
    client, *_ = ctx
    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret=SecretStr(""))

    response = client.post("/api/v1/auth/login", json={"email": "tier1@alertsense.local", "password": PASSWORD})

    assert response.status_code == 503


# ----------------------------------------------------------------- token
def _forged(**overrides) -> str:
    now = datetime.now(UTC)
    claims = {
        "sub": USERS["tier2"].id,
        "role": "tier2",
        "iss": JWT_ISSUER,
        "iat": now,
        "exp": now + timedelta(minutes=5),
        **overrides,
    }
    return jwt.encode(claims, SECRET, algorithm="HS256")


@pytest.mark.parametrize(
    "header",
    [
        None,
        "Bearer not-a-jwt",
        "Basic dGllcjI6eA==",
        f"Bearer {_forged(exp=datetime.now(UTC) - timedelta(seconds=1))}",
        f"Bearer {_forged(iss='someone-else')}",
        "Bearer " + jwt.encode({"sub": USERS["tier2"].id, "role": "tier2"}, "other-secret-" + "y" * 32),
        "Bearer " + jwt.encode({"sub": USERS["tier2"].id, "role": "tier2", "iss": JWT_ISSUER}, None, algorithm="none"),
    ],
    ids=["missing", "garbage", "basic", "expired", "issuer", "wrong-secret", "alg-none"],
)
def test_invalid_tokens_are_rejected(ctx, header):
    client, *_ = ctx
    headers = {"Authorization": header} if header else {}

    response = client.get("/api/v1/auth/me", headers=headers)

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_token_dies_when_role_changes_or_account_is_locked(ctx):
    client, repo, _ = ctx
    headers = login(client, "tier2")
    admin = Actor(USERS["admin"].id, Role.ADMIN)

    repo.update(USERS["tier2"].id, actor=admin, role=Role.TIER1)
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401

    repo.update(USERS["tier2"].id, actor=admin, role=Role.TIER2)
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
    repo.update(USERS["tier2"].id, actor=admin, active=False)
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_token_carries_role_and_expiry():
    token, ttl = create_access_token(USERS["tier1"].id, Role.TIER1, secret=SECRET, ttl_minutes=15)
    claims = jwt.decode(token, SECRET, algorithms=["HS256"], issuer=JWT_ISSUER)

    assert ttl == 900
    assert claims["role"] == "tier1" and claims["sub"] == USERS["tier1"].id
    assert claims["exp"] - claims["iat"] == 900
