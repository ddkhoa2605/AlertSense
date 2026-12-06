"""Fixture chung cho test API AlertSense: kho user trong bộ nhớ, không cần Postgres."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from src.api.auth.rbac import Actor, Role
from src.api.auth.security import hash_password
from src.api.pseudonyms.deps import get_pseudonym_revealer
from src.api.users.deps import get_user_repository
from src.api.users.repository import InMemoryUserRepository, UserRecord
from src.config import Settings, get_settings
from src.main import app

SECRET = "test-only-secret-" + "x" * 32
PASSWORD = "correct horse battery"
USERS = {
    role: UserRecord(f"00000000-0000-4000-8000-00000000000{i}", f"{role}@alertsense.local", role, Role(role), True, "")
    for i, role in enumerate(("tier1", "tier2", "admin"), start=1)
}
TOKEN = "USER_0123456789AB"
NEW_USER = {"email": "new@alertsense.local", "display_name": "New", "role": "tier1", "password": PASSWORD}


class FakeRevealer:
    def __init__(self):
        self.calls: list[tuple[str, Actor]] = []

    def reveal(self, token: str, actor: Actor) -> dict[str, str]:
        self.calls.append((token, actor))
        return {"token": token, "kind": "USER", "original": "jhall"}


@pytest.fixture
def ctx():
    hashed = hash_password(PASSWORD)
    repo = InMemoryUserRepository([UserRecord(**{**u.__dict__, "password_hash": hashed}) for u in USERS.values()])
    revealer = FakeRevealer()
    settings = Settings(jwt_secret=SecretStr(SECRET), jwt_ttl_minutes=60, database_url="postgresql://unused")
    app.dependency_overrides[get_user_repository] = lambda: repo
    app.dependency_overrides[get_pseudonym_revealer] = lambda: revealer
    app.dependency_overrides[get_settings] = lambda: settings
    with TestClient(app) as client:
        yield client, repo, revealer
    app.dependency_overrides.clear()


def login(client, role: str) -> dict[str, str]:
    response = client.post("/api/v1/auth/login", json={"email": f"{role}@alertsense.local", "password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}
