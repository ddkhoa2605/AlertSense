"""Quản lý tài khoản (admin)."""

from __future__ import annotations

from tests.test_api.conftest import NEW_USER, USERS, login


def test_admin_creates_user_who_can_then_log_in(ctx):
    client, *_ = ctx
    created = client.post("/api/v1/users", json=NEW_USER, headers=login(client, "admin"))

    assert created.status_code == 201
    assert "password" not in created.text and "hash" not in created.text
    assert login(client, "new")  # email new@alertsense.local, mật khẩu vừa đặt


def test_user_management_rejects_bad_input(ctx):
    client, *_ = ctx
    admin = login(client, "admin")

    duplicate = client.post("/api/v1/users", json={**NEW_USER, "email": "TIER1@alertsense.local"}, headers=admin)
    short = client.post("/api/v1/users", json={**NEW_USER, "password": "short"}, headers=admin)
    bad_role = client.post("/api/v1/users", json={**NEW_USER, "role": "root"}, headers=admin)
    missing = client.patch("/api/v1/users/00000000-0000-4000-8000-999999999999", json={"active": False}, headers=admin)

    assert duplicate.status_code == 409
    assert short.status_code == 422
    assert bad_role.status_code == 422
    assert missing.status_code == 404


def test_admin_cannot_lock_out_themselves(ctx):
    client, *_ = ctx
    admin = login(client, "admin")
    path = f"/api/v1/users/{USERS['admin'].id}"

    assert client.patch(path, json={"active": False}, headers=admin).status_code == 409
    assert client.patch(path, json={"role": "tier2"}, headers=admin).status_code == 409
