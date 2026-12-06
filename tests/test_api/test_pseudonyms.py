"""Xem giá trị gốc của token (Tier-2)."""

from __future__ import annotations

from src.api.auth.rbac import Actor, Role
from tests.test_api.conftest import TOKEN, USERS, login


def test_tier1_cannot_reveal_and_revealer_is_never_called(ctx):
    client, _, revealer = ctx

    assert client.get(f"/api/v1/pseudonyms/{TOKEN}", headers=login(client, "tier1")).status_code == 403
    assert revealer.calls == []


def test_tier2_reveal_passes_actor_and_request_id(ctx):
    client, _, revealer = ctx
    headers = {**login(client, "tier2"), "X-Request-ID": "req-42"}

    body = client.get(f"/api/v1/pseudonyms/{TOKEN}", headers=headers).json()

    assert body == {"token": TOKEN, "kind": "USER", "original": "jhall"}
    assert revealer.calls == [(TOKEN, Actor(USERS["tier2"].id, Role.TIER2, "req-42"))]
    bad = client.get("/api/v1/pseudonyms/not-a-token", headers=headers)
    assert bad.status_code == 422
