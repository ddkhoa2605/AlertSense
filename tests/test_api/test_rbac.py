"""Bảng quyền 3 vai trò và ma trận vai trò × endpoint."""

from __future__ import annotations

import pytest

from src.api.auth.rbac import ROLE_PERMISSIONS, Permission, Role, has_permission
from tests.test_api.conftest import NEW_USER, TOKEN, USERS, login

ENDPOINTS = {
    "list_users": ("GET", "/api/v1/users", None),
    "create_user": ("POST", "/api/v1/users", NEW_USER),
    "update_user": ("PATCH", f"/api/v1/users/{USERS['tier1'].id}", {"role": "tier2"}),
    "reveal": ("GET", f"/api/v1/pseudonyms/{TOKEN}", None),
}
ALLOWED = {
    "list_users": {"admin": 200},
    "create_user": {"admin": 201},
    "update_user": {"admin": 200},
    "reveal": {"tier2": 200},
}


def test_permission_table_matches_mvp_section_4():
    tier1, tier2, admin = (ROLE_PERMISSIONS[r] for r in (Role.TIER1, Role.TIER2, Role.ADMIN))

    assert tier1 < tier2  # Tier-2 có mọi quyền Tier-1
    assert {Permission.PSEUDONYM_REVEAL, Permission.ACTION_APPROVE} <= tier2 - tier1
    assert not admin & tier2  # admin không triage, không duyệt, không xem giá trị gốc
    assert set(Permission) == tier1 | tier2 | admin  # quyền nào cũng có người giữ
    assert not has_permission("root", Permission.QUEUE_READ)


@pytest.mark.parametrize("endpoint", ENDPOINTS)
@pytest.mark.parametrize("role", ["tier1", "tier2", "admin"])
def test_rbac_matrix(ctx, endpoint, role):
    client, *_ = ctx
    method, path, body = ENDPOINTS[endpoint]

    response = client.request(method, path, json=body, headers=login(client, role))

    assert response.status_code == ALLOWED[endpoint].get(role, 403), response.text


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_every_endpoint_requires_a_token(ctx, endpoint):
    client, *_ = ctx
    method, path, body = ENDPOINTS[endpoint]

    assert client.request(method, path, json=body).status_code == 401


def test_context_registry_permissions_keep_separation_of_duties():
    tier1, tier2, admin = (ROLE_PERMISSIONS[r] for r in (Role.TIER1, Role.TIER2, Role.ADMIN))

    assert Permission.CONTEXT_APPROVE in tier2 and Permission.CONTEXT_APPROVE not in tier1 | admin  # Admin không duyệt
    assert Permission.CONTEXT_REVOKE_EMERGENCY in admin and Permission.CONTEXT_REVOKE_EMERGENCY not in tier1 | tier2  # quyền khẩn riêng
    assert Permission.CONTEXT_SETTINGS in admin and Permission.CONTEXT_SETTINGS not in tier1 | tier2
    assert {Permission.CONTEXT_READ, Permission.CONTEXT_PROPOSE} <= tier1


@pytest.mark.parametrize(
    ("method", "path", "body", "allowed"),
    [
        ("GET", "/api/v1/context/items?environment=e", None, {"tier1", "tier2"}),
        ("POST", "/api/v1/context/items/x/approve", {"content_hash": "h", "expires_at": "2026-12-31T00:00:00Z", "reviewed_evidence_ids": ["e"]}, {"tier2"}),
        ("POST", "/api/v1/context/items/x/emergency-revoke", {"reason": "sự cố"}, {"admin"}),
        ("GET", "/api/v1/context/authority?environment=e", None, {"admin"}),
    ],
)
def test_context_registry_contract_roles(ctx, method, path, body, allowed):
    client, *_ = ctx
    for role in ("tier1", "tier2", "admin"):
        code = client.request(method, path, json=body, headers=login(client, role)).status_code
        if role in allowed:  # đã qua kiểm quyền vai trò: handler trả kết quả, 404 (authority) hoặc 501 (chưa hiện thực), không phải 403 RBAC
            assert code in (200, 404, 501), (role, code)
        else:
            assert code == 403, (role, code)
    assert client.request(method, path, json=body).status_code == 401
