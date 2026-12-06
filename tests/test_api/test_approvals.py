"""Duyệt hành động chặn / khoá (C6.3): Tier-1 không duyệt được block_ip / lock_account, Tier-2 duyệt được.

Stack triage thật với kho trong bộ nhớ. Pipeline family hiện chỉ đề xuất close / none / escalate, nên test thay
`recommended_action` của verdict trước khi lưu để có verdict block_ip / lock_account (chưa nguồn nào sinh ra).
"""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from src.api.approvals.deps import get_approval_repository
from src.api.approvals.repository import InMemoryApprovalRepository
from src.main import app
from tests.test_api.conftest import USERS, login
from tests.test_api.test_triage import SRC, _triage, api, repo, service  # noqa: F401  (fixture dùng chung)


@pytest.fixture
def approvals(api, repo):  # noqa: F811
    store = InMemoryApprovalRepository(repo.approvals, {u.id: u.email for u in USERS.values()})
    app.dependency_overrides[get_approval_repository] = lambda: store
    return store


def _recommend(monkeypatch, service, action: str) -> None:  # noqa: F811
    """Verdict đề xuất `action` (tier2) và routing theo quy tắc 1 `approval_action`."""
    original = service.triage

    def triage(cluster_id: str, *, config: str = "D", cost_guard=None):
        rec = original(cluster_id, config=config, cost_guard=cost_guard)
        verdict = {**rec.verdict, "recommended_action": {"type": action, "requires_approval": "tier2"},
                   "close_suggestion_allowed": False}  # fmt: skip
        routing = {**rec.routing, "route": "tier2", "rule_applied": "approval_action"}
        return dataclasses.replace(rec, verdict=verdict, routing=routing)

    monkeypatch.setattr(service, "triage", triage)


def _list(client, role: str = "tier1", **params) -> list[dict[str, Any]]:
    response = client.get("/api/v1/approvals", params=params, headers=login(client, role))
    assert response.status_code == 200, response.text
    return response.json()


def _decide(client, approval_id: int, role: str, **body) -> Any:
    return client.post(f"/api/v1/approvals/{approval_id}/decision", json=body, headers=login(client, role))


def _pending(client, monkeypatch, service, cluster_id: str, action: str) -> dict[str, Any]:  # noqa: F811
    _recommend(monkeypatch, service, action)
    _triage(client, cluster_id)
    [item] = [a for a in _list(client) if a["cluster_id"] == cluster_id]
    return item


# ----------------------------------------------------------------- tạo approval khi lưu triage
def test_block_ip_verdict_creates_one_pending_tier2_approval(api, approvals, monkeypatch, service):  # noqa: F811
    item = _pending(api, monkeypatch, service, "cl-shaw-1", "block_ip")

    assert (item["action_type"], item["required_tier"], item["status"]) == ("block_ip", "tier2", "pending")
    assert item["target"] == SRC  # token IP của khoá cụm, không phải giá trị gốc
    assert item["requested_by"] is None and item["decided_by"] is None and item["decided_at"] is None
    assert item["verdict_id"] is not None and item["created_at"]
    assert len(_list(api)) == 1


def test_lock_account_without_user_token_in_cluster_key_has_no_target(api, approvals, monkeypatch, service):  # noqa: F811
    item = _pending(api, monkeypatch, service, "cl-shaw-3", "lock_account")

    assert (item["action_type"], item["required_tier"], item["target"]) == ("lock_account", "tier2", None)


@pytest.mark.parametrize("cluster_id", ["cl-shaw-2", "cl-shaw-1"])  # close (BTP) và escalate (TP)
def test_other_actions_create_no_approval(api, approvals, cluster_id):  # noqa: F811
    _triage(api, cluster_id)

    assert _list(api, status="pending") == [] and approvals.list("approved") == []


# ----------------------------------------------------------------- quyền duyệt
@pytest.mark.parametrize("action", ["block_ip", "lock_account"])
def test_tier1_cannot_decide_destructive_action(api, approvals, monkeypatch, service, action):  # noqa: F811
    item = _pending(api, monkeypatch, service, "cl-shaw-1", action)

    for decision in ("approve", "reject"):
        response = _decide(api, item["id"], "tier1", decision=decision, reason="thử")
        assert response.status_code == 403 and "Tier-2" in response.json()["detail"]
    assert _list(api)[0]["status"] == "pending"


@pytest.mark.parametrize("action", ["block_ip", "lock_account"])
def test_tier2_approves(api, approvals, monkeypatch, service, action):  # noqa: F811
    item = _pending(api, monkeypatch, service, "cl-shaw-1", action)

    response = _decide(api, item["id"], "tier2", decision="approve", reason=None)

    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["status"], body["decided_by"], body["reason"]) == ("approved", "tier2@alertsense.local", None)
    assert body["decided_at"]
    assert _list(api, status="pending") == [] and [a["id"] for a in _list(api, status="approved")] == [item["id"]]


def test_tier2_rejects_with_reason_only(api, approvals, monkeypatch, service):  # noqa: F811
    item = _pending(api, monkeypatch, service, "cl-shaw-1", "block_ip")

    assert _decide(api, item["id"], "tier2", decision="reject").status_code == 422
    assert _decide(api, item["id"], "tier2", decision="reject", reason="   ").status_code == 422
    response = _decide(api, item["id"], "tier2", decision="reject", reason="IP của máy quét nội bộ")

    assert response.status_code == 200
    assert (response.json()["status"], response.json()["reason"]) == ("rejected", "IP của máy quét nội bộ")
    assert [a["id"] for a in _list(api, status="rejected")] == [item["id"]]


def test_admin_cannot_decide(api, approvals, monkeypatch, service):  # noqa: F811
    """Admin chỉ quản trị hệ thống, không có `action:approve` (tách nhiệm vụ, src/api/auth/rbac.py)."""
    item = _pending(api, monkeypatch, service, "cl-shaw-1", "block_ip")

    assert _decide(api, item["id"], "admin", decision="approve").status_code == 403
    assert api.get("/api/v1/approvals", headers=login(api, "admin")).status_code == 403


def test_tier1_may_decide_tier1_approval(api, approvals, repo):  # noqa: F811
    """Approval chỉ cần Tier-1 (ví dụ escalate do người yêu cầu) thì `verdict:review` là đủ."""
    _triage(api, "cl-shaw-1")
    repo.approvals.append({
        "id": 1, "cluster_id": "cl-shaw-1", "verdict_id": 0, "action_type": "escalate", "target": None,
        "required_tier": "tier1", "status": "pending", "requested_by": None, "decided_by": None, "decided_at": None,
        "reason": None, "created_at": "2026-11-23T00:00:00Z"})  # fmt: skip

    response = _decide(api, 1, "tier1", decision="approve")

    assert response.status_code == 200 and response.json()["status"] == "approved"


# ----------------------------------------------------------------- xung đột, không tồn tại, lọc
def test_second_decision_is_a_conflict(api, approvals, monkeypatch, service):  # noqa: F811
    item = _pending(api, monkeypatch, service, "cl-shaw-1", "block_ip")

    assert _decide(api, item["id"], "tier2", decision="approve").status_code == 200
    second = _decide(api, item["id"], "tier2", decision="reject", reason="đổi ý")

    assert second.status_code == 409
    assert _list(api, status="approved")[0]["reason"] is None


def test_unknown_approval_is_404(api, approvals):  # noqa: F811
    assert _decide(api, 999, "tier2", decision="approve").status_code == 404


def test_list_filters_by_status(api, approvals, monkeypatch, service):  # noqa: F811
    _recommend(monkeypatch, service, "block_ip")
    _triage(api, "cl-shaw-1")
    _triage(api, "cl-shaw-3")
    first, second = _list(api)
    _decide(api, first["id"], "tier2", decision="approve")

    assert [a["id"] for a in _list(api)] == [second["id"]]  # mặc định pending
    assert [a["id"] for a in _list(api, status="approved")] == [first["id"]]
    assert _list(api, status="rejected") == []
    assert api.get("/api/v1/approvals", params={"status": "done"}, headers=login(api, "tier1")).status_code == 422
