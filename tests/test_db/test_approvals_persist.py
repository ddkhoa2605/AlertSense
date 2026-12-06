"""C6.3: approval block_ip / lock_account tạo cùng transaction với kết quả triage, duyệt bằng role `alertsense_app`,
trigger audit ghi người duyệt. Dữ liệu là ví dụ hợp đồng: verdict family TP CRITICAL đề xuất block_ip (tier2)."""

from __future__ import annotations

import uuid

import psycopg
import pytest

from src.api.approvals.repository import ApprovalConflictError, PostgresApprovalRepository
from src.api.auth.rbac import Actor, Role
from src.api.triage.repository import PostgresTriageRepository, TriageRecord
from tests.test_db.fixtures import insert_user
from tests.test_db.test_triage_persist import actor, app_role, app_url, owner_url, record  # noqa: F401

CLUSTER = "cl-russellmitchell-31"


def _approver(owner_url: str) -> Actor:  # noqa: F811
    with psycopg.connect(owner_url) as c:
        user_id = insert_user(c, "tier2", f"lead-{uuid.uuid4().hex[:6]}@alertsense.local")
    return Actor(user_id, Role.TIER2, "req-approve-1")


def _saved(app_url, actor) -> dict:  # noqa: F811
    with psycopg.connect(app_url) as conn:
        PostgresTriageRepository(conn).save(record(), actor)
        [item] = PostgresApprovalRepository(conn).list("pending")
    return item


def test_save_creates_pending_tier2_approval_for_block_ip(app_url, owner_url, actor):  # noqa: F811
    item = _saved(app_url, actor)

    assert (item["cluster_id"], item["action_type"], item["required_tier"], item["status"]) == (
        CLUSTER, "block_ip", "tier2", "pending")  # fmt: skip
    assert item["target"] == "NET_EXT.122" and item["requested_by"] is None  # token, agent đề xuất
    with psycopg.connect(owner_url) as c:
        verdict_id = c.execute("SELECT id FROM verdicts WHERE cluster_id = %s", (CLUSTER,)).fetchone()[0]
        audit = c.execute(
            "SELECT actor_id::text, request_id FROM audit_log WHERE entity_type = 'approvals' AND action = 'INSERT'"
        ).fetchall()
    assert item["verdict_id"] == verdict_id
    assert audit == [(actor.id, "req-triage-1")]


def test_escalate_verdict_creates_no_approval(app_url, owner_url, actor):  # noqa: F811
    rec = record(rule="high_severity")
    verdict = {**rec.verdict, "recommended_action": {"type": "escalate", "requires_approval": "tier2"}}
    with psycopg.connect(app_url) as conn:
        PostgresTriageRepository(conn).save(TriageRecord(rec.run, rec.cluster, rec.ledger, verdict, rec.routing), actor)

    with psycopg.connect(owner_url) as c:
        assert c.execute("SELECT count(*) FROM approvals").fetchone()[0] == 0


def test_decision_sets_decider_and_is_audited(app_url, owner_url, actor):  # noqa: F811
    item = _saved(app_url, actor)
    approver = _approver(owner_url)

    with psycopg.connect(app_url) as conn:
        out = PostgresApprovalRepository(conn).decide(item["id"], "approved", None, approver)

    assert out["status"] == "approved" and out["decided_by"].startswith("lead-") and out["decided_at"]
    with psycopg.connect(owner_url) as c:
        row = c.execute("SELECT status, decided_by::text, decided_at IS NOT NULL FROM approvals").fetchone()
        audit = c.execute(
            "SELECT actor_id::text, actor_role, request_id, after ->> 'status' FROM audit_log "
            "WHERE entity_type = 'approvals' AND action = 'UPDATE'"
        ).fetchall()
    assert row == ("approved", approver.id, True)
    assert audit == [(approver.id, "tier2", "req-approve-1", "approved")]


def test_second_decision_is_rejected_and_changes_nothing(app_url, owner_url, actor):  # noqa: F811
    item = _saved(app_url, actor)
    approver = _approver(owner_url)

    with psycopg.connect(app_url) as first, psycopg.connect(app_url) as second:
        PostgresApprovalRepository(first).decide(item["id"], "rejected", "IP máy quét nội bộ", approver)
        # người thứ hai đọc được pending trước đó; UPDATE ... WHERE status = 'pending' không khớp nữa
        with pytest.raises(ApprovalConflictError):
            PostgresApprovalRepository(second).decide(item["id"], "approved", None, actor)

    with psycopg.connect(owner_url) as c:
        assert c.execute("SELECT status, reason, decided_by::text FROM approvals").fetchone() == (
            "rejected", "IP máy quét nội bộ", approver.id)  # fmt: skip
        assert (
            c.execute(
                "SELECT count(*) FROM audit_log WHERE entity_type = 'approvals' AND action = 'UPDATE'"
            ).fetchone()[0]
            == 1
        )


def test_unknown_approval_reads_as_none(app_url):  # noqa: F811
    with psycopg.connect(app_url) as conn:
        assert PostgresApprovalRepository(conn).get(12345) is None
