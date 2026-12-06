"""Luật quyết định của analyst (C2.2): hàm thuần, không cần API hay DB."""

from __future__ import annotations

import pytest

from src.api.review.rules import DecisionError, DecisionRequest, QueueState, effective_queue, plan_decision

RUN = "run-20261119-dev-D-01"


def state(label="BTP", priority=None, route="tier1", queue_status="new") -> QueueState:
    return QueueState(RUN, 1, label, priority, route, queue_status)


def req(action, label=None, priority=None, reason=None, run_id=RUN) -> DecisionRequest:
    return DecisionRequest(run_id, action, label, priority, reason)


def error(st, rq, role="tier1") -> tuple[int, str]:
    with pytest.raises(DecisionError) as exc:
        plan_decision(st, rq, role)
    return exc.value.status_code, str(exc.value)


# ----------------------------------------------------------------- chấp nhận
def test_accept_benign_closes_without_priority():
    plan = plan_decision(state("BTP"), req("accept"), "tier1")

    assert (plan.action, plan.human_label, plan.human_priority, plan.new_status) == ("accept", "BTP", None, "closed")
    assert plan.expected_status == "new"


def test_accept_tp_keeps_agent_priority():
    plan = plan_decision(state("TP", "HIGH"), req("accept"), "tier1")

    assert (plan.human_label, plan.human_priority) == ("TP", "HIGH")


def test_accept_needs_evidence_is_rejected():
    assert error(state("NEEDS_EVIDENCE", route="tier2"), req("accept"), "tier2")[0] == 422


def test_accept_tp_without_priority_must_override():
    assert error(state("TP", None), req("accept"))[0] == 422


# ----------------------------------------------------------------- sửa verdict
def test_override_requires_reason():
    assert error(state("BTP"), req("override", "TP", "HIGH", reason="  "))[0] == 422


def test_override_tp_requires_priority_and_benign_forbids_it():
    assert error(state("BTP"), req("override", "TP", reason="quét thật"))[0] == 422
    assert error(state("TP", "HIGH"), req("override", "FP", "LOW", reason="máy quét nội bộ"))[0] == 422


def test_override_same_as_agent_must_use_accept():
    assert error(state("TP", "HIGH"), req("override", "TP", "HIGH", reason="x"))[0] == 422


def test_override_tp_priority_only_is_allowed():
    plan = plan_decision(state("TP", "HIGH"), req("override", "TP", "CRITICAL", reason="đã leo thang"), "tier1")

    assert (plan.human_label, plan.human_priority, plan.reason, plan.new_status) == ("TP", "CRITICAL", "đã leo thang",
                                                                                   "closed")  # fmt: skip


def test_override_needs_evidence_by_tier2():
    plan = plan_decision(state("NEEDS_EVIDENCE", route="tier2"), req("override", "BTP", reason="đủ log"), "tier2")

    assert plan.human_label == "BTP"


# ----------------------------------------------------------------- escalate + hàng đợi
def test_escalate_moves_tier1_cluster_to_tier2():
    plan = plan_decision(state("TP", "HIGH"), req("escalate", reason="cần xem chuỗi"), "tier1")

    assert (plan.action, plan.human_label, plan.new_status) == ("escalate", None, "escalated")
    assert effective_queue("tier1", plan.new_status) == "tier2"


def test_escalated_cluster_is_tier2_only():
    escalated = state("TP", "HIGH", route="tier1", queue_status="escalated")

    assert error(escalated, req("accept"), "tier1")[0] == 403
    assert error(escalated, req("escalate"), "tier2")[0] == 409
    assert plan_decision(escalated, req("accept"), "tier2").expected_status == "escalated"


def test_tier1_cannot_decide_tier2_cluster():
    status, message = error(state("TP", "CRITICAL", route="tier2"), req("accept"), "tier1")

    assert status == 403 and "Tier-2" in message


# ----------------------------------------------------------------- trạng thái
def test_not_triaged_stale_run_and_closed_are_conflicts():
    assert error(None, req("accept"))[0] == 409
    assert error(state(), req("accept", run_id="run-20261119-dev-D-00"))[0] == 409
    assert error(state(queue_status="closed"), req("accept"))[0] == 409
