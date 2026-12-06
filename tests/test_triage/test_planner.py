"""Planner: chọn câu hỏi theo rule và điền placeholder (D6)."""

from __future__ import annotations

from typing import Any

import pytest

from src.agents.triage.planner import plan, resolve_placeholder
from src.agents.triage.policy import load_policies

POLICIES = load_policies()


def _cluster(rule_id: str, src_ip: str | None = "NET_EXT.122") -> dict[str, Any]:
    return {
        "cluster_id": "cl-shaw-9", "key": {"rule_id": rule_id, "host": "HOST_004", "src_ip": src_ip},
        "first_ts": "2022-01-24T02:10:00.000000Z", "last_ts": "2022-01-24T03:46:00.000000Z",
    }


def _alert(user: str | None = "USER_0007") -> dict[str, Any]:
    return {"doc_id": "1.1", "user": user, "rule": {"id": "31101"}}


def _by_id(planned) -> dict[str, Any]:
    return {p.question_id: p for p in planned}


def test_web_scan_plan_fills_every_placeholder() -> None:
    planned = _by_id(plan(_cluster("31101"), _alert(), POLICIES["web_scan"]))
    assert set(planned) == {"web_scan#q1", "web_scan#q2", "web_scan#q4", "web_scan#q5", "web_scan#q6", "web_scan#q7", "web_scan#q8",
                            "web_scan#q9"}
    assert planned["web_scan#q1"].params == {"cluster_id": "cl-shaw-9"}
    assert planned["web_scan#q2"].params == {
        "src_ip": "NET_EXT.122", "host": "HOST_004", "from": "2022-01-24T02:10:00.000000Z",
        "to": "2022-01-24T03:46:00.000000Z", "margin": "60m", "rule_id": "31101",
    }
    assert planned["web_scan#q2"].value_map == {"FOUND": "FOUND", "NONE": "NONE"}
    assert planned["web_scan#q5"].params == {  # v3 (2.2c): nguồn chạm bao nhiêu host trong ±10 phút quanh cụm
        "src_ip": "NET_EXT.122", "from": "2022-01-24T02:10:00.000000Z", "to": "2022-01-24T03:46:00.000000Z", "margin": "10m",
    }
    assert not planned["web_scan#q5"].required  # chỉ nâng TP và chặn đóng, tool lỗi không được làm hỏng các dòng TP cũ
    assert planned["web_scan#q9"].params == planned["web_scan#q5"].params and not planned["web_scan#q9"].required  # v6 (W5): chỉ chặn đóng
    assert all(p.runnable and not p.unresolved for p in planned.values())


@pytest.mark.parametrize(
    ("rule_id", "expected"),
    [
        ("5501", {"privilege_escalation#q1", "privilege_escalation#q2", "privilege_escalation#q3", "privilege_escalation#q4",
                  "privilege_escalation#q9", "privilege_escalation#q10"}),
        ("5402", {"privilege_escalation#q2", "privilege_escalation#q3", "privilege_escalation#q5", "privilege_escalation#q7",
                  "privilege_escalation#q10"}),  # q1, q4, q9 chỉ áp cho 5501; q5, q7 (v4) cho su / sudo
        ("5502", {"privilege_escalation#q1", "privilege_escalation#q2", "privilege_escalation#q3",
                  "privilege_escalation#q10"}),  # phương án A: 5502 không có q4; q9 chỉ cho phiên mở
    ],
)
def test_privilege_escalation_questions_depend_on_rule(rule_id, expected) -> None:
    planned = plan(_cluster(rule_id, src_ip=None), _alert(), POLICIES["privilege_escalation"])
    assert {p.question_id for p in planned} == expected


def test_null_src_ip_does_not_block_questions_that_do_not_use_it() -> None:
    planned = _by_id(plan(_cluster("5501", src_ip=None), _alert(), POLICIES["privilege_escalation"]))
    assert all(p.runnable for p in planned.values())
    assert planned["privilege_escalation#q3"].params == {
        "host": "HOST_004", "before": "2022-01-24T02:10:00.000000Z", "window": "60m",
    }


def test_empty_placeholder_is_unresolved_and_not_runnable() -> None:
    """src_ip null: không được gọi tool với giá trị rỗng, vì kết quả NONE sẽ bị hiểu là 'không có X' (D6)."""
    planned = _by_id(plan(_cluster("31101", src_ip=None), _alert(), POLICIES["web_scan"]))
    q2 = planned["web_scan#q2"]
    assert not q2.runnable and q2.params is None and q2.unresolved == ("$cluster.key.src_ip",)
    assert planned["web_scan#q1"].runnable  # câu khác không bị ảnh hưởng


@pytest.mark.parametrize("user", [None, ""])
def test_missing_user_makes_actor_question_unresolved(user) -> None:
    planned = _by_id(plan(_cluster("5402", src_ip=None), _alert(user), POLICIES["privilege_escalation"]))
    q2 = planned["privilege_escalation#q2"]
    assert q2.unresolved == ("$alert.user",) and not q2.runnable and not q2.required


def test_cluster_outside_the_family_is_rejected() -> None:
    """Hỏi family sai ra câu hỏi hợp lệ nhưng vô nghĩa, nên phải raise thay vì trả danh sách."""
    with pytest.raises(ValueError, match="không thuộc privilege_escalation"):
        plan(_cluster("31101"), _alert(), POLICIES["privilege_escalation"])


@pytest.mark.parametrize(
    ("ref", "expected"),
    [
        ("$cluster.cluster_id", "cl-shaw-9"),
        ("$cluster.key.host", "HOST_004"),
        ("$cluster.key.missing", None),
        ("$cluster.key.src_ip", "NET_EXT.122"),
        ("$alert.rule.id", "31101"),
        ("$alert.user", "USER_0007"),
        ("$alert.nope", None),
        ("$other.x", None),
    ],
)
def test_resolve_placeholder(ref, expected) -> None:
    assert resolve_placeholder(ref, _cluster("31101"), _alert()) == expected
