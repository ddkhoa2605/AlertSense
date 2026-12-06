"""A2.4: ngân sách điều tra (8 câu hỏi, 12 tool call, 20 giây). Hết ngân sách → SKIPPED_BUDGET → NEEDS_EVIDENCE, không bao giờ BTP."""

from __future__ import annotations

from typing import Any

import pytest

from src.agents.triage.budget import Budget
from src.agents.triage.contracts import validate
from src.agents.triage.entailment import UNRESOLVED
from src.agents.triage.facts import fill_slots
from src.agents.triage.investigate import investigate
from src.agents.triage.pipeline import _downgrade_if_budget_skipped
from src.agents.triage.planner import PlannedQuestion, plan
from src.agents.triage.policy import load_policies
from src.agents.triage.verifier import DictRecordStore, verify
from tests.test_triage.fakes import FakeToolbox, tool_result

WS = load_policies()["web_scan"]
CLUSTER = {
    "cluster_id": "cl-shaw-2339", "key": {"rule_id": "31101", "host": "HOST_004", "src_ip": "NET_EXT.122"},
    "first_ts": "2022-01-24T02:10:00.000000Z", "last_ts": "2022-01-24T03:46:00.000000Z",
}
ALERT = {"doc_id": "1.1"}


def _questions(n: int) -> list[PlannedQuestion]:
    return [
        PlannedQuestion(
            question_id=f"web_scan#q{i}", text=f"câu hỏi {i}", required=False, slot=f"s{i}", tool="log_search",
            query_template="distinct_urls_in_cluster", params={"cluster_id": "cl-shaw-2339"}, unresolved=(),
            value_map=None,
        )
        for i in range(1, n + 1)
    ]


def _counting_toolbox() -> FakeToolbox:
    return FakeToolbox({
        ("log_search", "distinct_urls_in_cluster"): lambda p: tool_result(
            "log_search", "distinct_urls_in_cluster", p, "NONE", count=12),
    })


def _run(planned, toolbox, budget=Budget(), clock=None):
    kwargs: dict[str, Any] = {"clock": clock} if clock else {}
    return investigate(planned, toolbox, run_id="run-20261121-dev-D", cluster_id="cl-shaw-2339", budget=budget, **kwargs)


def test_default_budget_matches_spec() -> None:
    assert Budget() == Budget(max_questions=8, max_tool_calls=12, max_seconds=20.0)


def test_tool_calls_capped_at_12() -> None:
    toolbox = _counting_toolbox()
    inv = _run(_questions(15), toolbox, Budget(max_questions=15))
    assert len(toolbox.calls) == 12
    skipped = [e for e in inv.ledger if e["status"] == "SKIPPED_BUDGET"]
    assert [e["question_id"] for e in skipped] == ["web_scan#q13", "web_scan#q14", "web_scan#q15"]
    assert all(inv.statuses[q] == "SKIPPED_BUDGET" for q in ("web_scan#q13", "web_scan#q14", "web_scan#q15"))


def test_questions_capped_at_8() -> None:
    toolbox = _counting_toolbox()
    inv = _run(_questions(10), toolbox)
    assert len(toolbox.calls) == 8
    assert sum(e["status"] == "SKIPPED_BUDGET" for e in inv.ledger) == 2


def test_skipped_entry_is_valid_evidence_without_value() -> None:
    inv = _run(_questions(3), _counting_toolbox(), Budget(max_questions=1))
    (skipped, _) = [e for e in inv.ledger if e["status"] == "SKIPPED_BUDGET"]
    assert validate(skipped, "evidence") == []
    assert skipped["source"] is None and skipped["value"] is None and skipped["untrusted"] is False
    assert skipped["host_alert_count_in_window"] is None
    assert skipped["params"] == {"cluster_id": "cl-shaw-2339"}


def test_unrunnable_question_is_not_counted_against_budget() -> None:
    """Câu thiếu placeholder không gọi tool nên không tốn ngân sách và không có entry (D6)."""
    planned = _questions(2)
    planned[0] = PlannedQuestion(**{**planned[0].__dict__, "params": None, "unresolved": ("$cluster.key.src_ip",)})
    toolbox = _counting_toolbox()
    inv = _run(planned, toolbox, Budget(max_tool_calls=1))
    assert len(toolbox.calls) == 1
    assert inv.statuses == {"web_scan#q1": "UNRESOLVED", "web_scan#q2": "NONE"}


def test_time_budget_stops_further_calls() -> None:
    now = [0.0]

    def slow(params):
        now[0] += 25.0  # câu đầu "chạy" 25 giây
        return tool_result("log_search", "distinct_urls_in_cluster", params, "NONE", count=12)

    toolbox = FakeToolbox({("log_search", "distinct_urls_in_cluster"): slow})
    inv = _run(_questions(3), toolbox, clock=lambda: now[0])
    assert len(toolbox.calls) == 1
    assert [inv.statuses[f"web_scan#q{i}"] for i in (1, 2, 3)] == ["NONE", "SKIPPED_BUDGET", "SKIPPED_BUDGET"]


def test_budget_exhausted_never_closes() -> None:
    """Review Focus 2: câu quyết định bị bỏ qua vì hết giờ → slot UNRESOLVED → NEEDS_EVIDENCE, không đóng được."""
    from src.agents.triage.entailment import evaluate

    now = [0.0]

    def slow_urls(params):
        now[0] += 25.0
        return tool_result("log_search", "distinct_urls_in_cluster", params, "NONE", count=12)

    toolbox = FakeToolbox({
        ("log_search", "distinct_urls_in_cluster"): slow_urls,
        ("log_search", "scanner_signature_in_cluster"): lambda p: tool_result(
            "log_search", "scanner_signature_in_cluster", p, "NONE", count=12),
        ("related_alerts", "same_source_scan_alerts"): lambda p: tool_result(
            "related_alerts", "same_source_scan_alerts", p, "NONE", count=400),
    })
    planned = sorted(plan(CLUSTER, ALERT, WS), key=lambda q: q.slot != "scan_breadth")  # câu chậm đứng đầu
    inv = _run(planned, toolbox, clock=lambda: now[0])
    assert {inv.statuses[q.question_id] for q in planned if q.slot != "scan_breadth"} == {"SKIPPED_BUDGET"}
    fills = fill_slots(planned, inv.ledger, WS)
    assert fills["scanner_signature"].value == UNRESOLVED and fills["scan_activity_same_source"].value == UNRESOLVED
    decision = evaluate(WS, "31101", {n: f.value for n, f in fills.items()})
    assert decision.label == "NEEDS_EVIDENCE" and decision.close_suggestion_allowed is False


def test_skipped_entries_are_never_evidence_for_the_verifier() -> None:
    inv = _run(_questions(2), _counting_toolbox(), Budget(max_questions=1))
    (skipped,) = [e for e in inv.ledger if e["status"] == "SKIPPED_BUDGET"]
    verdict = {"cluster_id": "cl-shaw-2339", "run_id": "run-20261121-dev-D", "label": "TP",
               "fact_slots": {}, "answers": [], "evidence_refs": [skipped["evidence_id"]]}
    result = verify(verdict, inv.ledger, DictRecordStore({}))
    assert not result.passed
    assert any("SKIPPED_BUDGET" in problem for problem in result.problems)


@pytest.mark.parametrize("field", ["max_questions", "max_tool_calls", "max_seconds"])
def test_budget_rejects_non_positive(field: str) -> None:
    with pytest.raises(ValueError, match=field):
        Budget(**{field: 0})


def _family_verdict(label: str) -> dict:
    return {"label": label, "priority": None if label != "TP" else "HIGH", "close_suggestion_allowed": label == "BTP",
            "downgraded_from": None, "reasoning": "Khớp dòng 6.", "recommended_action": {"type": "close", "requires_approval": "tier1"}}


@pytest.mark.parametrize("label", ["BTP", "FP"])
def test_family_close_is_downgraded_when_any_question_was_skipped(label: str) -> None:
    """Cam kết không dựa vào cách viết policy: dòng BTP / FP không nêu đủ slot vẫn khớp khi slot kia bị bỏ."""
    v = _family_verdict(label)
    _downgrade_if_budget_skipped(v, [{"status": "FOUND"}, {"status": "SKIPPED_BUDGET"}])
    assert (v["label"], v["downgraded_from"], v["priority"]) == ("NEEDS_EVIDENCE", label, None)
    assert v["close_suggestion_allowed"] is False
    assert v["recommended_action"] == {"type": "escalate", "requires_approval": "tier2"}
    assert "ngân sách" in v["reasoning"]


@pytest.mark.parametrize("label", ["TP", "NEEDS_EVIDENCE"])
def test_family_non_closing_labels_are_untouched_by_skipped_questions(label: str) -> None:
    v = _family_verdict(label)
    before = dict(v)
    _downgrade_if_budget_skipped(v, [{"status": "SKIPPED_BUDGET"}])
    assert v == before


def test_family_close_is_kept_when_nothing_was_skipped() -> None:
    v = _family_verdict("BTP")
    _downgrade_if_budget_skipped(v, [{"status": "FOUND"}, {"status": "NONE"}, {"status": "ERROR"}])
    assert v["label"] == "BTP" and v["close_suggestion_allowed"] is True
