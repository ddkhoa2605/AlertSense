"""A2b (04/12): row đóng tự đủ — requires_resolved ở entailment, NE reason, routing và lint check_policy."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from src.agents.triage.contracts import check_policy, validate
from src.agents.triage.entailment import evaluate
from src.agents.triage.ne_reason import family_ne_reason
from src.agents.triage.pipeline import _slots_used_by_entailment
from src.routing.engine import build_context, route

CLOSE = {"when": {"quiet": "NONE", "breadth": "NARROW"}, "requires_resolved": ["breadth", "seen"],
         "verdict": "BTP", "close_suggestion": True}  # fmt: skip


def _policy(*rows: dict[str, Any]) -> dict[str, Any]:
    slot = lambda values: {"description": "x", "values": values}  # noqa: E731
    question = lambda i, name: {  # noqa: E731
        "id": f"q{i}", "text": "Câu hỏi demo?", "required": True, "slot": name, "tool": "log_search",
        "query_template": "alerts_in_cluster_count", "params": {"cluster_id": "$cluster.cluster_id"},
        "value_map": {"FOUND": slot_values[name][0]}, "approved_for_rules": ["86601"], "provenance": "llm_draft",
        "approved_by": "khoa",
    }  # fmt: skip
    slot_values = {"quiet": ["FOUND", "NONE"], "breadth": ["BROAD", "NARROW"], "seen": ["YES", "NO"]}
    return {
        "schema_version": "1", "family": "demo", "version": 1, "selectors": {"rule_ids": ["86601"]},
        "questions": [question(i, name) for i, name in enumerate(slot_values, start=1)],
        "fact_slots": {name: slot(values) for name, values in slot_values.items()},
        "decisive_slots": ["quiet"],
        "entailment": [*(copy.deepcopy(r) for r in rows), {"otherwise": "NEEDS_EVIDENCE"}],
        "tests": ["tests/demo/*.json"],
    }  # fmt: skip


BLOCK = {"when": {"breadth": "BROAD"}, "verdict": "NEEDS_EVIDENCE"}
OK = {"quiet": "NONE", "breadth": "NARROW", "seen": "NO"}


def test_closing_row_needs_every_required_slot_resolved() -> None:
    policy = _policy(BLOCK, CLOSE)
    assert evaluate(policy, "86601", OK).label == "BTP"
    assert evaluate(policy, "86601", {**OK, "seen": "UNRESOLVED"}).label == "NEEDS_EVIDENCE"
    assert evaluate(policy, "86601", {k: v for k, v in OK.items() if k != "seen"}).label == "NEEDS_EVIDENCE"


def test_unresolved_required_slot_is_reported_as_missing_evidence() -> None:
    policy = _policy(BLOCK, CLOSE)
    values = {**OK, "seen": "UNRESOLVED"}
    reason = family_ne_reason(policy, "86601", evaluate(policy, "86601", values), values)
    assert (reason["code"], reason["slots"]) == ("MISSING_EVIDENCE", ["seen"])


def test_required_slots_count_as_used_by_entailment() -> None:
    assert _slots_used_by_entailment(_policy(BLOCK, CLOSE)) == {"quiet", "breadth", "seen"}


def _verdict(fact_slots: dict[str, Any]) -> dict[str, Any]:
    return {
        "run_id": "run-20261204-dev-D", "cluster_id": "cl-shaw-9", "path": "family", "label": "BTP", "priority": None,
        "matched_row": 2, "close_suggestion_allowed": True, "verifier": "pass", "injection_suspect": False,
        "recommended_action": {"type": "close"}, "fact_slots": fact_slots,
    }  # fmt: skip


def _filled(**override: Any) -> dict[str, Any]:
    slots = {name: {"value": value, "evidence": ["ev-0001"]} for name, value in OK.items()}
    return {**slots, **override}


def _route(fact_slots: dict[str, Any]):
    alerts = [{"rule": {"level": 3}}]
    return route(_verdict(fact_slots), build_context(alerts, policy=_policy(BLOCK, CLOSE)))


def test_routing_allows_close_when_matched_row_requirements_have_evidence() -> None:
    assert _route(_filled()).close_suggestion


@pytest.mark.parametrize(
    "broken",
    [
        {"value": "NARROW", "evidence": []},
        {"value": "UNRESOLVED", "evidence": []},
        None,  # slot không có trong verdict
    ],
)
def test_routing_refuses_close_when_a_required_slot_lacks_value_or_evidence(broken) -> None:
    slots = _filled()
    if broken is None:
        del slots["breadth"]
    else:
        slots["breadth"] = broken
    assert not _route(slots).close_suggestion


# --- lint check_policy --------------------------------------------------------------------------------------------


def test_schema_accepts_requires_resolved_and_rejects_empty_list() -> None:
    assert validate(_policy(BLOCK, CLOSE), "family_policy") == []
    assert validate(_policy(BLOCK, {**CLOSE, "requires_resolved": []}), "family_policy")


def test_lint_requires_closing_row_to_exclude_every_earlier_blocking_row() -> None:
    assert check_policy(_policy(BLOCK, CLOSE)) == []
    implicit = {"when": {"quiet": "NONE"}, "verdict": "BTP", "close_suggestion": True}
    errors = check_policy(_policy(BLOCK, implicit))
    assert any("entailment[2]" in e and "entailment[1]" in e for e in errors)


def test_lint_rejects_closing_value_that_overlaps_the_blocking_value() -> None:
    overlapping = {**CLOSE, "when": {"quiet": "NONE", "breadth": ["NARROW", "BROAD"]}}
    assert check_policy(_policy(BLOCK, overlapping))


def test_lint_ignores_blocking_rows_for_other_rules() -> None:
    policy = _policy({"when": {"rule_id": "5501", "breadth": "BROAD"}, "verdict": "NEEDS_EVIDENCE"},
                     {"when": {"rule_id": "86601", "quiet": "NONE"}, "verdict": "BTP", "close_suggestion": True})  # fmt: skip
    policy["selectors"]["rule_ids"] = ["86601", "5501"]
    assert check_policy(policy) == []


def test_lint_rejects_unknown_or_out_of_scope_required_slot() -> None:
    assert any("requires_resolved" in e for e in check_policy(_policy(BLOCK, {**CLOSE, "requires_resolved": ["nope"]})))
    policy = _policy(BLOCK, {**CLOSE, "when": {"rule_id": "86601", **CLOSE["when"]}})
    policy["selectors"]["rule_ids"] = ["86601", "5501"]
    policy["fact_slots"]["seen"]["rule_ids"] = ["5501"]
    assert any("requires_resolved" in e and "86601" in e for e in check_policy(policy))


# --- Codex review A2 (04/12) --------------------------------------------------------------------------------------


def test_lint_also_covers_blocking_rows_placed_after_the_closing_row() -> None:
    """Đổi thứ tự dòng không được vượt lint: dòng đóng phải tự loại giá trị chặn, kể cả khi dòng chặn đứng sau."""
    loose = {"when": {"quiet": "NONE"}, "verdict": "BTP", "close_suggestion": True}
    errors = check_policy(_policy(loose, BLOCK))
    assert any("entailment[1]" in e and "entailment[2]" in e for e in errors)


def test_routing_refuses_close_when_matched_row_is_not_a_closing_row() -> None:
    verdict = {**_verdict(_filled()), "matched_row": 1}  # dòng 1 là dòng chặn
    decision = route(verdict, build_context([{"rule": {"level": 3}}], policy=_policy(BLOCK, CLOSE)))
    assert not decision.close_suggestion


def test_routing_refuses_close_when_slot_values_do_not_satisfy_the_matched_row() -> None:
    assert not _route(_filled(breadth={"value": "BROAD", "evidence": ["ev-0001"]})).close_suggestion


@pytest.mark.parametrize(("rule_id", "allowed"), [("86601", True), ("5501", False), (None, False)])
def test_routing_applies_the_rule_restriction_of_the_closing_row(rule_id, allowed) -> None:
    restricted = {**CLOSE, "when": {"rule_id": "86601", **CLOSE["when"]}}
    alert = {"rule": {"level": 3} if rule_id is None else {"level": 3, "id": rule_id}}
    decision = route(_verdict(_filled()), build_context([alert], policy=_policy(BLOCK, restricted)))
    assert decision.close_suggestion is allowed
