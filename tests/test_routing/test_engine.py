"""C1.4: 6 quy tắc routing của MVP mục 4 (+ cờ injection, MVP 9), thứ tự khớp, ngưỡng."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any

import pytest

from src.agents.triage.contracts import CONTRACTS_DIR, validate
from src.routing.engine import (
    RULES,
    Route,
    RoutingContext,
    RoutingRule,
    RoutingThresholds,
    build_context,
    route,
)

EXAMPLES = CONTRACTS_DIR / "examples"
DECISIVE = frozenset({"source_class", "post_scan_success"})  # decisive_slots của policy mẫu
LOW = RoutingContext(rule_level=5, decisive_slots=DECISIVE)


def _example(name: str) -> dict[str, Any]:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _verdict(mutate: Callable[[dict[str, Any]], None] | None = None, name: str = "verdict.family.valid.json"):
    doc = copy.deepcopy(_example(name))
    if mutate:
        mutate(doc)
    assert validate(doc, "verdict") == [], "ca test phải là Verdict hợp lệ"
    return doc


def _family_tp(d: dict[str, Any]) -> None:
    """TP thường (không đề xuất chặn), để các quy tắc sau quy tắc 1 có cơ hội khớp."""
    d.update(priority="HIGH")
    d["recommended_action"] = {"type": "escalate", "requires_approval": "tier1"}


def _family_close(d: dict[str, Any]) -> None:
    d.update(label="BTP", priority=None, matched_row=2, close_suggestion_allowed=True)
    d["recommended_action"] = {"type": "close", "requires_approval": "tier1"}


def _oof(label: str, confidence: float) -> Callable[[dict[str, Any]], None]:
    priority = "LOW" if label == "TP" else None  # TP bắt buộc có priority (R12)
    return lambda d: d.update(label=label, confidence=confidence, priority=priority)


def _rule(verdict, ctx=LOW, thresholds=RoutingThresholds()) -> tuple[Route, RoutingRule]:
    decision = route(verdict, ctx, thresholds)
    return decision.route, decision.rule_applied


# ----------------------------------------------------------------- từng quy tắc
def test_rule1_block_or_lock_goes_to_tier2():
    assert _rule(_verdict()) == (Route.TIER2, RoutingRule.APPROVAL_ACTION)  # ví dụ mẫu: block_ip

    lock = _verdict(lambda d: d["recommended_action"].update(type="lock_account"))
    assert _rule(lock) == (Route.TIER2, RoutingRule.APPROVAL_ACTION)


def test_injection_suspect_forces_tier2_even_for_close_suggestion():
    ctx = RoutingContext(rule_level=3, injection_suspect=True, decisive_slots=DECISIVE)

    assert _rule(_verdict(_family_close), ctx) == (Route.TIER2, RoutingRule.INJECTION_SUSPECT)


@pytest.mark.parametrize(
    "ctx",
    [
        pytest.param(RoutingContext(rule_level=12), id="level-12"),
        pytest.param(RoutingContext(rule_level=5, incident_tactics=frozenset({"TA0043", "TA0004"})), id="2-tactics"),
    ],
)
def test_rule2_high_level_or_multi_tactic_incident(ctx):
    assert _rule(_verdict(_family_tp), ctx) == (Route.TIER2, RoutingRule.HIGH_SEVERITY)


def test_rule2_critical_priority_goes_to_tier2():
    critical = _verdict(lambda d: (_family_tp(d), d.update(priority="CRITICAL")))

    assert _rule(critical) == (Route.TIER2, RoutingRule.HIGH_SEVERITY)


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(
            lambda d: d.update(
                label="NEEDS_EVIDENCE",
                priority=None,
                downgraded_from="TP",
                verifier="fail",
                recommended_action={"type": "escalate", "requires_approval": "tier2"},
            ),
            id="needs-evidence",
        ),
        pytest.param(lambda d: (_family_tp(d), d.update(verifier="fail")), id="verifier-fail-config-C"),
        pytest.param(
            lambda d: (_family_tp(d), d["fact_slots"]["post_scan_success"].update(value="UNRESOLVED", evidence=[])),
            id="decisive-slot-unresolved",
        ),
        pytest.param(lambda d: (_family_tp(d), d.update(unanswered_required=["web_scan#q2"])), id="unanswered"),
    ],
)
def test_rule3_needs_evidence_or_verifier_fail(mutate):
    assert _rule(_verdict(mutate)) == (Route.TIER2, RoutingRule.NEEDS_EVIDENCE)


@pytest.mark.parametrize("label", ["TP", "BTP"])
def test_rule4_out_of_family_low_confidence(label):
    verdict = _verdict(_oof(label, 0.69), name="verdict.out_of_family.valid.json")

    assert _rule(verdict) == (Route.TIER2, RoutingRule.OUT_OF_FAMILY_LOW_CONFIDENCE)


def test_rule5_family_close_suggestion_goes_to_tier1_with_one_click():
    decision = route(_verdict(_family_close), LOW)

    assert (decision.route, decision.rule_applied) == (Route.TIER1, RoutingRule.CLOSE_SUGGESTION)
    assert decision.close_suggestion


CAPPED = RoutingContext(rule_level=5, decisive_slots=DECISIVE, cost_capped=True)


def test_cost_cap_beats_close_suggestion_tier1_without_close_button():
    """C6.2: vượt ngân sách LLM ngày thì bộ trích tất định điền slot thay LLM; cụm vẫn về người, không gợi ý đóng."""
    decision = route(_verdict(_family_close), CAPPED)

    assert (decision.route, decision.rule_applied) == (Route.TIER1, RoutingRule.COST_CAP)
    assert not decision.close_suggestion
    assert _rule(_verdict(_family_tp), CAPPED) == (Route.TIER1, RoutingRule.COST_CAP)  # cũng trước default


@pytest.mark.parametrize(
    ("mutate", "ctx", "expected"),
    [
        pytest.param(None, CAPPED, RoutingRule.APPROVAL_ACTION, id="approval-action"),
        pytest.param(_family_close, RoutingContext(rule_level=5, injection_suspect=True, cost_capped=True),
                     RoutingRule.INJECTION_SUSPECT, id="injection"),
        pytest.param(_family_tp, RoutingContext(rule_level=12, cost_capped=True), RoutingRule.HIGH_SEVERITY,
                     id="high-severity"),
        pytest.param(lambda d: (_family_tp(d), d.update(verifier="fail")), CAPPED, RoutingRule.NEEDS_EVIDENCE,
                     id="needs-evidence"),
    ],
)  # fmt: skip
def test_cost_cap_does_not_override_tier2_rules(mutate, ctx, expected):
    assert _rule(_verdict(mutate), ctx) == (Route.TIER2, expected)


def test_cost_cap_after_out_of_family_low_confidence():
    verdict = _verdict(_oof("TP", 0.5), name="verdict.out_of_family.valid.json")

    assert _rule(verdict, CAPPED)[1] is RoutingRule.OUT_OF_FAMILY_LOW_CONFIDENCE
    oof_fp = _verdict(_oof("FP", 0.95), name="verdict.out_of_family.valid.json")
    assert _rule(oof_fp, CAPPED) == (Route.TIER1, RoutingRule.COST_CAP)


def test_rule6_default_tier1_without_close_button():
    decision = route(_verdict(_family_tp), LOW)

    assert (decision.route, decision.rule_applied) == (Route.TIER1, RoutingRule.DEFAULT)
    assert not decision.close_suggestion


# ----------------------------------------------------------------- ngoài family không bao giờ gợi ý đóng
@pytest.mark.parametrize("confidence", [0.95, 0.3])
def test_out_of_family_fp_falls_to_rule6_never_close(confidence):
    verdict = _verdict(_oof("FP", confidence), name="verdict.out_of_family.valid.json")

    assert _rule(verdict) == (Route.TIER1, RoutingRule.DEFAULT)


def test_invalid_out_of_family_close_verdict_still_not_suggested_for_close():
    """Phòng thủ nhiều lớp: verdict sai hợp đồng (ngoài family + cờ đóng) vẫn không được gợi ý đóng."""
    bad = _example("invalid/verdict.out_of_family_close.json")
    assert validate(bad, "verdict") != []

    assert route(bad, LOW).rule_applied is not RoutingRule.CLOSE_SUGGESTION


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: d["fact_slots"]["source_class"].update(evidence=[]), id="decisive-slot-no-evidence"),
        pytest.param(lambda d: d.update(fact_slots={}), id="no-slots"),
    ],
)
def test_close_requires_evidence_on_every_decisive_slot(mutate):
    verdict = _verdict(_family_close)
    mutate(verdict)  # vượt qua schema có chủ đích: routing không tin cờ của agent

    assert route(verdict, LOW).rule_applied is RoutingRule.DEFAULT


# ----------------------------------------------------------------- thứ tự và biên
def test_first_matching_rule_wins():
    needs_evidence_with_block = _verdict(
        lambda d: d.update(label="NEEDS_EVIDENCE", priority=None, downgraded_from="TP")
    )
    high_level_close = _verdict(_family_close)

    assert _rule(needs_evidence_with_block) == (Route.TIER2, RoutingRule.APPROVAL_ACTION)
    assert _rule(high_level_close, RoutingContext(rule_level=12, decisive_slots=DECISIVE))[1] is (
        RoutingRule.HIGH_SEVERITY
    )


@pytest.mark.parametrize(
    "level,expected",
    [(6, RoutingRule.CLOSE_SUGGESTION), (7, RoutingRule.DEFAULT), (11, RoutingRule.DEFAULT)],
)
def test_close_only_below_level_7(level, expected):
    ctx = RoutingContext(rule_level=level, decisive_slots=DECISIVE)

    assert route(_verdict(_family_close), ctx).rule_applied is expected


@pytest.mark.parametrize("level,expected", [(11, Route.TIER1), (12, Route.TIER2)])
def test_tier2_from_level_12(level, expected):
    assert route(_verdict(_family_tp), RoutingContext(rule_level=level)).route is expected


@pytest.mark.parametrize(
    "confidence,expected", [(0.7, RoutingRule.DEFAULT), (0.6999, RoutingRule.OUT_OF_FAMILY_LOW_CONFIDENCE)]
)
def test_confidence_threshold_is_strict(confidence, expected):
    verdict = _verdict(_oof("TP", confidence), name="verdict.out_of_family.valid.json")

    assert route(verdict, LOW).rule_applied is expected


def test_one_tactic_is_not_an_attack_chain():
    ctx = RoutingContext(rule_level=5, incident_tactics=frozenset({"TA0043"}))

    assert route(_verdict(_family_tp), ctx).rule_applied is RoutingRule.DEFAULT


def test_non_decisive_unresolved_slot_does_not_block_close():
    verdict = _verdict(_family_close)
    verdict["fact_slots"]["extra"] = {"value": "UNRESOLVED", "evidence": []}

    assert route(verdict, LOW).rule_applied is RoutingRule.CLOSE_SUGGESTION
    # Không có policy (decisive_slots = None): mọi slot coi là quyết định, nên phải vào Tier-2.
    assert route(verdict, RoutingContext(rule_level=5)).rule_applied is RoutingRule.NEEDS_EVIDENCE


# ----------------------------------------------------------------- ngưỡng và hợp đồng
def test_thresholds_are_configurable_and_recorded():
    strict = RoutingThresholds(out_of_family_min_confidence=0.9)
    verdict = _verdict(_oof("BTP", 0.82), name="verdict.out_of_family.valid.json")

    assert route(verdict, LOW).rule_applied is RoutingRule.DEFAULT
    decision = route(verdict, LOW, strict)
    assert decision.rule_applied is RoutingRule.OUT_OF_FAMILY_LOW_CONFIDENCE
    assert decision.to_contract()["thresholds"]["out_of_family_min_confidence"] == 0.9


@pytest.mark.parametrize(
    "mutate,ctx",
    [
        pytest.param(None, LOW, id="approval"),
        pytest.param(_family_close, LOW, id="close"),
        pytest.param(_family_tp, LOW, id="default"),
        pytest.param(_family_tp, RoutingContext(rule_level=5, injection_suspect=True), id="injection"),
    ],
)
def test_output_matches_contract(mutate, ctx):
    verdict = _verdict(mutate)
    out = route(verdict, ctx).to_contract()

    assert validate(out, "routing_decision") == []
    assert (out["run_id"], out["cluster_id"]) == (verdict["run_id"], verdict["cluster_id"])


def test_rule_table_matches_contract_and_spec_order():
    schema = json.loads((CONTRACTS_DIR / "routing_decision.json").read_text(encoding="utf-8"))
    tier1 = set(schema["if"]["properties"]["rule_applied"]["enum"])

    assert [r for r, *_ in RULES] == list(RoutingRule) == schema["properties"]["rule_applied"]["enum"]
    assert {str(r) for r, dest, _ in RULES if dest is Route.TIER1} == tier1
    assert RULES[-1][0] is RoutingRule.DEFAULT


# ----------------------------------------------------------------- build_context
def _alert(level: int, injection: bool = False) -> dict[str, Any]:
    return {"rule": {"level": level}, "injection_suspect": injection}


def test_build_context_from_alerts_incident_and_policy():
    ctx = build_context(
        [_alert(5), _alert(6, injection=True)],
        incident_tactics=["TA0043", "TA0004", "TA0043", ""],
        policy={"decisive_slots": ["source_class"]},
    )

    assert ctx == RoutingContext(
        rule_level=6,
        incident_tactics=frozenset({"TA0043", "TA0004"}),
        injection_suspect=True,
        decisive_slots=frozenset({"source_class"}),
    )
    assert build_context([_alert(3)]).decisive_slots is None
    with pytest.raises(ValueError):
        build_context([])
