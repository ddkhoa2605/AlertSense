"""A3.2 (6.6): gợi ý sửa policy từ feedback của analyst. Chỉ gợi ý siết (không bao giờ nới), chỉ áp qua apply_suggestion."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from src.agents.triage.contracts import check_policy, validate
from src.agents.triage.entailment import evaluate
from src.agents.triage.policy import load_policies
from src.agents.triage.policy_suggest import SuggestionError, apply_suggestion, suggest

WS = load_policies()["web_scan"]
CLOSABLE_ROW = next(i for i, r in enumerate(WS["entailment"], 1) if r.get("close_suggestion"))  # BTP đóng được
TP_ROW = next(i for i, r in enumerate(WS["entailment"], 1) if r.get("verdict") == "TP")
_ID = iter(range(1, 10_000))


def _fb(action: str, label: str | None, row: int, *, version: int | None = None, family: str = "web_scan") -> dict[str, Any]:
    return {"id": next(_ID), "action": action, "human_label": label, "family": family, "policy_version": WS["version"] if version is None else version,
            "matched_row": row, "rule_id": "31101"}


def _overrides(n: int, label: str, row: int, **kw: Any) -> list[dict[str, Any]]:
    return [_fb("override", label, row, **kw) for _ in range(n)]


def test_closable_row_overridden_to_tp_suggests_no_longer_closable() -> None:
    feedback = [*_overrides(3, "TP", CLOSABLE_ROW), _fb("accept", None, CLOSABLE_ROW)]
    (s,) = suggest(feedback, WS)
    assert (s["family"], s["policy_version"], s["kind"]) == ("web_scan", WS["version"], "entailment_row")
    assert s["target"] == {"row": CLOSABLE_ROW} and s["proposed"] == {"close_suggestion": False}
    assert s["override_count"] == 3 and s["decisions"] == 4
    assert s["evidence_feedback_ids"] == [f["id"] for f in feedback if f["action"] == "override"]


def test_tp_row_overridden_to_benign_suggests_needs_evidence() -> None:
    (s,) = suggest(_overrides(3, "BTP", TP_ROW), WS)
    assert s["target"] == {"row": TP_ROW} and s["proposed"] == {"verdict": "NEEDS_EVIDENCE", "close_suggestion": False}


def test_too_few_overrides_yield_nothing() -> None:
    assert suggest(_overrides(2, "TP", CLOSABLE_ROW), WS) == []


def test_low_override_rate_yields_nothing() -> None:
    feedback = [*_overrides(3, "TP", CLOSABLE_ROW), *[_fb("accept", None, CLOSABLE_ROW) for _ in range(20)]]
    assert suggest(feedback, WS) == []


def test_overrides_that_do_not_question_the_row_are_ignored() -> None:
    """Dòng BTP bị sửa sang FP: vẫn là lành tính, không phải lý do ngừng cho đóng."""
    assert suggest(_overrides(5, "FP", CLOSABLE_ROW), WS) == []


def test_escalate_is_neither_accept_nor_override() -> None:
    feedback = [*_overrides(3, "TP", CLOSABLE_ROW), *[_fb("escalate", None, CLOSABLE_ROW) for _ in range(30)]]
    assert len(suggest(feedback, WS)) == 1


def test_other_versions_families_and_missing_rows_are_ignored() -> None:
    feedback = [*_overrides(3, "TP", CLOSABLE_ROW, version=WS["version"] + 1), *_overrides(3, "TP", CLOSABLE_ROW, family="privilege_escalation"),
                *_overrides(3, "TP", len(WS["entailment"])),  # dòng otherwise: không có gì để siết
                {**_fb("override", "TP", CLOSABLE_ROW), "matched_row": None}]
    assert suggest(feedback, WS) == []


def test_thresholds_are_configurable() -> None:
    assert len(suggest(_overrides(2, "TP", CLOSABLE_ROW), WS, min_overrides=2)) == 1


def test_suggestion_id_is_deterministic_and_distinguishes_suggestions() -> None:
    feedback = [*_overrides(3, "TP", CLOSABLE_ROW), *_overrides(3, "BTP", TP_ROW)]
    first, second = suggest(feedback, WS), suggest(list(reversed(feedback)), WS)
    assert {s["suggestion_id"] for s in first} == {s["suggestion_id"] for s in second}
    assert len({s["suggestion_id"] for s in first}) == 2


# --- apply ------------------------------------------------------------------------------------------------------


def test_apply_suggestion_bumps_version_and_validates() -> None:
    (s,) = suggest(_overrides(3, "TP", CLOSABLE_ROW), WS)
    before = copy.deepcopy(WS)
    new = apply_suggestion(WS, s)
    assert WS == before  # không sửa policy gốc
    assert new["version"] == WS["version"] + 1
    assert new["entailment"][CLOSABLE_ROW - 1]["close_suggestion"] is False
    assert validate(new, "family_policy") == [] and check_policy(new) == []
    slots = {"scan_activity_same_source": "NONE", "scanner_signature": "NONE", "scan_breadth": "NARROW",
             "source_host_breadth": "NARROW", "request_explained": "APP_BEHAVIOR", "web_followup": "NONE",
             "probe_paths": "NO_PROBE", "source_peer_breadth": "NARROW"}  # v4 (4.4c): q7, v6 (W5): q9 là điều kiện đóng
    assert evaluate(WS, "31101", slots).close_suggestion_allowed is True
    assert evaluate(new, "31101", slots).close_suggestion_allowed is False  # cùng bằng chứng, nay không tự đóng được


def test_apply_tp_row_suggestion_validates() -> None:
    (s,) = suggest(_overrides(3, "BTP", TP_ROW), WS)
    new = apply_suggestion(WS, s)
    assert new["entailment"][TP_ROW - 1]["verdict"] == "NEEDS_EVIDENCE"
    assert validate(new, "family_policy") == [] and check_policy(new) == []


@pytest.mark.parametrize("change, match", [
    ({"policy_version": WS["version"] + 1}, "phiên bản"),
    ({"family": "privilege_escalation"}, "family"),
    ({"target": {"row": 99}}, "dòng"),
    ({"target": {"row": 0}}, "dòng"),
    ({"kind": "allowlist"}, "kind"),
    ({"proposed": {"close_suggestion": True}}, "siết"),                          # nới: không bao giờ
    ({"proposed": {"verdict": "BTP"}}, "siết"),
    ({"proposed": {"verdict": "TP", "close_suggestion": False}}, "siết"),
    ({"proposed": {"note": "x"}}, "siết"),
])
def test_apply_rejects_stale_wrong_or_loosening_suggestions(change: dict[str, Any], match: str) -> None:
    (s,) = suggest(_overrides(3, "TP", CLOSABLE_ROW), WS)
    with pytest.raises(SuggestionError, match=match):
        apply_suggestion(WS, {**s, **change})


def test_apply_rejects_the_otherwise_row() -> None:
    (s,) = suggest(_overrides(3, "TP", CLOSABLE_ROW), WS)
    with pytest.raises(SuggestionError, match="otherwise"):
        apply_suggestion(WS, {**s, "target": {"row": len(WS["entailment"])}})
