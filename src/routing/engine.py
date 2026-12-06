"""Routing engine (C1.4): Verdict → hàng đợi Tier-1 hay Tier-2 (MVP mục 4).

Quy tắc áp dụng theo thứ tự, khớp quy tắc đầu tiên thì dừng. Bảng `RULES` dưới đây là nơi duy nhất
quyết định thứ tự; tài liệu và lý do từng quy tắc: docs/routing.md. Hợp đồng đầu ra:
contracts/routing_decision.json. Không gọi LLM, không đọc DB: hàm thuần, chạy được trên JSONL của eval.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any

SCHEMA_VERSION = "1"
UNRESOLVED = "UNRESOLVED"
APPROVAL_ACTIONS = frozenset({"block_ip", "lock_account"})


class Route(StrEnum):
    TIER1 = "tier1"
    TIER2 = "tier2"


class RoutingRule(StrEnum):
    APPROVAL_ACTION = "approval_action"  # 1: chặn IP / khoá tài khoản, bắt buộc Tier-2 duyệt
    INJECTION_SUSPECT = "injection_suspect"  # MVP 9: cờ injection_suspect buộc Tier-2
    HIGH_SEVERITY = "high_severity"  # 2: rule.level cao, sự cố nhiều tactic, priority CRITICAL
    NEEDS_EVIDENCE = "needs_evidence"  # 3: NEEDS_EVIDENCE, Verifier fail, slot quyết định UNRESOLVED
    OUT_OF_FAMILY_LOW_CONFIDENCE = "out_of_family_low_confidence"  # 4
    COST_CAP = "cost_cap"  # C6.2: vượt ngân sách LLM ngày, slot do bộ trích tất định điền; về người, không gợi ý đóng
    CLOSE_SUGGESTION = "close_suggestion"  # 5: gợi ý đóng, một click xác nhận
    DEFAULT = "default"  # 6: còn lại


@dataclass(frozen=True)
class RoutingThresholds:
    """Ngưỡng khởi điểm theo MVP mục 4; hiệu chỉnh cuối Sprint 2 (admin, quyền routing:configure)."""

    tier2_min_rule_level: int = 12
    min_incident_tactics: int = 2
    out_of_family_min_confidence: float = 0.7
    close_max_rule_level: int = 7

    def as_dict(self) -> dict[str, int | float]:
        return asdict(self)


DEFAULT_THRESHOLDS = RoutingThresholds()


@dataclass(frozen=True)
class RoutingContext:
    """Dữ kiện ngoài Verdict mà routing cần. Dựng bằng `build_context`."""

    rule_level: int
    incident_tactics: frozenset[str] = frozenset()
    injection_suspect: bool = False
    # Slot quyết định của family policy. None = không có policy: coi mọi slot là quyết định (an toàn hơn).
    decisive_slots: frozenset[str] | None = None
    # C6.2: API đã vượt trần chi phí LLM ngày nên chạy pipeline bằng bộ trích tất định thay cho LLM.
    cost_capped: bool = False
    # A2b: các dòng gợi ý đóng của policy ÁP CHO RULE của cụm, {số dòng: (điều kiện slot trong `when`, slot trong `requires_resolved`)}.
    # None = không có bảng entailment để đối chiếu.
    closing_rows: Mapping[int, tuple[Mapping[str, Any], tuple[str, ...]]] | None = field(default=None, hash=False)


@dataclass(frozen=True)
class RoutingDecision:
    run_id: str
    cluster_id: str
    route: Route
    rule_applied: RoutingRule
    thresholds: RoutingThresholds = field(default=DEFAULT_THRESHOLDS)

    @property
    def close_suggestion(self) -> bool:
        """UI chỉ hiện nút xác nhận đóng một click khi quy tắc 5 khớp."""
        return self.rule_applied is RoutingRule.CLOSE_SUGGESTION

    def to_contract(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "cluster_id": self.cluster_id,
            "route": str(self.route),
            "rule_applied": str(self.rule_applied),
            "thresholds": self.thresholds.as_dict(),
        }


# ----------------------------------------------------------------- điều kiện từng quy tắc
Verdict = Mapping[str, Any]
Condition = Callable[[Verdict, RoutingContext, RoutingThresholds], bool]


def _decisive(verdict: Verdict, ctx: RoutingContext) -> dict[str, Mapping[str, Any]]:
    slots = verdict.get("fact_slots") or {}
    if ctx.decisive_slots is None:
        return dict(slots)
    return {name: slot for name, slot in slots.items() if name in ctx.decisive_slots}


def _approval_action(v: Verdict, ctx: RoutingContext, t: RoutingThresholds) -> bool:
    return v["recommended_action"]["type"] in APPROVAL_ACTIONS


def _injection_suspect(v: Verdict, ctx: RoutingContext, t: RoutingThresholds) -> bool:
    return ctx.injection_suspect


def _high_severity(v: Verdict, ctx: RoutingContext, t: RoutingThresholds) -> bool:
    return (
        ctx.rule_level >= t.tier2_min_rule_level
        or len(ctx.incident_tactics) >= t.min_incident_tactics
        or v.get("priority") == "CRITICAL"
    )


def _needs_evidence(v: Verdict, ctx: RoutingContext, t: RoutingThresholds) -> bool:
    return (
        v["label"] == "NEEDS_EVIDENCE"
        or v["verifier"] == "fail"
        or bool(v.get("unanswered_required"))
        or any(slot.get("value") == UNRESOLVED for slot in _decisive(v, ctx).values())
    )


def _out_of_family_low_confidence(v: Verdict, ctx: RoutingContext, t: RoutingThresholds) -> bool:
    confidence = v.get("confidence")
    return (
        v["path"] == "out_of_family"
        and v["label"] in ("TP", "BTP")
        and (confidence is None or confidence < t.out_of_family_min_confidence)
    )


def _cost_cap(v: Verdict, ctx: RoutingContext, t: RoutingThresholds) -> bool:
    return ctx.cost_capped


def _matched_row_holds(v: Verdict, ctx: RoutingContext) -> bool:
    """A2b: `matched_row` phải là một dòng gợi ý đóng, giá trị slot của verdict phải thỏa `when` của dòng đó, và mọi slot
    trong `requires_resolved` phải có giá trị và bằng chứng. Không tin số dòng do verdict tự khai."""
    if ctx.closing_rows is None:
        return True
    row = ctx.closing_rows.get(v.get("matched_row"))
    if row is None:
        return False
    when, required = row
    slots = v.get("fact_slots") or {}
    values = {name: (slots.get(name) or {}).get("value", UNRESOLVED) for name in (*when, *required)}
    return all(values[name] in (cond if isinstance(cond, list) else [cond]) for name, cond in when.items()) and all(
        values[name] != UNRESOLVED and bool(slots[name].get("evidence")) for name in required
    )


def _close_suggestion(v: Verdict, ctx: RoutingContext, t: RoutingThresholds) -> bool:
    # Không chỉ tin cờ của agent: kiểm lại từng điều kiện của R12 và MVP mục 4.
    # Rule ngoài family không bao giờ được gợi ý đóng; cụm FP của nó rơi vào quy tắc 6.
    decisive = _decisive(v, ctx)
    return (
        v["close_suggestion_allowed"] is True
        and v["path"] == "family"
        and v["label"] in ("FP", "BTP")
        and v["verifier"] == "pass"
        and v["recommended_action"]["type"] == "close"
        and bool(decisive)
        and all(slot.get("evidence") for slot in decisive.values())
        and _matched_row_holds(v, ctx)
        and ctx.rule_level < t.close_max_rule_level
    )


def _always(v: Verdict, ctx: RoutingContext, t: RoutingThresholds) -> bool:
    return True


RULES: tuple[tuple[RoutingRule, Route, Condition], ...] = (
    (RoutingRule.APPROVAL_ACTION, Route.TIER2, _approval_action),
    (RoutingRule.INJECTION_SUSPECT, Route.TIER2, _injection_suspect),
    (RoutingRule.HIGH_SEVERITY, Route.TIER2, _high_severity),
    (RoutingRule.NEEDS_EVIDENCE, Route.TIER2, _needs_evidence),
    (RoutingRule.OUT_OF_FAMILY_LOW_CONFIDENCE, Route.TIER2, _out_of_family_low_confidence),
    (RoutingRule.COST_CAP, Route.TIER1, _cost_cap),
    (RoutingRule.CLOSE_SUGGESTION, Route.TIER1, _close_suggestion),
    (RoutingRule.DEFAULT, Route.TIER1, _always),
)


def route(
    verdict: Verdict, context: RoutingContext, thresholds: RoutingThresholds = DEFAULT_THRESHOLDS
) -> RoutingDecision:
    """Verdict (đã hợp lệ theo contracts/verdict.json) → RoutingDecision."""
    for rule, destination, condition in RULES:
        if condition(verdict, context, thresholds):
            return RoutingDecision(verdict["run_id"], verdict["cluster_id"], destination, rule, thresholds)
    raise AssertionError("quy tắc default luôn khớp")  # pragma: no cover


def _closing_rows(
    policy: Mapping[str, Any] | None, rule_ids: set[str]
) -> dict[int, tuple[Mapping[str, Any], tuple[str, ...]]] | None:
    """Dòng gợi ý đóng dùng được cho cụm có các rule `rule_ids`; dòng giới hạn `when.rule_id` khác rule của cụm bị bỏ."""
    if policy is None or "entailment" not in policy:
        return None
    rows = {}
    for number, row in enumerate(policy["entailment"], start=1):
        if not row.get("close_suggestion"):
            continue
        limit = row["when"].get("rule_id")
        if limit is not None and not rule_ids <= set(limit if isinstance(limit, list) else [limit]):
            continue
        conditions = {name: cond for name, cond in row["when"].items() if name != "rule_id"}
        rows[number] = (conditions, tuple(row.get("requires_resolved", ())))
    return rows


def build_context(
    alerts: Iterable[Mapping[str, Any]],
    *,
    incident_tactics: Iterable[str] = (),
    policy: Mapping[str, Any] | None = None,
) -> RoutingContext:
    """Dựng RoutingContext từ NormalizedAlert của cụm, tactic của sự cố (Correlation) và family policy.

    Một cụm có cùng rule.id nên cùng rule.level; vẫn lấy max để không phụ thuộc giả định đó.
    """
    alerts = list(alerts)
    if not alerts:
        raise ValueError("cụm không có alert nào")
    return RoutingContext(
        rule_level=max(int(a["rule"]["level"]) for a in alerts),
        incident_tactics=frozenset(t for t in incident_tactics if t),
        injection_suspect=any(a.get("injection_suspect") is True for a in alerts),
        decisive_slots=frozenset(policy["decisive_slots"]) if policy is not None else None,
        closing_rows=_closing_rows(policy, {str(a["rule"].get("id")) for a in alerts}),
    )
