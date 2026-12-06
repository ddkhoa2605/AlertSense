"""Bảng entailment của FamilyPolicy (đặc tả MVP 6.8): code thuần, không gọi LLM, không I/O.

Verdict của rule thuộc family do hàm này quyết định từ giá trị slot; LLM (nếu có) chỉ điền slot.

Quy tắc, theo `contracts/family_policy.schema.json`:
- Duyệt dòng từ trên xuống, dừng ở dòng khớp đầu tiên; `matched_row` đếm từ 1.
- `when`: mọi điều kiện phải cùng đúng (AND). Slot không nêu thì không xét. `rule_id` giới hạn dòng cho một số rule.
- `requires_resolved` (A2b): các slot này phải khác UNRESOLVED thì dòng mới khớp.
- `UNRESOLVED` không khớp điều kiện nào (schema cấm dùng nó trong `when`), nên slot quyết định thiếu bằng chứng
  làm dòng TP / FP / BTP không khớp và verdict rơi xuống dòng `otherwise` (NEEDS_EVIDENCE).
- Dữ liệu sai thì raise, không đoán: slot không có trong policy, slot không áp cho rule, giá trị ngoài `values`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

UNRESOLVED = "UNRESOLVED"


@dataclass(frozen=True)
class Decision:
    label: str  # TP | FP | BTP | NEEDS_EVIDENCE
    priority: str | None  # CRITICAL | HIGH | LOW | None
    matched_row: int  # đếm từ 1
    close_suggestion_allowed: bool  # theo dòng entailment; pipeline còn phải AND với verifier = pass
    note: str | None = None


def _as_list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list | tuple) else [value]


def applicable_slots(policy: Mapping[str, Any], rule_id: str) -> list[str]:
    """Slot áp cho rule này: không khai báo `rule_ids` (mọi rule của family) hoặc có chứa rule."""
    return [
        name
        for name, slot in policy["fact_slots"].items()
        if not slot.get("rule_ids") or rule_id in slot["rule_ids"]
    ]


def check_slots(policy: Mapping[str, Any], rule_id: str, slots: Mapping[str, str]) -> None:
    applicable = set(applicable_slots(policy, rule_id))
    for name, value in slots.items():
        if name not in policy["fact_slots"]:
            raise ValueError(f"slot {name!r} không có trong policy {policy['family']}")
        if name not in applicable:
            raise ValueError(f"slot {name!r} không áp cho rule {rule_id} của policy {policy['family']}")
        if value != UNRESOLVED and value not in policy["fact_slots"][name]["values"]:
            raise ValueError(f"slot {name} = {value!r} ngoài values {policy['fact_slots'][name]['values']}")


def evaluate(policy: Mapping[str, Any], rule_id: str, slots: Mapping[str, str]) -> Decision:
    """Dòng entailment khớp đầu tiên với `slots` ({slot: giá trị hoặc UNRESOLVED}) của một cụm thuộc `rule_id`."""
    check_slots(policy, rule_id, slots)
    for number, row in enumerate(policy["entailment"], start=1):
        if "otherwise" in row:
            return Decision(row["otherwise"], row.get("priority"), number, False, row.get("note"))
        if all(_matches(key, cond, rule_id, slots) for key, cond in row["when"].items()) and all(
            slots.get(name, UNRESOLVED) != UNRESOLVED for name in row.get("requires_resolved", ())
        ):
            return Decision(
                row["verdict"],
                row.get("priority"),
                number,
                bool(row.get("close_suggestion", False)),
                row.get("note"),
            )
    raise ValueError("entailment không có dòng otherwise (check_policy phải bắt trước)")  # pragma: no cover


def _matches(key: str, cond: Any, rule_id: str, slots: Mapping[str, str]) -> bool:
    if key == "rule_id":
        return rule_id in _as_list(cond)
    return slots.get(key, UNRESOLVED) in _as_list(cond)
