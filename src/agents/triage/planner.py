"""Planner (MVP 6.4): chọn câu hỏi của family áp cho một cụm và điền tham số.

Câu hỏi của family là câu hỏi cố định trong policy (D4–D5), không do LLM sinh: planner chỉ chọn câu áp cho
`rule_id` của cụm (`applies_to_rule_ids`, `fact_slots[*].rule_ids`) và thế placeholder bằng giá trị thật của
cụm và alert đại diện.

Placeholder rỗng (ví dụ `$cluster.key.src_ip` null với log PAM không có nguồn) thì **không gọi tool**: một
query với giá trị rỗng có thể trả NONE và bị hiểu nhầm thành "không có X" (D6). Câu hỏi đó được giữ lại với
`params = None` để pipeline ghi slot là UNRESOLVED và liệt kê vào `unanswered_required` nếu bắt buộc.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from src.agents.triage.entailment import UNRESOLVED, applicable_slots
from src.agents.triage.policy import select_family


@dataclass(frozen=True)
class PlannedQuestion:
    question_id: str  # <family>#<id>, duy nhất toàn hệ thống (D4)
    text: str
    required: bool
    slot: str
    tool: str
    query_template: str
    params: dict[str, Any] | None  # đã điền; None khi còn placeholder rỗng
    unresolved: tuple[str, ...]  # các placeholder rỗng
    value_map: dict[str, str] | None
    # Chỉ có ở câu hỏi của template ngoài family (D5): không có slot (`slot = ""`), có giả thuyết và cách diễn giải.
    hypothesis: str | None = None
    interpretation: dict[str, str] | None = None

    @property
    def runnable(self) -> bool:
        return self.params is not None


def resolve_placeholder(ref: str, cluster: Mapping[str, Any], alert: Mapping[str, Any]) -> Any | None:
    """`$cluster.key.src_ip` → giá trị; None nếu thiếu, rỗng hoặc không phải số / chuỗi."""
    root_name, _, path = ref.removeprefix("$").partition(".")
    current: Any = {"cluster": cluster, "alert": alert}.get(root_name)
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    if current is None or current == "" or isinstance(current, bool | list | dict):
        return None
    return current


def _fill_params(
    template_params: Mapping[str, Any], cluster: Mapping[str, Any], alert: Mapping[str, Any]
) -> tuple[dict[str, Any] | None, tuple[str, ...]]:
    """(tham số đã điền, các placeholder rỗng). Còn placeholder rỗng thì tham số là None: không gọi tool (D6)."""
    params: dict[str, Any] = {}
    unresolved: list[str] = []
    for name, value in template_params.items():
        if isinstance(value, str) and value.startswith("$"):
            resolved = resolve_placeholder(value, cluster, alert)
            if resolved is None:
                unresolved.append(value)
            else:
                params[name] = resolved
        else:
            params[name] = value
    return (None if unresolved else params), tuple(unresolved)


def _planned(q: Mapping[str, Any], policy: Mapping[str, Any], cluster: Mapping[str, Any], alert: Mapping[str, Any]) -> PlannedQuestion:
    params, unresolved = _fill_params(q["params"], cluster, alert)
    return PlannedQuestion(
        question_id=f"{policy['family']}#{q['id']}",
        text=q["text"],
        required=q["required"],
        slot=q["slot"],
        tool=q["tool"],
        query_template=q["query_template"],
        params=params,
        unresolved=unresolved,
        value_map=dict(q["value_map"]) if q.get("value_map") else None,
    )


def plan(cluster: Mapping[str, Any], alert: Mapping[str, Any], policy: Mapping[str, Any]) -> list[PlannedQuestion]:
    """Câu hỏi LƯỢT 1 (stage 1) của `policy` áp cho cụm. Cụm phải thuộc family này (chọn bằng `select_family`), nếu không là lỗi:
    hỏi family sai thì ra câu hỏi hợp lệ nhưng vô nghĩa. Câu stage 2 không có ở đây: xem `plan_follow_up`."""
    if select_family(cluster, {policy["family"]: policy}) is None:
        raise ValueError(f"cụm {cluster['cluster_id']} (rule {cluster['key']['rule_id']}) không thuộc {policy['family']}")
    rule_id = cluster["key"]["rule_id"]
    slots_for_rule = set(applicable_slots(policy, rule_id))
    planned: list[PlannedQuestion] = []
    for q in policy["questions"]:
        only = q.get("applies_to_rule_ids")
        if q.get("stage", 1) != 1 or (only and rule_id not in only) or q["slot"] not in slots_for_rule:
            continue
        planned.append(_planned(q, policy, cluster, alert))
    return planned


def plan_follow_up(
    cluster: Mapping[str, Any], alert: Mapping[str, Any], policy: Mapping[str, Any], slots: Mapping[str, str]
) -> list[PlannedQuestion]:
    """Câu hỏi LƯỢT 2 (stage 2, R36) mà `ask_when` khớp giá trị slot hiện tại `slots` ({slot: giá trị hoặc UNRESOLVED}).

    Mọi khoá của `ask_when` phải cùng khớp (AND); slot không có trong `slots` coi là UNRESOLVED. Cùng quy tắc áp dụng cho rule như
    `plan`. Câu hỏi do policy khai báo và Khoa duyệt: không có LLM nào chọn câu hỏi hay tham số.
    """
    rule_id = cluster["key"]["rule_id"]
    slots_for_rule = set(applicable_slots(policy, rule_id))
    follow: list[PlannedQuestion] = []
    for q in policy["questions"]:
        if q.get("stage", 1) != 2:
            continue
        only = q.get("applies_to_rule_ids")
        if (only and rule_id not in only) or q["slot"] not in slots_for_rule:
            continue
        if not all(slots.get(slot, UNRESOLVED) in values for slot, values in q["ask_when"].items()):
            continue
        follow.append(_planned(q, policy, cluster, alert))
    return follow


def plan_template(cluster: Mapping[str, Any], alert: Mapping[str, Any], template: Mapping[str, Any]) -> list[PlannedQuestion]:
    """Câu hỏi của template ngoài family (A2.1) cho một cụm; cùng quy tắc placeholder rỗng như `plan`."""
    planned: list[PlannedQuestion] = []
    for q in template["questions"]:
        params, unresolved = _fill_params(q["params"], cluster, alert)
        planned.append(
            PlannedQuestion(
                question_id=f"{template['template_id']}#{q['id']}",
                text=q["text"],
                required=q["required"],
                slot="",
                tool=q["tool"],
                query_template=q["query_template"],
                params=params,
                unresolved=unresolved,
                value_map=None,
                hypothesis=q["hypothesis"],
                interpretation=dict(q["interpretation"]),
            )
        )
    return planned
