"""Luật quyết định của analyst (C2.2, MVP mục 4 "Luồng thao tác"): chấp nhận / sửa verdict (bắt buộc lý do) / escalate.

Hàm thuần, không đọc DB: router lấy trạng thái hàng đợi từ repository, `plan_decision` kiểm và trả việc cần ghi.
DB kiểm lại các ràng buộc của bảng `feedback` (nhãn khi override, priority của TP) ở lớp sau.

Hàng đợi hiệu lực: cụm đã escalate nằm ở Tier-2 dù routing ban đầu là Tier-1 (`effective_queue`). Routing
(`routing_decisions`) là quyết định của engine, không sửa; escalate chỉ đổi `clusters.queue_status`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from src.api.auth.rbac import Permission, Role, has_permission

Action = Literal["accept", "override", "escalate"]
QueueStatus = Literal["new", "in_review", "escalated", "closed"]
HUMAN_LABELS = ("TP", "FP", "BTP")
PRIORITIES = ("CRITICAL", "HIGH", "LOW")


class DecisionError(Exception):
    """Quyết định không hợp lệ; `status_code` là mã HTTP router trả về."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class QueueState:
    """Kết quả triage mới nhất của cụm và trạng thái hàng đợi."""

    run_id: str
    verdict_id: int | str
    label: str  # TP | FP | BTP | NEEDS_EVIDENCE
    priority: str | None
    route: str  # tier1 | tier2 (routing engine)
    queue_status: str


@dataclass(frozen=True)
class DecisionRequest:
    run_id: str
    action: Action
    label: str | None = None
    priority: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class DecisionPlan:
    """Việc cần ghi: một dòng `feedback` và đổi `queue_status` (chỉ khi trạng thái vẫn là `expected_status`)."""

    action: Action
    human_label: str | None
    human_priority: str | None
    reason: str | None
    new_status: QueueStatus
    expected_status: str


def effective_queue(route: str, queue_status: str) -> str:
    return "tier2" if queue_status == "escalated" else route


def plan_decision(state: QueueState | None, req: DecisionRequest, role: Role | str) -> DecisionPlan:
    if state is None:
        raise DecisionError(409, "Cụm chưa được triage: chạy triage trước khi quyết định")
    if req.run_id != state.run_id:
        raise DecisionError(409, "Cụm đã có kết quả triage mới hơn: tải lại trước khi quyết định")
    if state.queue_status == "closed":
        raise DecisionError(409, "Cụm đã có quyết định cuối")
    queue = effective_queue(state.route, state.queue_status)
    if queue == "tier2" and not has_permission(role, Permission.VERDICT_REVIEW_HIGH):
        raise DecisionError(403, "Cụm thuộc hàng đợi Tier-2: Tier-1 chỉ xem được")
    reason = (req.reason or "").strip() or None

    if req.action == "escalate":
        if not has_permission(role, Permission.ESCALATE):
            raise DecisionError(403, f"Vai trò {role} không có quyền escalate")
        if queue == "tier2":
            raise DecisionError(409, "Cụm đã ở hàng đợi Tier-2")
        return DecisionPlan("escalate", None, None, reason, "escalated", state.queue_status)

    if req.action == "accept":
        if state.label not in HUMAN_LABELS:
            raise DecisionError(422, "Verdict NEEDS_EVIDENCE không có nhãn để chấp nhận: sửa verdict hoặc escalate")
        if state.label == "TP" and state.priority is None:
            raise DecisionError(422, "Verdict TP thiếu priority: dùng sửa verdict để ghi priority")
        priority = state.priority if state.label == "TP" else None
        return DecisionPlan("accept", state.label, priority, reason, "closed", state.queue_status)

    # override: MVP mục 4 bắt buộc ghi lý do; lý do + dòng policy đã khớp là feedback cho C3.2
    if req.label not in HUMAN_LABELS:
        raise DecisionError(422, "Sửa verdict cần nhãn TP, FP hoặc BTP")
    if reason is None:
        raise DecisionError(422, "Sửa verdict phải ghi lý do")
    if req.label == "TP" and req.priority not in PRIORITIES:
        raise DecisionError(422, "Nhãn TP cần priority CRITICAL, HIGH hoặc LOW")
    if req.label != "TP" and req.priority is not None:
        raise DecisionError(422, f"Nhãn {req.label} không có priority")
    if (req.label, req.priority) == (state.label, state.priority if state.label == "TP" else None):
        raise DecisionError(422, "Nhãn giống verdict của agent: dùng chấp nhận")
    return DecisionPlan("override", req.label, req.priority, reason, "closed", state.queue_status)
