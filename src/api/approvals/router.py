"""Hàng đợi duyệt hành động (C6.3): xem approval, Tier-2 duyệt / từ chối chặn IP và khoá tài khoản.

Duyệt chỉ ghi nhận quyết định của người (có audit), KHÔNG thực thi chặn IP hay khoá tài khoản: AlertSense chưa nối
SOAR / firewall, analyst tự làm theo quy trình của SOC.
"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status

from src.api.approvals.deps import get_approval_repository
from src.api.approvals.repository import ApprovalConflictError, ApprovalRepository
from src.api.approvals.schemas import ApprovalDecisionIn, ApprovalOut
from src.api.auth.deps import CurrentUser, get_current_user, require
from src.api.auth.rbac import Permission, has_permission

router = APIRouter(prefix="/approvals", tags=["approvals"])

# Quyền cần để quyết định theo required_tier: Tier-2 dùng `action:approve` (Tier-1 không có).
_TIER_PERMISSION = {"tier2": Permission.ACTION_APPROVE, "tier1": Permission.VERDICT_REVIEW}


@router.get("", response_model=list[ApprovalOut], summary="Danh sách approval theo trạng thái, cũ nhất trước")
def list_approvals(
    status_: Literal["pending", "approved", "rejected"] = Query("pending", alias="status"),
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    repo: ApprovalRepository = Depends(get_approval_repository),
) -> list[ApprovalOut]:
    return [ApprovalOut(**a) for a in repo.list(status_)]


@router.post(
    "/{approval_id}/decision",
    response_model=ApprovalOut,
    summary="Duyệt / từ chối hành động (từ chối bắt buộc lý do); có audit, không thực thi chặn / khoá",
    responses={403: {"description": "Approval cần Tier-2 (action:approve) mà người gọi không có quyền"},
               404: {"description": "Không có approval"},
               409: {"description": "Approval đã được quyết định"}},
)  # fmt: skip
def decide(
    approval_id: int,
    body: ApprovalDecisionIn,
    user: CurrentUser = Depends(get_current_user),
    repo: ApprovalRepository = Depends(get_approval_repository),
) -> ApprovalOut:
    approval = repo.get(approval_id)
    if approval is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có approval")
    permission = _TIER_PERMISSION[approval["required_tier"]]
    if not has_permission(user.role, permission):
        who = "Tier-2" if approval["required_tier"] == "tier2" else "Tier-1"
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"Hành động {approval['action_type']} cần {who} duyệt (quyền {permission}); vai trò {user.role} không duyệt được",
        )
    if approval["status"] != "pending":
        raise HTTPException(status.HTTP_409_CONFLICT, f"Approval đã {approval['status']}")
    try:
        saved = repo.decide(
            approval_id, "approved" if body.decision == "approve" else "rejected", body.reason, user.actor
        )
    except ApprovalConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    return ApprovalOut(**saved)
