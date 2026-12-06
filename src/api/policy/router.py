"""Màn duyệt policy (6.8): Lead xem gợi ý siết sinh từ feedback và duyệt thành phiên bản mới.

Không có thao tác từ chối (chưa có bảng lưu): gợi ý không duyệt thì ở lại danh sách.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from src.api.auth.deps import CurrentUser, require
from src.api.auth.rbac import Permission
from src.api.policy import service as policy_service
from src.api.policy.deps import get_policy_repository, get_synced_service
from src.api.policy.repository import PolicyConflictError, PolicyRepository
from src.api.policy.schemas import PolicyApproveIn, PolicyApproveOut, PolicyReview
from src.api.triage.service import TriageService

router = APIRouter(prefix="/policies", tags=["policy"])


@router.get("/review", response_model=list[PolicyReview],
            summary="Policy đang chạy theo family, gợi ý siết từ feedback, lịch sử phiên bản, ô câu × rule")  # fmt: skip
def review(
    _: CurrentUser = Depends(require(Permission.POLICY_APPROVE)),
    service: TriageService = Depends(get_synced_service),
    repo: PolicyRepository = Depends(get_policy_repository),
) -> list[PolicyReview]:
    return [PolicyReview(**item) for item in policy_service.review(service, repo)]


@router.post(
    "/{family}/suggestions/{suggestion_id}/approve",
    response_model=PolicyApproveOut,
    summary="Duyệt một gợi ý: sinh lại từ feedback, ghi phiên bản mới (có audit), chạy ngay",
    responses={404: {"description": "Không có policy cho family này"},
               409: {"description": "Policy đã đổi version, gợi ý không còn, hoặc người khác vừa duyệt"}},
)  # fmt: skip
def approve(
    family: str,
    suggestion_id: str,
    body: PolicyApproveIn,
    user: CurrentUser = Depends(require(Permission.POLICY_APPROVE)),
    service: TriageService = Depends(get_synced_service),
    repo: PolicyRepository = Depends(get_policy_repository),
) -> PolicyApproveOut:
    try:
        saved = policy_service.approve(service, repo, family, suggestion_id, body.policy_version, user.actor)
    except policy_service.PolicyNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có policy cho family này") from exc
    except PolicyConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    return PolicyApproveOut(**saved)
