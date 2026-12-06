"""Quyết định của analyst trên kết quả triage (C2.2): chấp nhận, sửa verdict, escalate. Mọi thao tác ghi feedback."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from src.api.auth.deps import CurrentUser, require
from src.api.auth.rbac import Permission
from src.api.review.rules import DecisionError, DecisionRequest, QueueState, effective_queue, plan_decision
from src.api.review.schemas import DecisionIn, DecisionOut, FeedbackStat
from src.api.triage.deps import get_triage_repository, get_triage_service
from src.api.triage.repository import DecisionConflictError, TriageRepository
from src.api.triage.service import ClusterNotFoundError, TriageService

router = APIRouter(tags=["review"])


@router.post(
    "/clusters/{cluster_id}/decision",
    response_model=DecisionOut,
    summary="Quyết định của analyst: accept / override (bắt buộc lý do) / escalate; ghi feedback + audit",
    responses={403: {"description": "Cụm ở hàng đợi Tier-2 mà người gọi là Tier-1"},
               409: {"description": "Chưa triage, kết quả đã đổi, hoặc cụm đã có quyết định"},
               422: {"description": "Quyết định không hợp lệ với verdict (ví dụ chấp nhận NEEDS_EVIDENCE)"}},
)  # fmt: skip
def decide(
    cluster_id: str,
    body: DecisionIn,
    user: CurrentUser = Depends(require(Permission.VERDICT_REVIEW)),
    service: TriageService = Depends(get_triage_service),
    repo: TriageRepository = Depends(get_triage_repository),
) -> DecisionOut:
    try:
        service.cluster(cluster_id)
    except ClusterNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có cụm") from exc
    entry = repo.latest_for(cluster_id)
    state = (
        QueueState(
            run_id=entry["verdict"]["run_id"],
            verdict_id=entry["verdict_id"],
            label=entry["verdict"]["label"],
            priority=entry["verdict"]["priority"],
            route=entry["routing"]["route"],
            queue_status=entry["queue_status"],
        )
        if entry
        else None
    )
    request = DecisionRequest(body.run_id, body.action, body.label, body.priority, body.reason)
    try:
        plan = plan_decision(state, request, user.role)
        assert state is not None
        saved = repo.decide(cluster_id, state.verdict_id, plan, user.actor)
    except DecisionError as exc:
        raise HTTPException(exc.status_code, str(exc)) from exc
    except DecisionConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    return DecisionOut(
        cluster_id=cluster_id,
        queue_status=saved["queue_status"],
        queue=effective_queue(saved["routing"]["route"], saved["queue_status"]),
        decision=saved["decision"],
    )


@router.get(
    "/feedback/stats",
    response_model=list[FeedbackStat],
    summary="Override rate theo family / rule (MVP 6.11): policy nào cần chỉnh",
)
def feedback_stats(
    _: CurrentUser = Depends(require(Permission.EVAL_READ)),
    repo: TriageRepository = Depends(get_triage_repository),
) -> list[FeedbackStat]:
    out = []
    for row in repo.feedback_stats():
        final = row["accept"] + row["override"]
        out.append(FeedbackStat(**row, override_rate=round(row["override"] / final, 4) if final else None))
    return out
