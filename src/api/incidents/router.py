"""Sự cố (D2.1): cụm cùng một đợt tấn công, tactic theo kill-chain. Chỉ đọc; tính lúc dựng TriageService."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from src.api.auth.deps import CurrentUser, require
from src.api.auth.rbac import Permission
from src.api.incidents.schemas import IncidentCluster, IncidentDetail, IncidentStep, IncidentSummary
from src.api.policy.deps import get_synced_service
from src.api.triage.deps import get_triage_repository, get_triage_service
from src.api.triage.repository import TriageRepository
from src.api.triage.router import cluster_summary
from src.api.triage.service import TriageService
from src.correlation.engine import Incident

router = APIRouter(prefix="/incidents", tags=["incidents"])


def _iso(ts: Any) -> str:
    return ts.isoformat().replace("+00:00", "Z")


def _summary(inc: Incident, latest: dict[str, Any]) -> dict[str, Any]:
    return {
        "incident_id": inc.incident_id,
        "scenario": inc.scenario,
        "first_ts": _iso(inc.first_ts),
        "last_ts": _iso(inc.last_ts),
        "tactics": inc.tactics,
        "hosts": inc.hosts,
        "signal_count": len(inc.signal_clusters),
        "attached_count": len(inc.attached_clusters),
        "triaged": sum(cid in latest for cid in inc.cluster_ids),
    }


@router.get("", response_model=list[IncidentSummary], summary="Danh sách sự cố, nhiều tactic trước")
def list_incidents(
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_triage_service),
    repo: TriageRepository = Depends(get_triage_repository),
) -> list[IncidentSummary]:
    latest = repo.latest()
    return [IncidentSummary(**_summary(inc, latest)) for inc in service.incident_list()]


@router.get("/{incident_id}", response_model=IncidentDetail, summary="Chuỗi tactic của sự cố và các cụm theo từng bước")
def get_incident(
    incident_id: str,
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_synced_service),
    repo: TriageRepository = Depends(get_triage_repository),
) -> IncidentDetail:
    inc = service.incident(incident_id)
    if inc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có sự cố")
    latest = repo.latest()

    def summary(cid: str) -> dict[str, Any]:
        return cluster_summary(service.cluster(cid), service, latest.get(cid))

    signal = [IncidentCluster(**summary(cid), tactics=service.tactics_of(cid)) for cid in inc.signal_clusters]
    steps = [
        IncidentStep(tactic=t, clusters=sorted((c for c in signal if t in c.tactics), key=lambda c: c.first_ts))
        for t in inc.tactics
    ]
    attached = [summary(cid) for cid in inc.attached_clusters]
    return IncidentDetail(**_summary(inc, latest), steps=steps, attached=attached)
