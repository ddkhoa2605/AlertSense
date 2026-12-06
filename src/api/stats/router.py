"""GET /stats/overview: số liệu tổng hợp cho trang tổng quan (thay cho việc UI tải từng trang /clusters để đếm).
GET /stats/coverage: độ phủ của cấu hình đang chạy (2b.4)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status

from src.api.auth.deps import CurrentUser, require
from src.api.auth.rbac import Permission
from src.api.policy.deps import get_synced_service
from src.api.stats.coverage import build_coverage, load_suppression_rules
from src.api.stats.overview import build_overview
from src.api.stats.schemas import CoverageReport, Overview
from src.api.triage.deps import get_triage_repository
from src.api.triage.repository import TriageRepository
from src.api.triage.service import TriageService

router = APIRouter(prefix="/stats", tags=["stats"])


def get_suppression_rules() -> dict[str, str]:
    return load_suppression_rules()


def _check_scenario(service: TriageService, scenario: str | None) -> None:
    if scenario is not None and scenario not in {c["scenario"] for c in service.clusters()}:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có kịch bản này trong dữ liệu đã nạp")


@router.get("/overview", response_model=Overview, summary="Tổng quan: lượng alert theo thời gian / level / rule / host, triage, hàng đợi")
def overview(
    scenario: str | None = Query(None, description="Một kịch bản đã nạp; bỏ trống là mọi kịch bản"),
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_synced_service),
    repo: TriageRepository = Depends(get_triage_repository),
) -> Overview:
    _check_scenario(service, scenario)
    return Overview(**build_overview(service, repo.latest(), scenario))


@router.get("/coverage", response_model=CoverageReport,
            summary="Độ phủ: mỗi cụm đi family / suppression / template hay chưa có đường điều tra")  # fmt: skip
def coverage(
    scenario: str | None = Query(None, description="Một kịch bản đã nạp; bỏ trống là mọi kịch bản"),
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_synced_service),
    suppression: dict[str, str] = Depends(get_suppression_rules),
) -> CoverageReport:
    _check_scenario(service, scenario)
    return CoverageReport(**build_coverage(service, scenario, suppression))
