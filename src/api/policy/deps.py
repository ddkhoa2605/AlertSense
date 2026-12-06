"""Dependency: kho policy trên kết nối của request, và TriageService đã đồng bộ bản policy Lead duyệt."""

from __future__ import annotations

from fastapi import Depends

from src.api.core.deps import get_connection
from src.api.policy.repository import PolicyRepository, PostgresPolicyRepository
from src.api.policy.service import sync_policies
from src.api.triage.deps import get_triage_service
from src.api.triage.service import TriageService


def get_policy_repository(conn=Depends(get_connection)) -> PolicyRepository:
    return PostgresPolicyRepository(conn)


def get_synced_service(
    service: TriageService = Depends(get_triage_service), repo: PolicyRepository = Depends(get_policy_repository)
) -> TriageService:
    """Dùng thay `get_triage_service` ở mọi endpoint có đọc policy (family của cụm, triage, độ phủ)."""
    sync_policies(service, repo)
    return service
