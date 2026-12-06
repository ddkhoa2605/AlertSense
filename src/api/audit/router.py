"""Audit log cho Tier-2 / Lead (quyền `audit:read`): ai triage, ai quyết định, ai xem giá trị gốc."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from src.api.audit.repository import AuditRepository, PostgresAuditRepository
from src.api.auth.deps import CurrentUser, require
from src.api.auth.rbac import Permission
from src.api.core.deps import get_connection

router = APIRouter(prefix="/audit", tags=["audit"])


class AuditEntry(BaseModel):
    id: int
    ts: str
    actor: str | None = Field(description="Email người thao tác; null khi hệ thống (script nạp dữ liệu)")
    actor_role: str | None
    action: str = Field(description="INSERT | UPDATE | DELETE | REVEAL")
    entity_type: str
    entity_id: str
    request_id: str | None
    before: dict[str, Any] | None = Field(description="Chỉ trường cho phép của bảng; UPDATE chỉ giữ trường đổi")
    after: dict[str, Any] | None


class AuditPage(BaseModel):
    total: int
    items: list[AuditEntry]


def get_audit_repository(conn=Depends(get_connection)) -> AuditRepository:
    return PostgresAuditRepository(conn)


@router.get("", response_model=AuditPage, summary="Audit log mới nhất trước; chỉ trả trường cho phép của từng bảng")
def list_audit(
    entity_type: str | None = Query(
        None, description="Lọc theo bảng: routing_decisions (triage), feedback, clusters, users, pseudonym_map (xem giá trị gốc)"
    ),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    _: CurrentUser = Depends(require(Permission.AUDIT_READ)),
    repo: AuditRepository = Depends(get_audit_repository),
) -> AuditPage:
    total, items = repo.list(entity_type=entity_type, limit=limit, offset=offset)
    return AuditPage(total=total, items=[AuditEntry(**i) for i in items])
