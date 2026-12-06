"""Dependency: kho approvals trên kết nối Postgres của request."""

from __future__ import annotations

from fastapi import Depends

from src.api.approvals.repository import ApprovalRepository, PostgresApprovalRepository
from src.api.core.deps import get_connection


def get_approval_repository(conn=Depends(get_connection)) -> ApprovalRepository:
    return PostgresApprovalRepository(conn)
