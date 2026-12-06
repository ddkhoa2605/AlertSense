"""Hành động cần người duyệt (bảng `approvals`, C6.3): agent đề xuất chặn IP / khoá tài khoản, Tier-2 duyệt.

Approval của agent được tạo trong transaction lưu kết quả triage (`PostgresTriageRepository.save`), nên verdict và
approval cùng có hoặc cùng không. Quyết định chạy trong `actor_transaction`: trigger `trg_approvals_audit` (0002) ghi
người duyệt và request_id. Duyệt chỉ ghi nhận quyết định, KHÔNG thực thi chặn / khoá (chưa có SOAR).

`InMemoryApprovalRepository` cho test API không cần Postgres; dùng chung list `approvals` với `InMemoryTriageRepository`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

import psycopg

from src.api.auth.rbac import Actor
from src.api.core.db import actor_transaction

Status = Literal["pending", "approved", "rejected"]
# Hành động phá huỷ, luôn cần Tier-2 (contracts/verdict.json, ck_approvals_destructive_tier2, routing quy tắc 1)
DESTRUCTIVE_ACTIONS = frozenset({"block_ip", "lock_account"})


class ApprovalConflictError(RuntimeError):
    """Approval không còn pending (đã có người quyết định), hoặc DB từ chối. API trả 409."""


def proposed_approval(verdict: Mapping[str, Any], cluster: Mapping[str, Any]) -> dict[str, Any] | None:
    """Approval agent đề xuất cho verdict, hoặc None nếu hành động không cần duyệt riêng.

    `target` là token giả danh lấy từ khoá cụm (không bao giờ là giá trị gốc): `src_ip` cho block_ip. Khoá cụm
    (contracts/cluster.json) không có user, nên lock_account để `target` null; người duyệt xem user trong evidence.
    """
    action = verdict["recommended_action"]
    if action["type"] not in DESTRUCTIVE_ACTIONS:
        return None
    target = cluster["key"].get("src_ip") if action["type"] == "block_ip" else None
    return {"cluster_id": verdict["cluster_id"], "action_type": action["type"], "target": target,
            "required_tier": action["requires_approval"]}  # fmt: skip


def insert_proposed(conn: psycopg.Connection, verdict_id: int, proposal: Mapping[str, Any]) -> None:
    """Ghi approval agent đề xuất (requested_by null). Gọi bên trong transaction lưu triage."""
    conn.execute(
        "INSERT INTO approvals (verdict_id, cluster_id, action_type, target, required_tier) VALUES (%s, %s, %s, %s, %s)",
        (verdict_id, proposal["cluster_id"], proposal["action_type"], proposal["target"], proposal["required_tier"]),
    )


class ApprovalRepository(Protocol):
    def list(self, status: Status) -> list[dict[str, Any]]: ...
    def get(self, approval_id: int) -> dict[str, Any] | None: ...
    def decide(self, approval_id: int, status: Status, reason: str | None, actor: Actor) -> dict[str, Any]: ...


def _iso(value: datetime | str | None) -> str | None:
    if value is None or isinstance(value, str):
        return value
    return value.isoformat().replace("+00:00", "Z")


_SELECT = """SELECT a.id, a.cluster_id, a.verdict_id, a.action_type, a.target, a.required_tier, a.status,
                    req.email, dec.email, a.decided_at, a.reason, a.created_at
               FROM approvals a
               LEFT JOIN users req ON req.id = a.requested_by
               LEFT JOIN users dec ON dec.id = a.decided_by"""
_FIELDS = ("id", "cluster_id", "verdict_id", "action_type", "target", "required_tier", "status", "requested_by",
           "decided_by", "decided_at", "reason", "created_at")  # fmt: skip


def _row(row: Sequence[Any]) -> dict[str, Any]:
    out = dict(zip(_FIELDS, row, strict=True))
    out["decided_at"], out["created_at"] = _iso(out["decided_at"]), _iso(out["created_at"])
    return out


class PostgresApprovalRepository:
    def __init__(self, conn: psycopg.Connection):
        self.conn = conn

    def list(self, status: Status) -> list[dict[str, Any]]:
        with self.conn.transaction():
            rows = self.conn.execute(f"{_SELECT} WHERE a.status = %s ORDER BY a.created_at, a.id", (status,)).fetchall()
        return [_row(r) for r in rows]

    def get(self, approval_id: int) -> dict[str, Any] | None:
        with self.conn.transaction():
            row = self.conn.execute(f"{_SELECT} WHERE a.id = %s", (approval_id,)).fetchone()
        return None if row is None else _row(row)

    def decide(self, approval_id: int, status: Status, reason: str | None, actor: Actor) -> dict[str, Any]:
        """Chỉ áp khi approval vẫn pending: hai người quyết định cùng lúc thì người sau nhận ApprovalConflictError."""
        try:
            with actor_transaction(self.conn, actor.id, actor.role, actor.request_id):
                updated = self.conn.execute(
                    "UPDATE approvals SET status = %s, decided_by = %s, decided_at = now(), reason = %s "
                    "WHERE id = %s AND status = 'pending'",
                    (status, actor.id, reason, approval_id),
                ).rowcount
                if updated != 1:
                    raise ApprovalConflictError("Approval đã được quyết định (có người khác vừa duyệt): tải lại")
        except (psycopg.errors.IntegrityError, psycopg.errors.RaiseException) as exc:
            raise ApprovalConflictError(f"DB từ chối quyết định: {exc.diag.message_primary or exc}") from exc
        out = self.get(approval_id)
        assert out is not None
        return out


class InMemoryApprovalRepository:
    """Cùng hành vi với bản Postgres. `emails` (id → email) thay cho JOIN users để `decided_by` cũng là email."""

    def __init__(self, items: list[dict[str, Any]], emails: Mapping[str, str] | None = None):
        self.items = items
        self.emails = dict(emails or {})

    def list(self, status: Status) -> list[dict[str, Any]]:
        return [dict(a) for a in self.items if a["status"] == status]

    def get(self, approval_id: int) -> dict[str, Any] | None:
        return next((dict(a) for a in self.items if a["id"] == approval_id), None)

    def decide(self, approval_id: int, status: Status, reason: str | None, actor: Actor) -> dict[str, Any]:
        item = next((a for a in self.items if a["id"] == approval_id), None)
        if item is None or item["status"] != "pending":
            raise ApprovalConflictError("Approval đã được quyết định (có người khác vừa duyệt): tải lại")
        decided_at = _iso(datetime.now(UTC))
        item.update(status=status, decided_by=self.emails.get(actor.id, actor.id), decided_at=decided_at, reason=reason)
        return dict(item)


def in_memory_proposed(items: list[dict[str, Any]], verdict_id: int, proposal: Mapping[str, Any]) -> None:
    """Bản trong bộ nhớ của `insert_proposed`."""
    items.append({**proposal, "id": len(items) + 1, "verdict_id": verdict_id, "status": "pending",
                  "requested_by": None, "decided_by": None, "decided_at": None, "reason": None,
                  "created_at": _iso(datetime.now(UTC))})  # fmt: skip
