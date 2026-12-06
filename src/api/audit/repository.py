"""Đọc audit log (bảng `audit_log`, do trigger ghi) cho Tier-2. Chỉ trả trường trong danh sách cho phép theo từng bảng.

`before` / `after` của audit là cả dòng (`to_jsonb`), có thể chứa `password_hash` (users), payload verdict đầy đủ,
giá trị log. API không bao giờ trả nguyên văn: mỗi bảng chỉ lộ vài trường đủ để biết ai làm gì.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, Protocol

import psycopg

# Bảng có trigger audit (0002, 0005) và trường được phép hiện. Triage được ghi qua `routing_decisions` (một dòng mỗi lần
# triage, cùng actor); runs / verdicts / evidence không có trigger audit. Bảng không có ở đây chỉ hiện loại thao tác và khoá.
FIELDS: dict[str, tuple[str, ...]] = {
    "routing_decisions": ("run_id", "cluster_id", "route", "rule_applied"),
    "clusters": ("cluster_id", "queue_status"),
    "feedback": ("cluster_id", "action", "human_label", "human_priority", "reason"),
    "approvals": ("cluster_id", "action_type", "target", "required_tier", "status", "reason"),
    "users": ("email", "role", "active"),
    "policy_versions": ("family", "version", "status"),
    "suppression_rules": ("rule_id", "status"),
    # 6.9: nạp bằng scripts/import_assets.py (actor system); host / entity là token đã qua guard
    "assets": ("host", "asset_role", "criticality", "zone", "crown_jewel"),
    "allowlist": ("kind", "entity_type", "entity", "expires_at"),
}


def _pick(row: Mapping[str, Any] | None, keys: Sequence[str]) -> dict[str, Any] | None:
    return None if row is None else {k: row[k] for k in keys if k in row}


def summarize(entity_type: str, action: str, before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict:
    """Chỉ trường cho phép; UPDATE chỉ giữ trường thật sự đổi."""
    keys = FIELDS.get(entity_type, ())
    b, a = _pick(before, keys), _pick(after, keys)
    if action == "UPDATE" and b is not None and a is not None:
        changed = [k for k in keys if b.get(k) != a.get(k)]
        return {"before": {k: b.get(k) for k in changed}, "after": {k: a.get(k) for k in changed}}
    return {"before": b or None, "after": a or None}


class AuditRepository(Protocol):
    def list(
        self, *, entity_type: str | None, limit: int, offset: int, entity_types: Sequence[str] | None = None
    ) -> tuple[int, list[dict[str, Any]]]: ...


class PostgresAuditRepository:
    def __init__(self, conn: psycopg.Connection):
        self.conn = conn

    def list(
        self, *, entity_type: str | None, limit: int, offset: int, entity_types: Sequence[str] | None = None
    ) -> tuple[int, list[dict[str, Any]]]:
        """`entity_types`: chỉ các bảng này (trang quản trị chỉ xem thay đổi cấu hình), áp cùng `entity_type` nếu có."""
        clauses, params = [], []
        if entity_type:
            clauses.append("a.entity_type = %s")
            params.append(entity_type)
        if entity_types is not None:
            clauses.append("a.entity_type = ANY(%s)")
            params.append(list(entity_types))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.conn.transaction():
            total = self.conn.execute(f"SELECT count(*) FROM audit_log a {where}", params).fetchone()[0]
            rows = self.conn.execute(
                f"""SELECT a.id, a.ts, a.actor_role, u.email, a.action, a.entity_type, a.entity_id, a.before, a.after,
                           a.request_id
                      FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id
                      {where} ORDER BY a.id DESC LIMIT %s OFFSET %s""",
                [*params, limit, offset],
            ).fetchall()  # fmt: skip
        items = []
        for id_, ts, role, email, action, entity_type_, entity_id, before, after, request_id in rows:
            items.append({
                "id": id_, "ts": _iso(ts), "actor_role": role, "actor": email, "action": action,
                "entity_type": entity_type_, "entity_id": entity_id, "request_id": request_id,
                **summarize(entity_type_, action, before, after),
            })  # fmt: skip
        return total, items


def _iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")
