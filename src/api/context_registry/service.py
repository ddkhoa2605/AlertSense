"""Lớp API của Context Registry: gọi lõi `src/context_registry/`, không viết lại logic nghiệp vụ.

Mọi đọc nội dung mục đi qua `store.read_authorized` (quyền theo (environment, kind, scope)); id không tồn tại và id không được đọc cho cùng
một lỗi, handler trả 404 cho cả hai. Kho mặc định là in-memory (Q1-Q3); Postgres thay ở Q4 qua `get_registry`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from src.agents.triage.contracts import CONTRACTS_DIR
from src.api.auth.deps import CurrentUser
from src.context_registry.authority import AuthorityTable, PermissionDeniedError, principal
from src.context_registry.contract import parse_time
from src.context_registry.lifecycle import Request, content_hash
from src.context_registry.store import InMemoryRegistryStore

READ = "context:read"
SCHEMA_NAMES = frozenset({"context_item", "context_candidate", "observation_evidence", "context_dependency"})
_INTERNAL_KEYS = ("_corrected_evidence",)
__all__ = ["PermissionDeniedError", "Registry", "actor_of", "get_registry", "principal"]


def actor_of(user: CurrentUser) -> str:
    """Khóa người dùng trong Registry (`proposed_by`, `approved_by`, authority, audit): `user:<users.id>`.
    Đề xuất đang chờ Khoa chốt (issue #233, mục 9 điểm 2); đổi dạng khóa chỉ sửa ở đây."""
    return f"user:{user.id}"


@dataclass
class Registry:
    store: InMemoryRegistryStore
    authority: AuthorityTable
    candidates: list[dict[str, Any]] = field(default_factory=list)  # đầu ra Candidate Generator (đã kèm `fast_estimate` nếu có)


@lru_cache
def get_registry() -> Registry:
    """Registry của tiến trình API. Mặc định chế độ LEGACY: kho rỗng, không ảnh hưởng triage."""
    authority = AuthorityTable()
    return Registry(InMemoryRegistryStore(authority), authority)


def parse_as_of(value: str | None, registry: Registry) -> datetime:
    return parse_time(value) if value else registry.store.current_time()


def public_item(item: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in item.items() if k not in _INTERNAL_KEYS}


def envelope(item: dict[str, Any], effective: Any = None, as_of: datetime | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"item": public_item(item), "content_hash": content_hash(item)}
    if effective is not None and as_of is not None:
        out["effective_authorization"] = {"authorized": effective.authorized, "reasons": list(effective.reasons), "as_of": _iso(as_of)}
    return out


def readable(registry: Registry, user: CurrentUser, as_of: datetime) -> list[dict[str, Any]]:
    """Mọi mục người gọi có quyền đọc, đã dựng lại tại `as_of`. Mục chưa ghi lúc đó bị bỏ."""
    who, out = actor_of(user), []
    for item_id in registry.store.all_item_ids():
        try:
            out.append(registry.store.read_authorized(who, item_id, as_of))
        except PermissionDeniedError:
            continue
    return out


def read_one(registry: Registry, user: CurrentUser, item_id: str, as_of: datetime) -> dict[str, Any]:
    """Raise PermissionDeniedError cho cả id không có lẫn id không được đọc (handler trả 404)."""
    return registry.store.read_authorized(actor_of(user), item_id, as_of)


def is_expired(item: dict[str, Any], at: datetime) -> bool:
    return item["status"] == "APPROVED" and "expires_at" in item and at >= parse_time(item["expires_at"])


def status_matches(item: dict[str, Any], wanted: str, at: datetime) -> bool:
    """`EXPIRED` không phải trạng thái ghi: là APPROVED đã quá `expires_at` tại thời điểm đọc."""
    if wanted == "EXPIRED":
        return is_expired(item, at)
    if wanted == "APPROVED":
        return item["status"] == "APPROVED" and not is_expired(item, at)
    return item["status"] == wanted


def request_for(host: str | None, observation_point: str | None, path: str | None) -> Request:
    """Yêu cầu hiệu lực từ tham số query. Có `host` nghĩa là bên gọi đã resolve danh tính (M3); không có thì UNKNOWN (fail-closed)."""
    return Request(host_id=host, identity_state="RESOLVED" if host else "UNKNOWN", observation_point=observation_point, path=path)


def can_read(registry: Registry, user: CurrentUser, environment: str, kind: str, scope: dict[str, Any]) -> bool:
    return registry.authority.can(actor_of(user), READ, environment, kind, scope)


def load_schema(name: str) -> dict[str, Any] | None:
    if name not in SCHEMA_NAMES:
        return None
    path = CONTRACTS_DIR / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")
