"""Đọc tài sản và allowlist của khách hàng (bảng `assets`, `allowlist`, migration 0010).

Đây là nguồn dữ liệu cho tool `allowlist_ip` / tra tài sản thật mà Dương sẽ làm ở task 2.2 (ví dụ câu hỏi q6 của
`web_scan`: "nguồn có phải máy quét được duyệt?"). Tool đó CHƯA có ở đây; module này không phụ thuộc
`src/context` (CMDB giả lập context-v2) và không có endpoint HTTP.

Chỉ nhận và trả giá trị đã qua guard: HOST token, IP dạng `NET_….x.y`, IP công khai / IPv6 nguyên dạng (như alert).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any, Protocol

import psycopg

from src.api.assets.importer import KINDS

_ASSET_FIELDS = ("host", "ips", "asset_role", "criticality", "owner", "zone", "crown_jewel")


def _normalize_entity(entity: str) -> str:
    """IP công khai / IPv6 so theo dạng chuẩn (`2001:DB8:0::1` → `2001:db8::1`); token giữ nguyên."""
    try:
        return str(ipaddress.ip_address(entity))
    except ValueError:
        return entity


def _check(kind: str, at: datetime) -> None:
    if kind not in KINDS:
        raise ValueError(f"kind không hợp lệ: {kind} (chọn {', '.join(KINDS)})")
    if at.tzinfo is None:
        raise ValueError("at phải có múi giờ (datetime aware)")


class AssetRepository(Protocol):
    def asset(self, host_token: str) -> dict[str, Any] | None: ...
    def is_allowlisted(self, entity_token: str, kind: str, at: datetime) -> bool: ...


class PostgresAssetRepository:
    """Chỉ đọc; app role có quyền SELECT trên hai bảng (0010)."""

    def __init__(self, conn: psycopg.Connection):
        self.conn = conn

    def asset(self, host_token: str) -> dict[str, Any] | None:
        with self.conn.transaction():
            row = self.conn.execute(
                f"SELECT {', '.join(_ASSET_FIELDS)} FROM assets WHERE host = %s", (host_token,)
            ).fetchone()
        if row is None:
            return None
        record = dict(zip(_ASSET_FIELDS, row, strict=True))
        record["ips"] = list(record["ips"])
        return record

    def is_allowlisted(self, entity_token: str, kind: str, at: datetime) -> bool:
        """Có mục allowlist `kind` cho thực thể, còn hiệu lực tại `at` (mục hết hạn không bao giờ khớp)."""
        _check(kind, at)
        with self.conn.transaction():
            row = self.conn.execute(
                """SELECT EXISTS (SELECT 1 FROM allowlist
                                   WHERE entity = %s AND kind = %s AND (expires_at IS NULL OR expires_at >= %s))""",
                (_normalize_entity(entity_token), kind, at),
            ).fetchone()
        return bool(row[0])


class InMemoryAssetRepository:
    """Bản trong bộ nhớ cho test, cùng ngữ nghĩa với bản Postgres."""

    def __init__(self, assets: Iterable[Mapping[str, Any]] = (), allowlist: Iterable[Mapping[str, Any]] = ()):
        self._assets = {a["host"]: {k: a.get(k) for k in _ASSET_FIELDS} for a in assets}
        self._allow = [dict(e, entity=_normalize_entity(e["entity"])) for e in allowlist]

    def asset(self, host_token: str) -> dict[str, Any] | None:
        record = self._assets.get(host_token)
        return None if record is None else {**record, "ips": list(record["ips"] or [])}

    def is_allowlisted(self, entity_token: str, kind: str, at: datetime) -> bool:
        _check(kind, at)
        entity = _normalize_entity(entity_token)
        return any(
            e["entity"] == entity and e["kind"] == kind and (e.get("expires_at") is None or e["expires_at"] >= at)
            for e in self._allow
        )
