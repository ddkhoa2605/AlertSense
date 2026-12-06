"""Snapshot manifest bất biến (docs/context_registry.md mục 10): `context_snapshot_id` là băm của chính manifest."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from src.context_registry.contract import parse_time
from src.context_registry.store import InMemoryRegistryStore

REGISTRY_SCHEMA_VERSION = "1"


def _digest(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def build_snapshot(store: InMemoryRegistryStore, as_of: datetime) -> dict[str, Any]:
    """Manifest các mục đã ghi tại `as_of` (không dùng tương lai). Cùng as_of và cùng dữ liệu cho cùng `context_snapshot_id`."""
    items: list[dict[str, Any]] = []
    evidence: set[str] = set()
    seq = max((e["seq"] for e in store.log_snapshot() if parse_time(e["recorded_at"]) <= as_of), default=0)
    for item_id in store.all_item_ids():
        item = store.get(item_id, as_of)
        if item is None:
            continue
        item.pop("_corrected_evidence", None)
        status = item["status"]
        if status == "APPROVED" and as_of >= parse_time(item["expires_at"]):
            status = "EXPIRED"  # hết hạn tính theo as_of, không phụ thuộc worker
        items.append({"id": item_id, "version": item["version"], "status": status, "sha256": _digest(item)})
        evidence.update(e["evidence_id"] for e in item["evidence"])
    manifest = {"schema_version": "1", "as_of": as_of.isoformat().replace("+00:00", "Z"), "registry_seq": seq,
                "registry_schema_version": REGISTRY_SCHEMA_VERSION, "items": items, "evidence_ids": sorted(evidence)}
    return {**manifest, "context_snapshot_id": _digest(manifest)}
