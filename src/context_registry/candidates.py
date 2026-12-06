"""Candidate Generator (docs/context_registry.md 4.2): gom context còn thiếu từ NEEDS_EVIDENCE thành ứng viên.

Quy tắc an toàn: không tự duyệt, không tạo AUTHORIZED; chỉ cập nhật evidence của mục CHƯA duyệt; mục đã duyệt không bị sửa (cần phiên bản mới
và duyệt lại); không suy host khi danh tính AMBIGUOUS/UNKNOWN (ứng viên đó không mang `scope.hosts`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.context_registry.keys import natural_key
from src.context_registry.store import InMemoryRegistryStore


@dataclass(frozen=True)
class MissingContext:
    cluster_id: str
    kind: str
    claim: dict[str, Any]
    identity_state: str = "NOT_APPLICABLE"  # RESOLVED | AMBIGUOUS | UNKNOWN | NOT_APPLICABLE
    host_id: str | None = None
    observation_point: str | None = None
    requires: tuple[tuple[str, str], ...] = ()  # (kind, host_id) phụ thuộc, ví dụ ("asset_identity", "host-a")


@dataclass
class GeneratorResult:
    candidates: list[dict[str, Any]] = field(default_factory=list)
    actions: list[dict[str, Any]] = field(default_factory=list)


def generate(store: InMemoryRegistryStore, environment: str, missing: list[MissingContext], seen_at: str) -> GeneratorResult:
    groups: dict[tuple[str, str, bool], list[MissingContext]] = {}
    for m in missing:
        resolved = m.identity_state in ("RESOLVED", "NOT_APPLICABLE")
        groups.setdefault((m.kind, natural_key(m.kind, m.claim), resolved), []).append(m)

    result = GeneratorResult()
    for (kind, key, resolved), members in sorted(groups.items()):
        scope: dict[str, Any] = {}
        if resolved:
            hosts = sorted({m.host_id for m in members if m.host_id})
            if hosts:
                scope["hosts"] = hosts
        points = sorted({m.observation_point for m in members if m.observation_point})
        if points:
            scope["observation_points"] = points
        if not scope:
            scope = {"paths": list(members[0].claim.get("paths", ())) or ["/unscoped"]} if kind == "package_repository" else {"zones": ["unscoped"]}
        states = {m.identity_state for m in members}
        identity_state = "UNKNOWN" if "UNKNOWN" in states else "AMBIGUOUS" if "AMBIGUOUS" in states else "RESOLVED" if "RESOLVED" in states else "NOT_APPLICABLE"
        deps = sorted({(k, h) for m in members for k, h in m.requires})
        dependencies = [{"kind": k, "selector": {"host_id": h}} for k, h in deps]
        if not resolved:
            dependencies.append({"kind": "asset_identity", "selector": {"identity_state": identity_state}})
        candidate = {
            "schema_version": "1", "candidate_id": f"cand:{environment}:{kind}:{key}:{'resolved' if resolved else 'unresolved'}", "environment": environment, "kind": kind,
            "claim_natural_key": key, "scope": scope, "claim": members[0].claim, "identity_state": identity_state if not resolved else ("RESOLVED" if "RESOLVED" in states else "NOT_APPLICABLE"),
            "cluster_ids": sorted({m.cluster_id for m in members}), "dependencies": dependencies, "first_seen": seen_at, "last_seen": seen_at,
        }
        existing = [i for i in store.item_ids(environment, kind) if _key_of(store, i) == key]
        if existing:
            latest = existing[-1]
            status = (store.get(latest, store.current_time()) or {})["status"]
            candidate["context_item_id"] = latest
            if status in ("CANDIDATE", "UNDER_REVIEW"):
                result.actions.append({"action": "EVIDENCE_ONLY_UPDATE", "item_id": latest, "clusters": candidate["cluster_ids"]})
            else:
                # APPROVED/NEEDS_REVIEW/...: không sửa; thay đổi đáng kể = phiên bản mới + duyệt lại.
                result.actions.append({"action": "NEW_VERSION_REQUIRED", "item_id": latest, "status": status, "clusters": candidate["cluster_ids"]})
        else:
            result.actions.append({"action": "CREATE_CANDIDATE", "candidate_id": candidate["candidate_id"], "clusters": candidate["cluster_ids"]})
        result.candidates.append(candidate)
    return result


def _key_of(store: InMemoryRegistryStore, item_id: str) -> str:
    item = store.get(item_id, store.current_time())
    assert item is not None
    return natural_key(item["kind"], item["claim"])
