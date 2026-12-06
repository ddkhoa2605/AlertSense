"""Khóa tự nhiên `claim_natural_key` theo kind (docs/context_registry.md 4.2): một khóa duy nhất cho gom, chống trùng và import."""

from __future__ import annotations

from typing import Any


def natural_key(kind: str, claim: dict[str, Any], scope: dict[str, Any] | None = None) -> str:
    if kind == "asset_identity":
        return claim["host_id"]
    if kind == "dns_resolver":
        return f"{claim['host_id']}:{claim['role']}"
    if kind == "package_repository":
        host = sorted(claim["hostnames"])[0]
        path = (claim.get("paths") or [""])[0].rstrip("/")
        return f"{claim['ecosystem']}:{host}:{path or '/'}"
    if kind == "sensor_declaration":
        return ",".join(sorted(s["source_id"] for s in claim["sources"]))
    if kind == "known_application_behavior":
        endpoint = claim["endpoint"]
        return f"{claim['application']}:{endpoint['method']}:{endpoint['path_pattern']}"
    raise ValueError(f"kind chưa hỗ trợ khóa tự nhiên: {kind}")
