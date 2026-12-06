"""Importer idempotent từ nguồn cũ. Mọi đầu ra là NHÁP claim; allowlist/CMDB cũ KHÔNG mang scope (host, điểm quan sát), nên importer không bịa scope:
scope do Candidate Generator gắn từ quan sát hoặc do người duyệt khai. Không bao giờ tạo mục đã duyệt hay AUTHORIZED.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.context_registry.keys import natural_key
from src.tools.allowlist import _load_yaml


def import_allowlist(path: Path) -> list[dict[str, Any]]:
    """config/allowlist.yaml -> claim nháp `package_repository`, theo khóa tự nhiên (chạy lại cùng nguồn cho cùng kết quả, không trùng)."""
    data = _load_yaml(path.read_text(encoding="utf-8")) or {}
    drafts: dict[str, dict[str, Any]] = {}
    for entry in data.get("mirrors", ()):
        hostnames = [h for h in entry.get("hostnames", ()) if not h.startswith("*.")]
        if not hostnames:
            continue
        for host in sorted(hostnames):
            claim: dict[str, Any] = {"ecosystem": "apt", "hostnames": [host], "networks": [str(n) for n in entry.get("networks", ())] or ["unknown"], "suite": "unknown", "personal_archive": bool(entry.get("paths"))}
            if entry.get("paths"):
                claim["paths"] = [str(p) for p in entry["paths"]]
            key = natural_key("package_repository", claim)
            drafts[key] = {"kind": "package_repository", "claim": claim, "claim_natural_key": key, "needs_scope": True, "provenance_class": "INFERRED", "source": f"{path.name}#{entry.get('id', '?')}", "authorization": "NONE"}
    return [drafts[k] for k in sorted(drafts)]
