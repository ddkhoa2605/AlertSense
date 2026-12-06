"""Độ phủ (2b.4): mỗi cụm trong dữ liệu đã nạp đi đường điều tra nào, tính theo cụm và theo alert.

Mỗi cụm thuộc đúng một đường, cùng thứ tự với harness `--scope all` (4.1) và `family_coverage --by-path` (2b.3):
suppression > family > template > none.

- `suppression`: pre-triage (3.3, #152) đã ghi `suppression = AUTO_BENIGN_CANDIDATE` vào cụm, tức rule có trong
  `config/suppression.yaml` (D1.8) VÀ cụm qua được rào chắn máy kẻ tấn công. Cụm này đóng thẳng, không qua pipeline.
  Cụm có rule trong danh sách nhưng bị rào chắn giữ lại thì đi tiếp các đường dưới và được đếm ở `suppression_held`.
- `family`: rule thuộc family có policy đã duyệt (selector của policy khớp cụm).
- `template`: ngoài family, có question template đã duyệt (`templates/*.json`, status approved).
- `none`: ngoài family, không template: pipeline trả NEEDS_EVIDENCE và đưa lên Tier-2.

Không dùng nhãn (L1 hay nhãn người gán): số liệu là cấu hình đang chạy phủ được bao nhiêu, không phải độ chính xác.
"""

from __future__ import annotations

import weakref
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from src.agents.triage.pipeline import Environment
from src.agents.triage.templates import select_template
from src.api.triage.service import TriageService

SUPPRESSION_PATH = Path("config/suppression.yaml")
PATHS = ("suppression", "family", "template", "none")
AUTO_BENIGN = "AUTO_BENIGN_CANDIDATE"
SURICATA_RULE = "86601"
SURICATA_DESCRIPTION = "Suricata: alert IDS (nhiều chữ ký)"

_cache: weakref.WeakKeyDictionary[TriageService, dict[tuple[Any, ...], dict[str, Any]]] = weakref.WeakKeyDictionary()


def load_suppression_rules(path: Path = SUPPRESSION_PATH) -> dict[str, str]:
    """rule_id → id quyết định suppression đã duyệt. Không có file thì rỗng."""
    if not path.exists():
        return {}
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {str(rid): str(rule["id"]) for rule in doc.get("rules") or [] for rid in rule.get("rule_ids") or []}


def _route(
    service: TriageService, env: Environment, cluster: Mapping[str, Any], suppression: Mapping[str, str]
) -> tuple[str, str | None]:
    if cluster.get("suppression") == AUTO_BENIGN:
        return "suppression", suppression.get(str(cluster["key"]["rule_id"]))
    family = service.family_of(cluster, env)
    if family:
        return "family", family
    template = select_template(cluster, env.templates or {})
    if template:
        return "template", template["template_id"]
    return "none", None


def build_coverage(service: TriageService, scenario: str | None, suppression: Mapping[str, str]) -> dict[str, Any]:
    env = service.env  # một bản cho cả lần tính: Lead duyệt policy giữa chừng không trộn hai phiên bản (6.8)
    versions = tuple(sorted((family, p["version"]) for family, p in env.policies.items()))
    key = (scenario, tuple(sorted(suppression.items())), versions, tuple(sorted(env.templates or {})))
    per_service = _cache.setdefault(service, {})
    if key in per_service:
        return per_service[key]

    clusters = [c for c in service.clusters() if scenario is None or c["scenario"] == scenario]
    path_clusters: Counter[str] = Counter()
    path_alerts: Counter[str] = Counter()
    rules: dict[str, dict[str, Any]] = {}
    held = 0
    for c in clusters:
        path, target = _route(service, env, c, suppression)
        held += path != "suppression" and str(c["key"]["rule_id"]) in suppression
        n = int(c["alert_count"])
        path_clusters[path] += 1
        path_alerts[path] += n
        rid = str(c["key"]["rule_id"])
        row = rules.setdefault(rid, {"rule_id": rid, "description": "", "clusters": 0, "alerts": 0, "paths": Counter(),
                                     "path_alerts": Counter()})  # fmt: skip
        row["clusters"] += 1
        row["alerts"] += n
        row["paths"][(path, target)] += 1
        row["path_alerts"][(path, target)] += n

    descriptions = _rule_descriptions(service, clusters)
    rule_rows = []
    for rid, row in rules.items():
        # Một rule có thể tách đường (86601: template theo chữ ký). Lấy đường của nhiều cụm nhất, ghi số đường khác.
        (path, target), _ = row["paths"].most_common(1)[0]
        rule_rows.append({"rule_id": rid, "description": descriptions.get(rid, ""), "path": path, "target": target,
                          "clusters": row["clusters"], "alerts": row["alerts"],
                          "mixed_paths": len(row["paths"]) > 1,
                          "by_path": [{"path": p, "target": t, "clusters": k, "alerts": row["path_alerts"][(p, t)]}
                                      for (p, t), k in row["paths"].most_common()]})  # fmt: skip
    rule_rows.sort(key=lambda r: (-r["alerts"], r["rule_id"]))

    total_clusters, total_alerts = len(clusters), sum(int(c["alert_count"]) for c in clusters)
    out = {
        "scenario": scenario,
        "total": {"clusters": total_clusters, "alerts": total_alerts, "rules": len(rules)},
        "paths": [{"path": p, "clusters": path_clusters.get(p, 0), "alerts": path_alerts.get(p, 0)} for p in PATHS],
        "families": sorted(env.policies),
        "templates": sorted(env.templates or {}),
        "suppression_rules": sorted(set(suppression.values())),
        "suppression_held": held,
        "rules": rule_rows,
    }
    per_service[key] = out
    return out


def _rule_descriptions(service: TriageService, clusters: list[Mapping[str, Any]]) -> dict[str, str]:
    """Mô tả rule lấy từ alert đại diện của một cụm mỗi rule (không quét toàn bộ alert)."""
    out: dict[str, str] = {}
    for c in clusters:
        rid = str(c["key"]["rule_id"])
        if rid in out:
            continue
        try:
            rep = c.get("representative_doc_id")
            alert = next((a for a in service.store.alerts_in_cluster(c["cluster_id"]) if a.get("doc_id") == rep), None)
        except Exception:  # noqa: BLE001  (thiếu alert thì để trống mô tả, không làm hỏng số độ phủ)
            alert = None
        desc = str(((alert or {}).get("rule") or {}).get("description") or "")
        # 86601: mô tả Wazuh là chữ ký Suricata của alert đại diện, không đại diện cho cả rule.
        out[rid] = SURICATA_DESCRIPTION if rid == SURICATA_RULE else desc
    return out
