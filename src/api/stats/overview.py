"""Số liệu trang tổng quan (C3.1): lượng alert theo thời gian, level, rule, host; kết quả triage và hàng đợi.

Dữ liệu là log lịch sử (AIT-ADS 01/2022), nên khung thời gian là cửa sổ thật của kịch bản, không phải "24 giờ qua".
Phần tính từ alert (không đổi khi chạy) được tính một lần cho mỗi (service, kịch bản); phần triage đọc lại mỗi request.
"""

from __future__ import annotations

import weakref
from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from src.api.review.rules import effective_queue
from src.api.triage.service import TriageService
from src.correlation.tactics import TACTIC_ORDER
from src.routing.engine import RoutingRule
from src.tools.base import parse_ts

BUCKET_HOURS = 4  # như biểu đồ trạng thái theo giờ tạo của Sentinel (khối 4 giờ)
TOP_N = 8
OUT_OF_FAMILY = "out_of_family"

# Dải level của Wazuh dashboard: 0–6 thấp, 7–11 trung bình, 12–14 cao, 15 nghiêm trọng.
SEVERITY_BANDS: tuple[tuple[str, int, int], ...] = (("low", 0, 6), ("medium", 7, 11), ("high", 12, 14), ("critical", 15, 15))

_static_cache: weakref.WeakKeyDictionary[TriageService, dict[tuple[Any, ...], dict[str, Any]]] = weakref.WeakKeyDictionary()


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _bucket(dt: datetime) -> datetime:
    dt = dt.astimezone(UTC)
    return dt.replace(hour=dt.hour - dt.hour % BUCKET_HOURS, minute=0, second=0, microsecond=0)


def _band(level: int) -> str:
    return next((name for name, lo, hi in SEVERITY_BANDS if lo <= level <= hi), "low")


def _static(service: TriageService, scenario: str | None) -> dict[str, Any]:
    """Phần chỉ phụ thuộc dữ liệu alert / cụm / sự cố: tính một lần rồi giữ."""
    per_service = _static_cache.setdefault(service, {})
    env = service.env
    # family của cụm theo policy đang chạy (6.8), nên version là một phần của khoá
    key = (scenario, tuple(sorted((family, p["version"]) for family, p in env.policies.items())))
    if key in per_service:
        return per_service[key]

    clusters = [c for c in service.clusters() if scenario is None or c["scenario"] == scenario]
    family_of = {c["cluster_id"]: service.family_of(c, env) for c in clusters}
    families = sorted({f for f in family_of.values() if f})
    series = [*families, OUT_OF_FAMILY]

    doc_family: dict[str, str] = {}
    for c in clusters:
        fam = family_of[c["cluster_id"]] or OUT_OF_FAMILY
        for doc_id in c["doc_ids"]:
            doc_family[doc_id] = fam

    buckets: dict[datetime, Counter[str]] = {}
    level_buckets: dict[datetime, Counter[str]] = {}
    severity: Counter[str] = Counter()
    rule_desc: dict[str, str] = {}
    rule_level: dict[str, int] = {}
    windows: list[dict[str, Any]] = []
    for name in sorted({c["scenario"] for c in clusters}):
        first: datetime | None = None
        last: datetime | None = None
        count = 0
        for alert in service.store.scenario_alerts(name):
            fam = doc_family.get(alert["doc_id"])
            if fam is None:  # alert bị lọc trước khi gom cụm: không thuộc hàng đợi nào, không đếm
                continue
            ts = parse_ts(alert["@timestamp"])
            first = ts if first is None or ts < first else first
            last = ts if last is None or ts > last else last
            count += 1
            rule = alert.get("rule") or {}
            level = int(rule.get("level") or 0)
            band = _band(level)
            buckets.setdefault(_bucket(ts), Counter())[fam] += 1
            level_buckets.setdefault(_bucket(ts), Counter())[band] += 1
            severity[band] += 1
            rid = str(rule.get("id", ""))
            rule_desc.setdefault(rid, str(rule.get("description") or ""))
            rule_level[rid] = max(level, rule_level.get(rid, 0))
        n_clusters = sum(c["scenario"] == name for c in clusters)
        if first and last:
            windows.append({"scenario": name, "split": _split(clusters, name),
                            "first_ts": _iso(first), "last_ts": _iso(last), "alerts": count,
                            "clusters": n_clusters})  # fmt: skip

    # Mọi khối 4 giờ từ đầu đến cuối cửa sổ, kể cả khối rỗng (khoảng trống giữa kịch bản là thật, không nối liền).
    points: list[dict[str, Any]] = []
    if buckets:
        t, end = min(buckets), max(buckets)
        while t <= end:
            counts = buckets.get(t, Counter())
            levels = level_buckets.get(t, Counter())
            points.append({"ts": _iso(t), "counts": {s: counts.get(s, 0) for s in series},
                           "levels": {name: levels.get(name, 0) for name, _, _ in SEVERITY_BANDS}})  # fmt: skip
            t += timedelta(hours=BUCKET_HOURS)

    rule_alerts: Counter[str] = Counter()
    rule_clusters: Counter[str] = Counter()
    rule_family: dict[str, str | None] = {}
    host_alerts: Counter[str] = Counter()
    host_clusters: Counter[str] = Counter()
    for c in clusters:
        rid, host = c["key"]["rule_id"], c["key"]["host"]
        rule_alerts[rid] += c["alert_count"]
        rule_clusters[rid] += 1
        rule_family.setdefault(rid, family_of[c["cluster_id"]])
        host_alerts[host] += c["alert_count"]
        host_clusters[host] += 1
    total_alerts = sum(rule_alerts.values())

    top_rules = [{"rule_id": rid, "description": rule_desc.get(rid, ""), "level": rule_level.get(rid, 0), "alerts": n,
                  "clusters": rule_clusters[rid], "family": rule_family.get(rid)}
                 for rid, n in rule_alerts.most_common(TOP_N)]  # fmt: skip
    top_hosts = [{"host": h, "alerts": n, "clusters": host_clusters[h]} for h, n in host_alerts.most_common(TOP_N)]

    incidents = {inc.incident_id: inc for inc in service.incident_list() if scenario is None or inc.scenario == scenario}
    tactic_incidents: Counter[str] = Counter()
    for inc in incidents.values():
        tactic_incidents.update(set(inc.tactics))

    in_family = [c for c in clusters if family_of[c["cluster_id"]]]
    out = {
        "scenarios": windows,
        "window": {
            "first_ts": min((w["first_ts"] for w in windows), default=None),
            "last_ts": max((w["last_ts"] for w in windows), default=None),
            "bucket_hours": BUCKET_HOURS,
        },
        "volume": {
            "alerts": total_alerts,
            "clusters": len(clusters),
            "rules": len(rule_alerts),
            "hosts": len(host_alerts),
            "incidents": len(incidents),
            "chain_incidents": sum(len(i.tactics) >= 2 for i in incidents.values()),
        },
        "coverage": {
            "families": families,
            "in_family_clusters": len(in_family),
            "in_family_alerts": sum(c["alert_count"] for c in in_family),
        },
        "timeline": {"series": series, "points": points},
        "severity": [{"band": name, "min_level": lo, "max_level": hi, "alerts": severity.get(name, 0)}
                     for name, lo, hi in SEVERITY_BANDS],  # fmt: skip
        "top_rules": top_rules,
        "other_rules_alerts": total_alerts - sum(r["alerts"] for r in top_rules),
        "top_hosts": top_hosts,
        "other_hosts_alerts": total_alerts - sum(h["alerts"] for h in top_hosts),
        "tactics": sorted(({"tactic": t, "incidents": n} for t, n in tactic_incidents.items()),
                          key=lambda x: TACTIC_ORDER.get(x["tactic"], 99)),  # fmt: skip
        "_cluster_ids": {c["cluster_id"] for c in clusters},
    }
    per_service[key] = out
    return out


def _split(clusters: list[Mapping[str, Any]], scenario: str) -> str:
    return next(c["split"] for c in clusters if c["scenario"] == scenario)


def build_overview(service: TriageService, latest: Mapping[str, Mapping[str, Any]], scenario: str | None) -> dict[str, Any]:
    static = _static(service, scenario)
    ids = static["_cluster_ids"]

    labels: Counter[str] = Counter()
    priorities: Counter[str] = Counter()
    queue: Counter[str] = Counter()
    actions: Counter[str] = Counter()
    close_suggestions = verifier_fail = 0
    for cid, entry in latest.items():
        if cid not in ids:
            continue
        verdict, routing = entry["verdict"], entry["routing"]
        labels[verdict["label"]] += 1
        priorities[verdict.get("priority") or "NONE"] += 1
        if verdict.get("verifier") == "fail":
            verifier_fail += 1
        status = entry["queue_status"]
        if status == "closed":
            queue["closed"] += 1
        else:
            queue[effective_queue(routing["route"], status)] += 1
            if routing["rule_applied"] == RoutingRule.CLOSE_SUGGESTION:
                close_suggestions += 1
        if entry.get("decision"):
            actions[entry["decision"]["action"]] += 1

    triaged = sum(labels.values())
    return {
        "scenario": scenario,
        **{k: v for k, v in static.items() if not k.startswith("_")},
        "triage": {
            "triaged": triaged,
            "untriaged_in_family": max(0, static["coverage"]["in_family_clusters"] - triaged),
            "labels": {k: labels.get(k, 0) for k in ("TP", "FP", "BTP", "NEEDS_EVIDENCE")},
            "priorities": {k: priorities.get(k, 0) for k in ("CRITICAL", "HIGH", "LOW", "NONE")},
            "verifier_fail": verifier_fail,
        },
        "queue": {
            "tier1_open": queue.get("tier1", 0),
            "tier2_open": queue.get("tier2", 0),
            "closed": queue.get("closed", 0),
            "close_suggestions": close_suggestions,
        },
        "decisions": {k: actions.get(k, 0) for k in ("accept", "override", "escalate")},
    }
