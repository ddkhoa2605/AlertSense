"""Store alert trong bộ nhớ cho test tool và pipeline (cùng giao diện `AlertStore` của src/tools/base.py)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from src.tools.base import parse_ts


class InMemoryStore:
    def __init__(self, alerts: Sequence[Mapping[str, Any]], clusters: Mapping[str, Mapping[str, Any]] | None = None,
                 split: str = "dev") -> None:
        self.alerts = list(alerts)
        self.clusters = dict(clusters or {})
        self.split = split

    def cluster(self, cluster_id: str) -> Mapping[str, Any]:
        return self.clusters[cluster_id]

    def alerts_in_cluster(self, cluster_id: str) -> Sequence[Mapping[str, Any]]:
        ids = set(self.clusters[cluster_id]["doc_ids"])
        return sorted((a for a in self.alerts if a["doc_id"] in ids), key=_order)

    def alerts_on_host(self, scenario: str, host: str, start, end) -> Sequence[Mapping[str, Any]]:
        return sorted(
            (a for a in self.alerts
             if a["scenario"] == scenario and a["host"] == host and start <= parse_ts(a["@timestamp"]) < end),
            key=_order,
        )

    def alerts_from_source(self, scenario: str, src_ip: str, start, end) -> Sequence[Mapping[str, Any]]:
        return sorted(
            (a for a in self.alerts
             if a["scenario"] == scenario and a.get("src_ip") == src_ip and start <= parse_ts(a["@timestamp"]) < end),
            key=_order,
        )

    def alerts_to_destination(self, scenario: str, dst_ip: str, start, end) -> Sequence[Mapping[str, Any]]:
        return sorted(
            (a for a in self.alerts
             if a["scenario"] == scenario and a.get("dst_ip") == dst_ip and start <= parse_ts(a["@timestamp"]) < end),
            key=_order,
        )

    def collected_window(self, scenario: str):
        times = [parse_ts(a["@timestamp"]) for a in self.alerts if a["scenario"] == scenario]
        if not times:
            raise ValueError(f"{scenario}: không có alert nào")
        return min(times), max(times)

    def index_for(self, scenario: str) -> str:
        return f"alerts-{self.split}-{scenario}"


def _order(alert: Mapping[str, Any]) -> tuple[Any, str]:
    # Như NormalizedStore: sắp theo thời gian ĐÃ parse (chuỗi chỉ đúng thứ tự khi mọi alert cùng múi giờ và định dạng).
    return parse_ts(alert["@timestamp"]), alert["doc_id"]


def make_alert(doc_id: str, ts: str, rule_id: str, *, host: str = "HOST_004", src_ip: str | None = "NET_EXT.122",
               scenario: str = "shaw", signature: str | None = None, **extra: Any) -> dict[str, Any]:
    alert = {
        "doc_id": doc_id, "scenario": scenario, "split": "dev", "@timestamp": ts, "host": host, "src_ip": src_ip,
        "rule": {"id": rule_id, "level": 5, "groups": [], "mitre": [], "description": "x"},
        "suricata_signature": signature, "pseudonymized": True,
    }
    alert.update(extra)
    return alert
