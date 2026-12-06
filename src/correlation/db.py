"""Nạp sự cố (D2.1) vào bảng `incidents` / `incident_clusters` (migration 0001).

Mỗi lần nạp thay toàn bộ sự cố của các kịch bản được tính lại (incident_id `inc-<kịch bản>-<n>` đánh lại từ đầu),
trong một transaction. Cụm thành viên được ghi vào `clusters` nếu chưa có (khoá ngoại của incident_clusters).
Giới hạn: trạng thái analyst đặt trên sự cố cũ (`status`) bị đặt lại `open` (chưa có luồng xử lý sự cố, C2.2).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

import psycopg

from src.api.core.db import insert_cluster_if_missing
from src.correlation.engine import Incident


def save_incidents(
    conn: psycopg.Connection,
    incidents: Iterable[Incident],
    clusters: Mapping[str, Mapping[str, Any]],
    scenarios: Iterable[str],
) -> int:
    incidents = list(incidents)
    with conn.transaction():
        for scenario in sorted(set(scenarios)):
            conn.execute("DELETE FROM incidents WHERE incident_id LIKE %s", (f"inc-{scenario}-%",))
        for incident in incidents:
            conn.execute(
                "INSERT INTO incidents (incident_id, first_ts, last_ts, hosts, tactics) VALUES (%s, %s, %s, %s, %s)",
                (incident.incident_id, incident.first_ts, incident.last_ts, incident.hosts, incident.tactics),
            )
            for position, cluster_id in enumerate(incident.cluster_ids, start=1):
                insert_cluster_if_missing(conn, clusters[cluster_id])
                conn.execute(
                    "INSERT INTO incident_clusters (incident_id, cluster_id, position) VALUES (%s, %s, %s)",
                    (incident.incident_id, cluster_id, position),
                )
    return len(incidents)
