"""Đọc alert đã chuẩn hoá (B1.3) và cụm (B1.4), gom cụm tạm, tìm alert lân cận cho thẻ cụm.

Alert đọc từ data/normalized/<scenario>.jsonl.gz do `python -m src.ingest.load_ait` ghi.
Mỗi alert được gắn thêm khóa nội bộ `_ts` (datetime UTC); khóa này không bao giờ được in ra.
"""

from __future__ import annotations

import csv
import gzip
import json
import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SURICATA_RULE = "86601"

# Cấu hình gom cụm v1 (plan mục 1, mốc 14/11): khóa (rule.id, host, src_ip), khoảng lặng 30 phút.
CLUSTER_GAP = timedelta(minutes=30)
INTERIM_CONFIG_VERSION = "v1-interim"

_TZ_NO_COLON = re.compile(r"^(.*\d{2}:\d{2}:\d{2}(?:\.\d+)?)([+-]\d{2})(\d{2})$")


def parse_ts(value: str) -> datetime:
    """ISO 8601 -> datetime UTC. Nhận cả 'Z', '+00:00' và '+0000' (Wazuh ghi kiểu cuối)."""
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    m = _TZ_NO_COLON.match(s)
    if m:
        s = f"{m.group(1)}{m.group(2)}:{m.group(3)}"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def fmt_ts(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def iter_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def load_alerts(norm_dir: Path, scenario: str) -> list[dict[str, Any]]:
    """Đọc alert của một kịch bản, gắn `_ts`, sắp theo thời gian."""
    for name in (f"{scenario}.jsonl.gz", f"{scenario}.jsonl"):
        path = norm_dir / name
        if path.exists():
            break
    else:
        raise FileNotFoundError(
            f"Không thấy {norm_dir}/{scenario}.jsonl.gz. Chạy trước: "
            f"python -m src.ingest.load_ait --scenario {scenario} --no-opensearch"
        )
    alerts = list(iter_jsonl(path))
    for a in alerts:
        a["_ts"] = parse_ts(a["@timestamp"])
    alerts.sort(key=lambda a: a["_ts"])
    return alerts


def load_clusters(path: Path) -> list[dict[str, Any]]:
    clusters = list(iter_jsonl(path))
    ids = [c["cluster_id"] for c in clusters]
    if len(ids) != len(set(ids)):
        raise ValueError(f"{path}: cluster_id bị trùng")
    return clusters


def write_jsonl(items: Iterable[dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for item in items:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")


def cluster_key(alert: dict[str, Any]) -> tuple[str, str, str | None]:
    return (str(alert["rule"]["id"]), alert["host"], alert.get("src_ip") or None)


def interim_clusters(alerts: list[dict[str, Any]], scenario: str) -> list[dict[str, Any]]:
    """Gom cụm TẠM theo hợp đồng Cluster (plan 3.2) để dựng thẻ khi B1.4 chưa xong.

    Chỉ dùng cho vòng hiệu chuẩn. ID có dạng cl-<scenario>-tmp<n> để không lẫn với cụm thật:
    nhãn gán trên cụm tạm KHÔNG ghép được với cụm của B1.4. `reopen` luôn false.
    """
    groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for a in alerts:
        groups[cluster_key(a)].append(a)

    raw: list[list[dict[str, Any]]] = []
    for items in groups.values():
        items.sort(key=lambda a: a["_ts"])
        current = [items[0]]
        for a in items[1:]:
            if a["_ts"] - current[-1]["_ts"] > CLUSTER_GAP:
                raw.append(current)
                current = [a]
            else:
                current.append(a)
        raw.append(current)

    raw.sort(key=lambda c: (c[0]["_ts"], cluster_key(c[0])[0], cluster_key(c[0])[1], cluster_key(c[0])[2] or ""))
    clusters = []
    for n, items in enumerate(raw, start=1):
        rule_id, host, src_ip = cluster_key(items[0])
        clusters.append(
            {
                "cluster_id": f"cl-{scenario}-tmp{n}",
                "cluster_config_version": INTERIM_CONFIG_VERSION,
                "key": {"rule_id": rule_id, "host": host, "src_ip": src_ip},
                "first_ts": items[0]["@timestamp"],
                "last_ts": items[-1]["@timestamp"],
                "alert_count": len(items),
                "doc_ids": [a["doc_id"] for a in items],
                "representative_doc_id": items[0]["doc_id"],
                "suppression": None,
                "reopen": False,
            }
        )
    return clusters


def scenario_of(cluster: dict[str, Any]) -> str:
    """Lấy kịch bản từ cluster_id dạng cl-<scenario>-<n>."""
    parts = cluster["cluster_id"].split("-")
    if len(parts) < 3 or parts[0] != "cl":
        raise ValueError(f"cluster_id không đúng dạng cl-<scenario>-<n>: {cluster['cluster_id']}")
    return parts[1]


class _TimeList:
    """Danh sách alert sắp theo thời gian, cắt theo khoảng bằng bisect."""

    def __init__(self) -> None:
        self.ts: list[datetime] = []
        self.items: list[dict[str, Any]] = []

    def add(self, alert: dict[str, Any]) -> None:
        self.ts.append(alert["_ts"])
        self.items.append(alert)

    def between(self, start: datetime, end: datetime) -> list[dict[str, Any]]:
        return self.items[bisect_left(self.ts, start) : bisect_right(self.ts, end)]


def read_cmdb(path: Path) -> dict[str, str]:
    """IP -> host từ CMDB (D1.2, `context/cmdb.csv`): cột `host` và `ip` (nhiều IP cách nhau bằng ; hoặc ,).

    IP và host phải cùng dạng với NormalizedAlert (đã pseudonymize thì cùng token).
    """
    out: dict[str, str] = {}
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or not {"host", "ip"} <= set(reader.fieldnames):
            raise ValueError(f"{path}: CMDB cần cột host và ip (có: {reader.fieldnames})")
        for row in reader:
            for ip in re.split(r"[;,\s]+", row["ip"] or ""):
                if ip and row["host"]:
                    out[ip] = row["host"].strip()
    return out


@dataclass
class NeighborScope:
    """Phạm vi "cùng host" của một cụm theo C12 (label_definitions mục 2)."""

    pairs: set[frozenset[str]]  # (a) cặp {src_ip, dst_ip} của cụm, không phân biệt chiều
    hosts: set[str]  # (b) host của IP trong cặp (CMDB), hoặc host của cụm không phải Suricata
    rule: str  # mô tả để in lên thẻ


class AlertIndex:
    """Tra alert theo doc_id, theo host và theo IP (src hoặc dst) trong một khoảng thời gian."""

    def __init__(self, alerts: list[dict[str, Any]], ip_to_host: dict[str, str] | None = None) -> None:
        ordered = sorted(alerts, key=lambda a: a["_ts"])
        self.ip_to_host = ip_to_host or {}
        self.host_to_ip: dict[str, str] = {h: ip for ip, h in self.ip_to_host.items()}
        self.by_doc = {a["doc_id"]: a for a in ordered}
        self.by_host: dict[str, _TimeList] = defaultdict(_TimeList)
        self.by_ip: dict[str, _TimeList] = defaultdict(_TimeList)
        for a in ordered:
            self.by_host[a["host"]].add(a)
            for ip in {a.get("src_ip"), a.get("dst_ip")} - {None, ""}:
                self.by_ip[ip].add(a)

    def cluster_alerts(self, cluster: dict[str, Any]) -> list[dict[str, Any]]:
        missing = [d for d in cluster["doc_ids"] if d not in self.by_doc]
        if missing:
            raise KeyError(f"{cluster['cluster_id']}: {len(missing)} doc_id không có trong dữ liệu chuẩn hoá")
        return sorted((self.by_doc[d] for d in cluster["doc_ids"]), key=lambda a: a["_ts"])

    def ip_pair(self, alert: dict[str, Any]) -> frozenset[str] | None:
        """Cặp {src_ip, dst_ip}; alert không phải Suricata thiếu dst_ip thì dùng IP của host (CMDB)."""
        src, dst = alert.get("src_ip"), alert.get("dst_ip")
        if not dst and str(alert["rule"]["id"]) != SURICATA_RULE:
            dst = self.host_to_ip.get(alert["host"])
        return frozenset({src, dst}) if src and dst and src != dst else None

    def neighbor_scope(self, cluster: dict[str, Any], members: list[dict[str, Any]]) -> NeighborScope:
        """C12: lân cận là alert có cặp IP trùng cặp của cụm (a), hoặc host trùng host của IP trong cặp (b).

        Không lấy mọi alert chứa một IP của cụm: IP kẻ tấn công nằm trong cụm, lấy theo IP lẻ kéo cả
        bước tấn công trên host khác vào cửa sổ C6. Host / IP lấy từ chính alert thành viên (không từ
        khóa cụm) nên luôn khớp dữ liệu đang đọc, kể cả khi token ẩn danh khác máy.
        Cụm không phải Suricata khi chưa có CMDB: host của chính cụm là máy thật (B1.3), nên lân cận
        gồm cả alert cùng host (quyết định của C1.3, C12 chưa nói rõ ca này).
        """
        pairs = {p for p in map(self.ip_pair, members) if p}
        hosts = {self.ip_to_host[ip] for pair in pairs for ip in pair if ip in self.ip_to_host}
        suricata = str(cluster.get("key", {}).get("rule_id")) == SURICATA_RULE
        rule = "cặp {src_ip, dst_ip} trùng cặp của cụm (C12 a)"
        if hosts:
            rule += ", hoặc host của IP trong cặp theo CMDB (C12 b)"
        if not suricata and not self.ip_to_host:
            hosts |= {a["host"] for a in members}
            rule += ", hoặc cùng host với cụm (chưa có CMDB)"
        return NeighborScope(pairs=pairs, hosts=hosts, rule=rule)

    def neighbors(
        self, cluster: dict[str, Any], members: list[dict[str, Any]], start: datetime, end: datetime
    ) -> list[dict[str, Any]]:
        """Alert lân cận trong [start, end], bỏ alert của chính cụm, không trùng, sắp theo thời gian."""
        own = set(cluster["doc_ids"])
        scope = self.neighbor_scope(cluster, members)
        seen: dict[str, dict[str, Any]] = {}
        for ip in {ip for pair in scope.pairs for ip in pair}:
            if ip in self.by_ip:
                for a in self.by_ip[ip].between(start, end):
                    if a["doc_id"] not in own and self.ip_pair(a) in scope.pairs:
                        seen[a["doc_id"]] = a
        for host in scope.hosts:
            if host in self.by_host:
                for a in self.by_host[host].between(start, end):
                    if a["doc_id"] not in own:
                        seen[a["doc_id"]] = a
        return sorted(seen.values(), key=lambda a: a["_ts"])
