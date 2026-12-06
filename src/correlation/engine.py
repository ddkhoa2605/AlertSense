"""Correlation engine (D2.1, MVP 6.6): gom cụm thành sự cố, sắp tactic theo kill-chain. Tất định, không gọi LLM.

Hai bước, để nhiễu nền không nối mọi thứ thành một sự cố khổng lồ:
  1. **Cụm có tín hiệu** (có ít nhất một tactic, `tactics.py`) nối với nhau khi chung thực thể (host, IP nguồn, user;
     trong cùng kịch bản) và khoảng thời gian cách nhau không quá `window` (2 giờ). Nối bắc cầu (union-find).
  2. **Cụm không có tín hiệu** được GẮN vào sự cố đầu tiên chung thực thể và nằm trong [first - window, last + window]
     của sự cố. Cụm gắn không làm cầu nối và không kéo dài cửa sổ: máy mail có Dovecot liên tục nhiều ngày không gộp
     mọi thứ thành một sự cố.

Routing (C1.4) dùng `tactics` của sự cố chứa cụm: ≥ 2 tactic thì lên Tier-2 (quy tắc 2).
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from src.correlation.tactics import cluster_tactics, kill_chain_sorted

DEFAULT_WINDOW = timedelta(hours=2)
USER_FIELDS = ("user", "src_user", "dst_user")

Entity = tuple[str, str, str]  # (loại, kịch bản, giá trị đã giả danh)


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


@dataclass
class Incident:
    incident_id: str
    scenario: str
    first_ts: datetime
    last_ts: datetime
    tactics: list[str]  # theo kill-chain
    signal_clusters: list[str]
    attached_clusters: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)

    @property
    def cluster_ids(self) -> list[str]:
        return [*self.signal_clusters, *self.attached_clusters]

    def to_record(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "scenario": self.scenario,
            "first_ts": self.first_ts.isoformat().replace("+00:00", "Z"),
            "last_ts": self.last_ts.isoformat().replace("+00:00", "Z"),
            "tactics": self.tactics,
            "hosts": self.hosts,
            "signal_clusters": self.signal_clusters,
            "attached_clusters": self.attached_clusters,
        }


@dataclass(frozen=True)
class _ClusterInfo:
    cluster_id: str
    scenario: str
    first: datetime
    last: datetime
    host: str
    entities: frozenset[Entity]
    tactics: frozenset[str]


def _info(cluster: Mapping[str, Any], alerts: Sequence[Mapping[str, Any]], unknown: set[str]) -> _ClusterInfo:
    scenario, key = cluster["scenario"], cluster["key"]
    entities: set[Entity] = {("host", scenario, key["host"])}
    if key.get("src_ip"):
        entities.add(("ip", scenario, key["src_ip"]))
    for alert in alerts:
        for name in USER_FIELDS:
            if alert.get(name):
                entities.add(("user", scenario, alert[name]))
    return _ClusterInfo(
        cluster["cluster_id"], scenario, _ts(cluster["first_ts"]), _ts(cluster["last_ts"]), key["host"],
        frozenset(entities), frozenset(cluster_tactics(alerts, unknown)),
    )  # fmt: skip


class _UnionFind:
    def __init__(self, items: Iterable[str]) -> None:
        self.parent = {i: i for i in items}

    def find(self, x: str) -> str:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)  # gốc tất định


@dataclass
class CorrelationResult:
    incidents: list[Incident]
    unknown_techniques: set[str]

    def by_cluster(self) -> dict[str, Incident]:
        return {cid: inc for inc in self.incidents for cid in inc.cluster_ids}


def correlate(
    clusters: Iterable[Mapping[str, Any]],
    alerts_of: Callable[[str], Sequence[Mapping[str, Any]]],
    *,
    window: timedelta = DEFAULT_WINDOW,
) -> CorrelationResult:
    unknown: set[str] = set()
    infos = [_info(c, alerts_of(c["cluster_id"]), unknown) for c in clusters]
    signal = [i for i in infos if i.tactics]
    noise = [i for i in infos if not i.tactics]

    # 1. Nối cụm có tín hiệu: theo từng thực thể, quét theo thời gian bắt đầu (O(n log n)).
    uf = _UnionFind(i.cluster_id for i in signal)
    by_entity: dict[Entity, list[_ClusterInfo]] = defaultdict(list)
    for info in signal:
        for entity in info.entities:
            by_entity[entity].append(info)
    for members in by_entity.values():
        members.sort(key=lambda i: (i.first, i.cluster_id))
        reach, anchor = members[0].last, members[0]
        for info in members[1:]:
            if info.first <= reach + window:
                uf.union(anchor.cluster_id, info.cluster_id)
            if info.last > reach:
                reach = info.last
            anchor = info

    groups: dict[str, list[_ClusterInfo]] = defaultdict(list)
    for info in signal:
        groups[uf.find(info.cluster_id)].append(info)
    ordered = sorted(groups.values(), key=lambda g: (min(i.first for i in g), min(i.cluster_id for i in g)))
    incidents: list[Incident] = []
    entity_index: dict[Entity, list[tuple[Incident, frozenset[Entity]]]] = defaultdict(list)
    counters: dict[str, int] = defaultdict(int)
    for group in ordered:
        scenario = group[0].scenario
        counters[scenario] += 1
        group.sort(key=lambda i: (i.first, i.cluster_id))
        incident = Incident(
            incident_id=f"inc-{scenario}-{counters[scenario]}",
            scenario=scenario,
            first_ts=min(i.first for i in group),
            last_ts=max(i.last for i in group),
            tactics=kill_chain_sorted(t for i in group for t in i.tactics),
            signal_clusters=[i.cluster_id for i in group],
            hosts=sorted({i.host for i in group}),
        )
        incidents.append(incident)
        entities = frozenset(e for i in group for e in i.entities)
        for entity in entities:
            entity_index[entity].append((incident, entities))

    # 2. Gắn cụm không có tín hiệu vào sự cố sớm nhất phù hợp; không mở rộng sự cố.
    for info in sorted(noise, key=lambda i: (i.first, i.cluster_id)):
        candidates = {
            id(inc): inc
            for entity in info.entities
            for inc, _ in entity_index.get(entity, ())
            if info.first <= inc.last_ts + window and info.last >= inc.first_ts - window
        }
        if candidates:
            target = min(candidates.values(), key=lambda inc: (inc.first_ts, inc.incident_id))
            target.attached_clusters.append(info.cluster_id)
    return CorrelationResult(incidents, unknown)
