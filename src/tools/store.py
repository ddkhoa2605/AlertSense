"""`NormalizedStore`: nguồn alert cho tool, đọc file đã chuẩn hóa thay cho OpenSearch (bản demo MVP).

Đọc `data/normalized/<scenario>.jsonl.gz` (B1.3, đã qua guard) và `clusters/<split>.jsonl` (B1.4). Cài interface
`AlertStore` của `src/tools/base.py`; bản OpenSearch sau này cài cùng interface, tool và pipeline không đổi.

- Nạp lười theo kịch bản: chỉ đọc file của kịch bản được hỏi tới, rồi giữ trong bộ nhớ (dev + validation
  khoảng 140 nghìn alert).
- An toàn khi nhiều luồng gọi cùng lúc (`run()` chạy template trong thread pool).
- Không đọc kịch bản thuộc tập test trừ khi bật `allow_test` (eval cuối), để dev không vô tình chạm dữ liệu test.
"""

from __future__ import annotations

import gzip
import json
import threading
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from src.ingest.normalize import SPLIT_OF
from src.tools.base import parse_ts


class StoreDataError(RuntimeError):
    """File cụm và file alert không khớp nhau (thiếu file, thiếu doc_id, token khác nhau)."""


@dataclass(frozen=True)
class _HostIndex:
    """Chỉ mục theo thời gian của một nhóm alert (cùng host, hoặc cùng src_ip)."""

    times: list[datetime]  # đã sắp tăng dần, song song với `alerts`
    alerts: list[Mapping[str, Any]]


@dataclass(frozen=True)
class _Scenario:
    by_doc_id: dict[str, Mapping[str, Any]]
    by_host: dict[str, _HostIndex]
    by_src: dict[str, _HostIndex]  # chỉ alert có src_ip; dùng cho alerts_from_source (D1.3c)
    by_dst: dict[str, _HostIndex]  # chỉ alert có dst_ip; dùng cho alerts_to_destination (M2b)


def _order(alert: Mapping[str, Any]) -> tuple[datetime, str]:
    # Sắp theo thời gian đã parse, không theo chuỗi: chuỗi chỉ đúng thứ tự khi mọi alert cùng định dạng.
    return parse_ts(alert["@timestamp"]), alert["doc_id"]


def _time_indexes(groups: Mapping[str, list[Mapping[str, Any]]]) -> dict[str, _HostIndex]:
    indexes = {}
    for key, alerts in groups.items():
        keyed = sorted(((_order(a), a) for a in alerts), key=lambda pair: pair[0])
        indexes[key] = _HostIndex([k[0] for k, _ in keyed], [a for _, a in keyed])
    return indexes


def load_clusters(path: Path, *, allow_test: bool = False) -> dict[str, Mapping[str, Any]]:
    """Đọc `clusters/<split>.jsonl`: chặn cụm tập test (trừ khi `allow_test`) và cluster_id trùng. Dùng chung cho mọi AlertStore."""
    if not path.exists():
        raise StoreDataError(f"không có file cụm {path} (chạy python -m src.pretriage.cluster)")
    clusters: dict[str, Mapping[str, Any]] = {}
    with path.open(encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            cluster = json.loads(line)
            if split_of(cluster["scenario"]) == "test" and not allow_test:
                raise StoreDataError(f"{path}:{n} là cụm tập test; chỉ eval cuối được mở (allow_test=True)")
            if cluster["cluster_id"] in clusters:
                raise StoreDataError(f"{path}:{n}: cluster_id trùng {cluster['cluster_id']}")
            clusters[cluster["cluster_id"]] = cluster
    return clusters


def split_of(scenario: str) -> str:
    try:
        return SPLIT_OF[scenario]
    except KeyError:
        raise KeyError(f"kịch bản không biết: {scenario!r}") from None


class NormalizedStore:
    def __init__(self, norm_dir: Path | str, clusters_path: Path | str, *, allow_test: bool = False) -> None:
        self.norm_dir = Path(norm_dir)
        self.clusters_path = Path(clusters_path)
        self.allow_test = allow_test
        self._clusters = load_clusters(self.clusters_path, allow_test=allow_test)
        self._scenarios: dict[str, _Scenario] = {}
        self._windows: dict[str, tuple[datetime, datetime]] = {}  # collected_window(), tính một lần mỗi kịch bản
        self._lock = threading.Lock()

    # --- AlertStore ------------------------------------------------------------------------------

    def cluster(self, cluster_id: str) -> Mapping[str, Any]:
        return self._clusters[cluster_id]  # KeyError nếu không có, đúng hợp đồng AlertStore

    def alerts_in_cluster(self, cluster_id: str) -> Sequence[Mapping[str, Any]]:
        cluster = self.cluster(cluster_id)
        docs = self._scenario(cluster["scenario"]).by_doc_id
        missing = [d for d in cluster["doc_ids"] if d not in docs]
        if missing:
            raise StoreDataError(
                f"cụm {cluster_id}: {len(missing)} doc_id không có trong {cluster['scenario']}.jsonl.gz "
                f"(ví dụ {missing[0]}); gom cụm lại từ đúng data/normalized"
            )
        return sorted((docs[d] for d in cluster["doc_ids"]), key=_order)

    def alerts_on_host(self, scenario: str, host: str, start: datetime, end: datetime) -> Sequence[Mapping[str, Any]]:
        return self._window(self._scenario(scenario).by_host.get(host), start, end)

    def alerts_from_source(
        self, scenario: str, src_ip: str, start: datetime, end: datetime
    ) -> Sequence[Mapping[str, Any]]:
        return self._window(self._scenario(scenario).by_src.get(src_ip), start, end)

    def alerts_to_destination(
        self, scenario: str, dst_ip: str, start: datetime, end: datetime
    ) -> Sequence[Mapping[str, Any]]:
        return self._window(self._scenario(scenario).by_dst.get(dst_ip), start, end)

    @staticmethod
    def _window(index: _HostIndex | None, start: datetime, end: datetime) -> Sequence[Mapping[str, Any]]:
        if index is None or start >= end:
            return []
        lo = bisect_left(index.times, start)
        hi = bisect_left(index.times, end)  # end không tính
        return index.alerts[lo:hi]

    def collected_window(self, scenario: str) -> tuple[datetime, datetime]:
        """(sớm nhất, muộn nhất) của kịch bản. Suy ra từ alert vì AIT-ADS là bộ dữ liệu tĩnh; tính một lần rồi giữ lại."""
        cached = self._windows.get(scenario)
        if cached is None:
            times = [parse_ts(a["@timestamp"]) for a in self._scenario(scenario).by_doc_id.values()]
            if not times:
                raise StoreDataError(f"{scenario}: không có alert nào, không biết dữ liệu phủ khoảng nào")
            cached = self._windows[scenario] = (min(times), max(times))
        return cached

    def index_for(self, scenario: str) -> str:
        return f"alerts-{self._split_of(scenario)}-{scenario}"

    # --- Tiện ích cho API / CLI ------------------------------------------------------------------

    def cluster_ids(self) -> list[str]:
        return list(self._clusters)

    def scenario_alerts(self, scenario: str) -> Sequence[Mapping[str, Any]]:
        """Mọi alert (đã giả danh) của một kịch bản, không theo thứ tự; trang tổng quan đếm theo giờ / rule / level."""
        return list(self._scenario(scenario).by_doc_id.values())

    def preload(self, scenarios: Sequence[str] | None = None) -> None:
        """Nạp trước (API gọi lúc khởi động để request đầu không chậm)."""
        for scenario in scenarios or sorted({c["scenario"] for c in self._clusters.values()}):
            self._scenario(scenario)

    # --- Nội bộ ----------------------------------------------------------------------------------

    def _split_of(self, scenario: str) -> str:
        return split_of(scenario)

    def _scenario(self, scenario: str) -> _Scenario:
        cached = self._scenarios.get(scenario)
        if cached is not None:
            return cached
        with self._lock:
            if scenario not in self._scenarios:
                self._scenarios[scenario] = self._load_scenario(scenario)
            return self._scenarios[scenario]

    def _load_scenario(self, scenario: str) -> _Scenario:
        if self._split_of(scenario) == "test" and not self.allow_test:
            raise StoreDataError(f"{scenario} thuộc tập test; chỉ eval cuối được mở (allow_test=True)")
        path = self.norm_dir / f"{scenario}.jsonl.gz"
        if not path.exists():
            raise StoreDataError(f"không có {path} (chạy python -m src.ingest.load_ait --scenario {scenario})")
        by_doc_id: dict[str, Mapping[str, Any]] = {}
        by_host: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        by_src: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        by_dst: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        with gzip.open(path, "rt", encoding="utf-8") as f:
            for line in f:
                alert = json.loads(line)
                if alert.get("pseudonymized") is not True:
                    raise StoreDataError(f"{path}: alert {alert.get('doc_id')} chưa qua guard (pseudonymized != true)")
                if alert["doc_id"] in by_doc_id:  # hai chỉ mục sẽ lệch nhau; load_ait đã khử trùng nên là lỗi dữ liệu
                    raise StoreDataError(f"{path}: doc_id trùng {alert['doc_id']}")
                by_doc_id[alert["doc_id"]] = alert
                by_host[alert["host"]].append(alert)
                if alert.get("src_ip"):
                    by_src[alert["src_ip"]].append(alert)
                if alert.get("dst_ip"):
                    by_dst[alert["dst_ip"]].append(alert)
        return _Scenario(by_doc_id, _time_indexes(by_host), _time_indexes(by_src), _time_indexes(by_dst))
