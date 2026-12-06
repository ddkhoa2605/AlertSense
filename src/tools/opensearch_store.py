"""`OpenSearchStore`: nguồn alert cho tool, đọc từ OpenSearch (tương thích Wazuh Indexer) thay cho file normalized.

Cài cùng interface `AlertStore` (src/tools/base.py) với `NormalizedStore`, nên tool, pipeline và Verifier không đổi. Kết quả phải
GIỐNG HỆT `NormalizedStore` trên cùng dữ liệu (kiểm bằng `python -m src.tools.opensearch_parity`):

- Index `alerts-<split>-<scenario>`, nạp bằng `python -m src.ingest.load_opensearch` từ `data/normalized` (không chuẩn hóa lại,
  để token giả danh trùng với `clusters/<split>.jsonl`).
- Cụm vẫn đọc từ `clusters/<split>.jsonl`: cụm là đầu ra pre-triage, không phải alert.
- Kiểu `date` của OpenSearch chỉ giữ tới mili giây, còn `@timestamp` có micro giây. Vì vậy truy vấn lấy rộng hơn 1 ms mỗi phía,
  rồi lọc `start <= @timestamp < end` và sắp `(@timestamp, doc_id)` bằng chính `parse_ts`, như `NormalizedStore`.
- Phân trang bằng `search_after`, không bị cắt ở `index.max_result_window` (10.000).
- Không đọc kịch bản tập test trừ khi bật `allow_test`, giống `NormalizedStore`.
- Lỗi kết nối / HTTP ném `OpenSearchError`; `run()` của tool đổi thành status ERROR như mọi lỗi tool khác.
"""

from __future__ import annotations

import json
import os
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from src.tools.base import parse_ts
from src.tools.store import NormalizedStore, StoreDataError, load_clusters, split_of

DEFAULT_URL = "http://localhost:9200"
URL_ENV = "OPENSEARCH_URL"
BACKEND_ENV = "ALERTSENSE_ALERT_STORE"  # "file" (mặc định) | "opensearch"
PAGE_SIZE = 5000
_SLACK = timedelta(milliseconds=1)  # bù phần micro giây bị cắt khi OpenSearch lưu kiểu date


class OpenSearchError(RuntimeError):
    """OpenSearch không trả lời được (mất kết nối, lỗi HTTP khác 404)."""


class OpenSearchClient:
    """Client HTTP tối giản (thư viện chuẩn): search, mget, get, count. Không giữ kết nối nên dùng được từ nhiều luồng."""

    def __init__(self, url: str = DEFAULT_URL, *, timeout: float = 30.0) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout

    def request(self, method: str, path: str, body: Mapping[str, Any] | None = None, *, ok_404: bool = False) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            if ok_404 and e.code == 404:
                return {}
            raise OpenSearchError(f"OpenSearch {method} {path}: {e.code} {e.read()[:300]!r}") from e
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            raise OpenSearchError(f"không kết nối được OpenSearch {self.url}: {e}") from e
        return json.loads(raw) if raw else {}

    def index_exists(self, index: str) -> bool:
        return bool(self.request("GET", f"/{index}/_count", ok_404=True))

    def get(self, index: str, doc_id: str) -> Mapping[str, Any] | None:
        doc = self.request("GET", f"/{index}/_doc/{urllib.request.quote(doc_id, safe='')}", ok_404=True)
        return doc.get("_source") if doc.get("found") else None

    def mget(self, index: str, ids: Sequence[str]) -> dict[str, Mapping[str, Any]]:
        if not ids:
            return {}
        docs = self.request("POST", f"/{index}/_mget", {"ids": list(ids)})["docs"]
        return {d["_id"]: d["_source"] for d in docs if d.get("found")}

    def search_all(self, index: str, query: Mapping[str, Any]) -> Iterator[Mapping[str, Any]]:
        """Mọi document khớp `query`, phân trang bằng search_after theo (@timestamp, doc_id)."""
        after: list[Any] | None = None
        while True:
            body: dict[str, Any] = {
                "size": PAGE_SIZE,
                "query": query,
                "sort": [{"@timestamp": "asc"}, {"doc_id": "asc"}],
                "track_total_hits": False,
            }
            if after is not None:
                body["search_after"] = after
            hits = self.request("POST", f"/{index}/_search", body)["hits"]["hits"]
            for h in hits:
                yield h["_source"]
            if len(hits) < PAGE_SIZE:
                return
            after = hits[-1]["sort"]


def _iso_ms(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def _order(alert: Mapping[str, Any]) -> tuple[datetime, str]:
    return parse_ts(alert["@timestamp"]), alert["doc_id"]


class OpenSearchStore:
    def __init__(
        self,
        clusters_path: Path | str,
        *,
        url: str | None = None,
        client: OpenSearchClient | None = None,
        allow_test: bool = False,
    ) -> None:
        self.client = client or OpenSearchClient(url or os.getenv(URL_ENV) or DEFAULT_URL)
        self.allow_test = allow_test
        self._clusters = load_clusters(Path(clusters_path), allow_test=allow_test)  # cùng kiểm tra với NormalizedStore
        self._windows: dict[str, tuple[datetime, datetime]] = {}
        self._checked: set[str] = set()
        self._lock = threading.Lock()

    # --- AlertStore ------------------------------------------------------------------------------

    def cluster(self, cluster_id: str) -> Mapping[str, Any]:
        return self._clusters[cluster_id]

    def alerts_in_cluster(self, cluster_id: str) -> Sequence[Mapping[str, Any]]:
        cluster = self.cluster(cluster_id)
        index = self._index(cluster["scenario"])
        docs = self.client.mget(index, cluster["doc_ids"])
        missing = [d for d in cluster["doc_ids"] if d not in docs]
        if missing:
            raise StoreDataError(
                f"cụm {cluster_id}: {len(missing)} doc_id không có trong {index} (ví dụ {missing[0]}); "
                "nạp lại bằng python -m src.ingest.load_opensearch"
            )
        return sorted(docs.values(), key=_order)

    def alerts_on_host(self, scenario: str, host: str, start: datetime, end: datetime) -> Sequence[Mapping[str, Any]]:
        return self._window(scenario, "host", host, start, end)

    def alerts_from_source(self, scenario: str, src_ip: str, start: datetime, end: datetime) -> Sequence[Mapping[str, Any]]:
        return self._window(scenario, "src_ip", src_ip, start, end)

    def alerts_to_destination(
        self, scenario: str, dst_ip: str, start: datetime, end: datetime
    ) -> Sequence[Mapping[str, Any]]:
        return self._window(scenario, "dst_ip", dst_ip, start, end)

    def collected_window(self, scenario: str) -> tuple[datetime, datetime]:
        """(sớm nhất, muộn nhất) của kịch bản, chính xác tới micro giây. Aggregation min / max chỉ cho mili giây, nên lấy
        thêm các alert trong mili giây đó rồi tính bằng `parse_ts`."""
        cached = self._windows.get(scenario)
        if cached is not None:
            return cached
        index = self._index(scenario)
        aggs = self.client.request(
            "POST", f"/{index}/_search",
            {"size": 0, "aggs": {"lo": {"min": {"field": "@timestamp"}}, "hi": {"max": {"field": "@timestamp"}}}},
        )["aggregations"]
        if aggs["lo"]["value"] is None:
            raise StoreDataError(f"{scenario}: không có alert nào, không biết dữ liệu phủ khoảng nào")

        def exact(ms: float, pick: Any) -> datetime:
            edge = datetime.fromtimestamp(ms / 1000, tz=UTC)
            query = {"range": {"@timestamp": {"gte": _iso_ms(edge - _SLACK), "lte": _iso_ms(edge + _SLACK)}}}
            return pick(parse_ts(a["@timestamp"]) for a in self.client.search_all(index, query))

        cached = self._windows[scenario] = (exact(aggs["lo"]["value"], min), exact(aggs["hi"]["value"], max))
        return cached

    def index_for(self, scenario: str) -> str:
        return f"alerts-{split_of(scenario)}-{scenario}"

    # --- Tiện ích cho API / CLI (cùng tên với NormalizedStore) ------------------------------------

    def cluster_ids(self) -> list[str]:
        return list(self._clusters)

    def scenario_alerts(self, scenario: str) -> Sequence[Mapping[str, Any]]:
        return list(self.client.search_all(self._index(scenario), {"match_all": {}}))

    def record_store(self) -> OpenSearchRecordStore:
        """Store cho Verifier đọc cùng nguồn với tool (build_environment dùng nếu có)."""
        return OpenSearchRecordStore(self.client)

    def preload(self, scenarios: Sequence[str] | None = None) -> None:
        """Chỉ kiểm index có mặt: dữ liệu nằm trong OpenSearch, không cần nạp vào bộ nhớ."""
        for scenario in scenarios or sorted({c["scenario"] for c in self._clusters.values()}):
            self._index(scenario)

    # --- Nội bộ ----------------------------------------------------------------------------------

    def _index(self, scenario: str) -> str:
        if split_of(scenario) == "test" and not self.allow_test:
            raise StoreDataError(f"{scenario} thuộc tập test; chỉ eval cuối được mở (allow_test=True)")
        index = self.index_for(scenario)
        if index not in self._checked:
            with self._lock:
                if index not in self._checked:
                    if not self.client.index_exists(index):
                        raise StoreDataError(
                            f"OpenSearch chưa có index {index} (chạy python -m src.ingest.load_opensearch --scenario {scenario})"
                        )
                    self._checked.add(index)
        return index

    def _window(self, scenario: str, field: str, value: str, start: datetime, end: datetime) -> Sequence[Mapping[str, Any]]:
        if not value or start >= end:
            return []
        query = {"bool": {"filter": [
            {"term": {field: value}},
            {"range": {"@timestamp": {"gte": _iso_ms(start - _SLACK), "lte": _iso_ms(end + _SLACK)}}},
        ]}}
        hits = [a for a in self.client.search_all(self._index(scenario), query) if start <= parse_ts(a["@timestamp"]) < end]
        return sorted(hits, key=_order)


class OpenSearchRecordStore:
    """Bản ghi để Verifier đối chiếu trích dẫn, đọc thẳng từ OpenSearch (thay `NormalizedRecordStore`).

    Index khác `alerts-<split>-<scenario>` trả None, như `NormalizedRecordStore`. Lỗi kết nối ném `OpenSearchError`; Verifier
    tính trích dẫn đó là fail (verifier.py: store lỗi thì không kiểm được).
    """

    def __init__(self, client: OpenSearchClient) -> None:
        self.client = client

    def get(self, index: str, doc_id: str) -> Mapping[str, Any] | None:
        parts = index.split("-")
        if len(parts) != 3 or parts[0] != "alerts":
            return None
        doc = self.client.get(index, doc_id)
        if doc is None or doc.get("split") != parts[1]:
            return None
        return doc


def backend() -> str:
    """Backend alert theo biến `ALERTSENSE_ALERT_STORE`: "file" (mặc định) hoặc "opensearch"."""
    value = (os.getenv(BACKEND_ENV) or "file").strip().lower()
    if value not in {"file", "opensearch"}:
        raise ValueError(f"{BACKEND_ENV}={value!r}: chỉ nhận 'file' hoặc 'opensearch'")
    return value


def open_alert_store(
    norm_dir: Path | str, clusters_path: Path | str, *, allow_test: bool = False
) -> NormalizedStore | OpenSearchStore:
    """AlertStore theo `ALERTSENSE_ALERT_STORE`: file normalized (mặc định) hoặc OpenSearch (`OPENSEARCH_URL`). CLI, API, harness
    dùng chung hàm này để đổi backend chỉ bằng biến môi trường, không sửa code."""
    if backend() == "opensearch":
        return OpenSearchStore(clusters_path, allow_test=allow_test)
    from src.tools import store as file_store  # tra lúc gọi: test thay được src.tools.store.NormalizedStore

    return file_store.NormalizedStore(norm_dir, clusters_path, allow_test=allow_test)
