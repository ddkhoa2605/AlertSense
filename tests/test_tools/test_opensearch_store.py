"""OpenSearchStore: cùng kết quả với NormalizedStore, không cần OpenSearch thật (client giả mô phỏng kiểu `date` mili giây).

Parity trên dữ liệu thật: `python -m src.tools.opensearch_parity --split dev` (cần OpenSearch đã nạp).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from src.tools import opensearch_store as osmod
from src.tools.base import parse_ts
from src.tools.opensearch_store import (
    OpenSearchClient,
    OpenSearchRecordStore,
    OpenSearchStore,
    backend,
    open_alert_store,
)
from src.tools.store import NormalizedStore, StoreDataError
from tests.test_tools.test_store import HOST, OTHER, alert, cluster, write_data


def _ms(ts: str) -> datetime:
    """Như OpenSearch kiểu `date`: cắt micro giây xuống mili giây."""
    t = parse_ts(ts)
    return t.replace(microsecond=t.microsecond // 1000 * 1000)


class FakeClient(OpenSearchClient):
    """Index trong bộ nhớ, trả lời đúng mấy truy vấn OpenSearchStore gửi (term + range, mget, min / max, match_all)."""

    def __init__(self, indexes: dict[str, list[dict]]) -> None:
        super().__init__("http://fake")
        self.indexes = indexes

    def index_exists(self, index: str) -> bool:
        return index in self.indexes

    def get(self, index: str, doc_id: str):
        return next((d for d in self.indexes.get(index, []) if d["doc_id"] == doc_id), None)

    def mget(self, index: str, ids):
        docs = {d["doc_id"]: d for d in self.indexes[index]}
        return {i: docs[i] for i in ids if i in docs}

    def request(self, method: str, path: str, body: Any = None, *, ok_404: bool = False) -> dict:
        index = path.strip("/").split("/")[0]
        times = [_ms(d["@timestamp"]) for d in self.indexes[index]]
        epoch = lambda t: t.timestamp() * 1000  # noqa: E731
        return {"aggregations": {"lo": {"value": epoch(min(times)) if times else None},
                                 "hi": {"value": epoch(max(times)) if times else None}}}  # fmt: skip

    def search_all(self, index: str, query: dict):
        def match(doc: dict) -> bool:
            clauses = query["bool"]["filter"] if "bool" in query else ([] if "match_all" in query else [query])
            for c in clauses:
                if "term" in c:
                    (field, value), = c["term"].items()
                    if doc.get(field) != value:
                        return False
                if "range" in c:
                    r = c["range"]["@timestamp"]
                    if not parse_ts(r["gte"]) <= _ms(doc["@timestamp"]) <= parse_ts(r["lte"]):
                        return False
            return True

        hits = [d for d in self.indexes.get(index, []) if match(d)]
        return iter(sorted(hits, key=lambda d: (_ms(d["@timestamp"]), d["doc_id"])))


ALERTS = [
    alert("d3", "2022-01-25T10:00:03.000000Z", src_ip="NET_EXT.1", dst_ip="NET_INT.2"),
    alert("d1", "2022-01-25T10:00:01.000400Z", src_ip="NET_EXT.1"),
    alert("d2", "2022-01-25T10:00:01.000400Z", dst_ip="NET_EXT.1"),  # cùng thời điểm với d1: thứ tự theo doc_id
    alert("d6", "2022-01-25T10:00:01.000900Z", src_ip="NET_EXT.1"),  # cùng mili giây với d1, muộn hơn 500 micro giây
    alert("d4", "2022-01-25T11:00:00.000000Z", host=OTHER),
    alert("d5", "2022-01-25T10:30:00+00:00", src_ip="NET_EXT.1"),
]


@pytest.fixture
def stores(tmp_path) -> tuple[NormalizedStore, OpenSearchStore]:
    norm, clusters_path = write_data(tmp_path, ALERTS, [cluster("cl-shaw-1", ["d3", "d1", "d2"])])
    fake = FakeClient({"alerts-dev-shaw": [dict(a) for a in ALERTS]})
    return NormalizedStore(norm, clusters_path), OpenSearchStore(clusters_path, client=fake)


def ids(alerts) -> list[str]:
    return [a["doc_id"] for a in alerts]


def test_same_results_as_normalized_store_including_microsecond_edges(stores):
    file_store, os_store = stores
    t = lambda s: datetime.fromisoformat(s).replace(tzinfo=UTC)  # noqa: E731
    windows = [
        (t("2022-01-25T09:00:00"), t("2022-01-25T12:00:00")),
        # start nằm giữa d1 (.000400) và d6 (.000900), cùng mili giây: OpenSearch trả cả hai, store phải lọc lại
        (t("2022-01-25T10:00:01.000500"), t("2022-01-25T10:00:03")),
        # end đúng bằng d3: biên mở, không lấy d3
        (t("2022-01-25T10:00:00"), t("2022-01-25T10:00:03")),
        (t("2022-01-25T10:00:03"), t("2022-01-25T10:00:03")),  # cửa sổ rỗng
    ]
    for start, end in windows:
        assert ids(os_store.alerts_on_host("shaw", HOST, start, end)) == ids(file_store.alerts_on_host("shaw", HOST, start, end))
        for method in ("alerts_from_source", "alerts_to_destination"):
            got = ids(getattr(os_store, method)("shaw", "NET_EXT.1", start, end))
            assert got == ids(getattr(file_store, method)("shaw", "NET_EXT.1", start, end)), (method, start, end)
    # d1 (.000400) trước start, d3 đúng bằng end (biên mở): chỉ còn d6, dù OpenSearch trả cả d1 vì cùng mili giây
    assert ids(os_store.alerts_from_source("shaw", "NET_EXT.1", *windows[1])) == ["d6"]
    assert list(os_store.alerts_in_cluster("cl-shaw-1")) == list(file_store.alerts_in_cluster("cl-shaw-1"))
    assert os_store.collected_window("shaw") == file_store.collected_window("shaw")
    assert os_store.index_for("shaw") == "alerts-dev-shaw"
    assert sorted(ids(os_store.scenario_alerts("shaw"))) == sorted(ids(file_store.scenario_alerts("shaw")))


def test_missing_doc_or_index_is_a_data_error(tmp_path):
    norm, clusters_path = write_data(tmp_path, ALERTS, [cluster("cl-shaw-1", ["d1", "gone"])])
    os_store = OpenSearchStore(clusters_path, client=FakeClient({"alerts-dev-shaw": list(ALERTS)}))
    with pytest.raises(StoreDataError, match="gone"):
        os_store.alerts_in_cluster("cl-shaw-1")
    empty = OpenSearchStore(clusters_path, client=FakeClient({}))
    with pytest.raises(StoreDataError, match="alerts-dev-shaw"):
        empty.alerts_on_host("shaw", HOST, datetime(2022, 1, 1, tzinfo=UTC), datetime(2022, 2, 1, tzinfo=UTC))


def test_test_split_is_refused_unless_allowed(tmp_path):
    _, clusters_path = write_data(tmp_path, [], [])
    os_store = OpenSearchStore(clusters_path, client=FakeClient({"alerts-test-fox": []}))
    with pytest.raises(StoreDataError, match="test"):
        os_store.alerts_on_host("fox", HOST, datetime(2022, 1, 1, tzinfo=UTC), datetime(2022, 2, 1, tzinfo=UTC))


def test_search_all_pages_with_search_after(monkeypatch):
    monkeypatch.setattr(osmod, "PAGE_SIZE", 2)
    docs = [{"doc_id": f"d{i}"} for i in range(5)]
    bodies: list[dict] = []

    def fake_request(self, method, path, body=None, *, ok_404=False):
        bodies.append(body)
        start = body["search_after"][0] if "search_after" in body else 0
        page = docs[start:start + 2]
        return {"hits": {"hits": [{"_source": d, "sort": [start + i + 1]} for i, d in enumerate(page)]}}

    monkeypatch.setattr(OpenSearchClient, "request", fake_request)
    assert [d["doc_id"] for d in OpenSearchClient("http://x").search_all("i", {"match_all": {}})] == [f"d{i}" for i in range(5)]
    assert "search_after" not in bodies[0] and bodies[1]["search_after"] == [2] and len(bodies) == 3


def test_record_store_only_serves_alert_indexes_of_the_right_split():
    records = OpenSearchRecordStore(FakeClient({"alerts-dev-shaw": list(ALERTS), "alerts-val-shaw": list(ALERTS)}))
    assert records.get("alerts-dev-shaw", "d1")["doc_id"] == "d1"
    assert records.get("alerts-dev-shaw", "nope") is None
    assert records.get("alerts-val-shaw", "d1") is None  # bản ghi có split dev, index nói val
    assert records.get("cmdb", "d1") is None


def test_backend_is_chosen_by_environment(tmp_path, monkeypatch):
    norm, clusters_path = write_data(tmp_path, ALERTS, [])
    monkeypatch.delenv(osmod.BACKEND_ENV, raising=False)
    assert backend() == "file" and isinstance(open_alert_store(norm, clusters_path), NormalizedStore)
    monkeypatch.setenv(osmod.BACKEND_ENV, "OpenSearch")
    assert isinstance(open_alert_store(norm, clusters_path), OpenSearchStore)
    monkeypatch.setenv(osmod.BACKEND_ENV, "elastic")
    with pytest.raises(ValueError, match="file"):
        backend()


def test_unreachable_server_raises_opensearch_error():
    client = OpenSearchClient("http://127.0.0.1:9", timeout=0.5)
    with pytest.raises(osmod.OpenSearchError):
        client.index_exists("alerts-dev-shaw")


def test_slack_is_one_millisecond():
    assert osmod._SLACK == timedelta(milliseconds=1)
    assert osmod._iso_ms(datetime(2022, 1, 25, 10, 0, 1, 999999, tzinfo=UTC)) == "2022-01-25T10:00:01.999Z"
