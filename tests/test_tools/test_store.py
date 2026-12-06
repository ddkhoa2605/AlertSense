"""NormalizedStore (D1.3, demo MVP): đọc data/normalized + clusters, đúng interface AlertStore."""

from __future__ import annotations

import gzip
import json
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

from src.tools.store import NormalizedStore, StoreDataError

HOST, OTHER = "HOST_00000000000A", "HOST_00000000000B"


def alert(doc_id: str, ts: str, host: str = HOST, scenario: str = "shaw", **extra) -> dict:
    return {
        "doc_id": doc_id, "scenario": scenario, "split": "dev", "@timestamp": ts, "host": host,
        "rule": {"id": "31101", "level": 5, "groups": [], "mitre": [], "description": "x"},
        "pseudonymized": True, **extra,
    }  # fmt: skip


def write_data(tmp_path: Path, alerts: list[dict], clusters: list[dict], scenario: str = "shaw") -> tuple[Path, Path]:
    norm = tmp_path / "normalized"
    norm.mkdir(exist_ok=True)
    with gzip.open(norm / f"{scenario}.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    clusters_path = tmp_path / "clusters.jsonl"
    clusters_path.write_text("".join(json.dumps(c) + "\n" for c in clusters), encoding="utf-8")
    return norm, clusters_path


def cluster(cluster_id: str, doc_ids: list[str], scenario: str = "shaw") -> dict:
    return {"cluster_id": cluster_id, "scenario": scenario, "split": "dev", "doc_ids": doc_ids,
            "key": {"rule_id": "31101", "host": HOST, "src_ip": None}}  # fmt: skip


@pytest.fixture
def store(tmp_path) -> NormalizedStore:
    alerts = [
        alert("d3", "2022-01-25T10:00:03.000000Z"),
        alert("d1", "2022-01-25T10:00:01.000000Z"),
        alert("d2", "2022-01-25T10:00:01.000000Z"),  # cùng giây với d1: thứ tự theo doc_id
        alert("d4", "2022-01-25T11:00:00.000000Z", host=OTHER),
        alert("d5", "2022-01-25T10:30:00+00:00"),  # định dạng khác: vẫn sắp đúng theo thời gian
    ]
    norm, clusters_path = write_data(tmp_path, alerts, [cluster("cl-shaw-1", ["d3", "d1", "d2"])])
    return NormalizedStore(norm, clusters_path)


def test_cluster_and_its_alerts_in_time_order(store):
    assert store.cluster("cl-shaw-1")["scenario"] == "shaw"
    assert [a["doc_id"] for a in store.alerts_in_cluster("cl-shaw-1")] == ["d1", "d2", "d3"]
    with pytest.raises(KeyError):
        store.cluster("cl-shaw-404")


def test_alerts_on_host_is_half_open_and_filters_host(store):
    start = datetime(2022, 1, 25, 10, 0, 1, tzinfo=UTC)
    end = datetime(2022, 1, 25, 10, 30, tzinfo=UTC)

    assert [a["doc_id"] for a in store.alerts_on_host("shaw", HOST, start, end)] == ["d1", "d2", "d3"]
    assert [a["doc_id"] for a in store.alerts_on_host("shaw", HOST, start, end.replace(minute=31))][-1] == "d5"
    assert store.alerts_on_host("shaw", "HOST_NOPE00000000", start, end) == []
    assert store.alerts_on_host("shaw", HOST, end, start) == []


def test_index_name_follows_split(store):
    assert store.index_for("shaw") == "alerts-dev-shaw"
    assert store.index_for("santos") == "alerts-val-santos"


def test_cluster_with_doc_missing_from_normalized_data_is_reported(tmp_path):
    norm, clusters_path = write_data(
        tmp_path, [alert("d1", "2022-01-25T10:00:00Z")], [cluster("cl-shaw-1", ["d1", "dX"])]
    )

    with pytest.raises(StoreDataError, match="dX"):
        NormalizedStore(norm, clusters_path).alerts_in_cluster("cl-shaw-1")


def test_alert_not_through_guard_is_rejected(tmp_path):
    raw = alert("d1", "2022-01-25T10:00:00Z", pseudonymized=False)
    norm, clusters_path = write_data(tmp_path, [raw], [cluster("cl-shaw-1", ["d1"])])

    with pytest.raises(StoreDataError, match="guard"):
        NormalizedStore(norm, clusters_path).alerts_in_cluster("cl-shaw-1")


def test_test_split_is_closed_unless_allowed(tmp_path):
    norm, clusters_path = write_data(tmp_path, [], [cluster("cl-fox-1", [], scenario="fox")], scenario="fox")

    with pytest.raises(StoreDataError, match="test"):
        NormalizedStore(norm, clusters_path)
    assert NormalizedStore(norm, clusters_path, allow_test=True).cluster("cl-fox-1")


def test_missing_files_are_reported(tmp_path):
    with pytest.raises(StoreDataError, match="file cụm"):
        NormalizedStore(tmp_path, tmp_path / "none.jsonl")
    _, clusters_path = write_data(tmp_path, [], [cluster("cl-santos-1", ["d1"], scenario="santos")])
    with pytest.raises(StoreDataError, match="santos.jsonl.gz"):
        NormalizedStore(tmp_path / "normalized", clusters_path).alerts_in_cluster("cl-santos-1")


def test_duplicate_cluster_id_is_rejected(tmp_path):
    norm, clusters_path = write_data(tmp_path, [], [cluster("cl-shaw-1", []), cluster("cl-shaw-1", [])])

    with pytest.raises(StoreDataError, match="trùng"):
        NormalizedStore(norm, clusters_path)


def test_scenario_loads_once_under_concurrent_calls(store, monkeypatch):
    calls = []
    original = store._load_scenario
    monkeypatch.setattr(store, "_load_scenario", lambda s: calls.append(s) or original(s))
    threads = [threading.Thread(target=store.alerts_in_cluster, args=("cl-shaw-1",)) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert calls == ["shaw"]


def test_duplicate_doc_id_in_normalized_file_is_rejected(tmp_path):
    dup = [alert("d1", "2022-01-25T10:00:00Z"), alert("d1", "2022-01-25T10:00:01Z")]
    norm, clusters_path = write_data(tmp_path, dup, [cluster("cl-shaw-1", ["d1"])])

    with pytest.raises(StoreDataError, match="trùng d1"):
        NormalizedStore(norm, clusters_path).alerts_in_cluster("cl-shaw-1")


def test_alerts_from_source_is_half_open_spans_hosts_and_ignores_missing_src(tmp_path):
    """D1.3c: mọi host của một nguồn, start <= t < end, theo thời gian; alert không có src_ip không bao giờ khớp."""
    alerts = [
        alert("s1", "2022-01-25T10:00:00.000000Z", src_ip="NET_A.1"),
        alert("s2", "2022-01-25T10:05:00.000000Z", host=OTHER, src_ip="NET_A.1"),
        alert("s3", "2022-01-25T10:10:00.000000Z", src_ip="NET_A.1"),  # đúng `end`: không tính
        alert("s4", "2022-01-25T10:06:00.000000Z", src_ip="NET_B.2"),  # nguồn khác
        alert("s5", "2022-01-25T10:07:00.000000Z", src_ip=None),  # không có src_ip
    ]
    norm, clusters_path = write_data(tmp_path, alerts, [cluster("cl-shaw-1", ["s1"])])
    store = NormalizedStore(norm, clusters_path)
    start = datetime(2022, 1, 25, 10, 0, tzinfo=UTC)
    end = datetime(2022, 1, 25, 10, 10, tzinfo=UTC)

    assert [a["doc_id"] for a in store.alerts_from_source("shaw", "NET_A.1", start, end)] == ["s1", "s2"]
    assert store.alerts_from_source("shaw", "NET_NOPE", start, end) == []
    assert store.alerts_from_source("shaw", "NET_A.1", end, start) == []
