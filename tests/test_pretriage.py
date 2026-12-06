"""Test gom cụm B1.4 (src/pretriage/cluster.py) theo cấu hình v1."""

import json
from pathlib import Path

from src.pretriage.cluster import cluster_alerts, parse_ts, to_record

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "contracts" / "cluster.json").read_text(encoding="utf-8"))
EXAMPLE = json.loads((ROOT / "contracts" / "examples" / "cluster.valid.json").read_text(encoding="utf-8"))


def alert(doc_id, ts, rule="31101", host="intranet-server", src="192.168.230.122", level=5, sig=None):
    return {"doc_id": doc_id, "@timestamp": ts, "rule": {"id": rule, "level": level},
            "host": host, "src_ip": src, "suricata_signature": sig}


def records(alerts, scenario="shaw"):
    return [to_record(c, scenario, i) for i, c in enumerate(cluster_alerts(alerts), start=1)]


def test_gap_over_30_minutes_opens_new_cluster():
    rs = records([
        alert("a1", "2022-01-21T10:00:00.000000Z"),
        alert("a2", "2022-01-21T10:30:00.000000Z"),  # cách đúng 30 phút: vẫn chung cụm
        alert("a3", "2022-01-21T11:00:01.000000Z"),  # cách 30 phút 1 giây: cụm mới
    ])
    assert [r["doc_ids"] for r in rs] == [["a1", "a2"], ["a3"]]
    assert [r["cluster_id"] for r in rs] == ["cl-shaw-1", "cl-shaw-2"]


def test_session_window_keeps_continuous_source_together():
    """Đặc tả 6.3: nguồn chạy liên tục (ví dụ DNS exfiltration) không bị cắt vụn."""
    rs = records([alert(f"d{i}", f"2022-01-21T{10 + i // 3:02d}:{(i % 3) * 20:02d}:00.000000Z")
                  for i in range(12)])
    assert len(rs) == 1 and rs[0]["alert_count"] == 12


def test_key_is_rule_host_src_ip():
    rs = records([
        alert("a1", "2022-01-21T10:00:00Z"),
        alert("a2", "2022-01-21T10:01:00Z", rule="31151"),
        alert("a3", "2022-01-21T10:02:00Z", host="mail"),
        alert("a4", "2022-01-21T10:03:00Z", src=None),
    ])
    assert len(rs) == 4
    assert rs[3]["key"] == {"rule_id": "31101", "host": "intranet-server", "src_ip": None}


def test_representative_is_highest_level_then_earliest():
    rs = records([
        alert("low", "2022-01-21T10:00:00Z", level=3),
        alert("high1", "2022-01-21T10:05:00Z", level=7),
        alert("high2", "2022-01-21T10:06:00Z", level=7),
    ])
    assert rs[0]["representative_doc_id"] == "high1"


def test_reopen_when_cluster_spans_more_than_24h():
    from datetime import datetime, timedelta

    start = datetime(2022, 1, 21, 0, 0)
    ts = [(start + timedelta(minutes=20 * i)).strftime("%Y-%m-%dT%H:%M:%SZ") for i in range(26 * 3)]
    rs = records([alert(f"r{i}", t) for i, t in enumerate(ts)])  # 26 giờ, mỗi 20 phút một alert
    assert len(rs) == 1 and rs[0]["reopen"] is True
    assert records([alert("x", "2022-01-21T10:00:00Z")])[0]["reopen"] is False


def test_suricata_signatures_listed_by_count():
    rs = records([
        alert("s1", "2022-01-21T10:00:00Z", rule="86601", sig="ET SCAN Nmap"),
        alert("s2", "2022-01-21T10:01:00Z", rule="86601", sig="SURICATA TLS invalid"),
        alert("s3", "2022-01-21T10:02:00Z", rule="86601", sig="ET SCAN Nmap"),
    ])
    assert rs[0]["suricata_signatures"] == ["ET SCAN Nmap", "SURICATA TLS invalid"]


def test_cluster_ids_are_deterministic():
    alerts = [alert("b", "2022-01-21T11:00:00Z", host="mail"), alert("a", "2022-01-21T10:00:00Z")]
    assert records(alerts) == records(list(reversed(alerts)))
    assert records(alerts)[0]["doc_ids"] == ["a"]


def test_parse_ts_accepts_wazuh_offset():
    assert parse_ts("2025-03-05T00:00:34.390+0000") == parse_ts("2025-03-05T00:00:34.390Z")


def test_records_and_example_match_contract():
    rs = records([alert("a1", "2022-01-21T10:00:00Z")])
    for r in (rs[0], EXAMPLE):
        assert set(r) == set(SCHEMA["required"]) == set(SCHEMA["properties"])
        assert set(r["key"]) == set(SCHEMA["properties"]["key"]["required"])
        assert r["schema_version"] == SCHEMA["properties"]["schema_version"]["const"]


def test_contract_matches_cluster_placeholders_of_question_template():
    """Tên trường phải khớp placeholder $cluster.* mà A1.1 cho phép (cluster_id, first_ts, ...)."""
    for name in ("cluster_id", "first_ts", "last_ts", "alert_count", "representative_doc_id"):
        assert name in SCHEMA["properties"]
    assert set(SCHEMA["properties"]["key"]["properties"]) == {"rule_id", "host", "src_ip"}


def test_cluster_ids_do_not_depend_on_pseudonym_tokens():
    """Đổi token host / IP (D1.1) không được làm đổi cluster_id mà phiếu gán nhãn đang dùng."""
    base = [alert("a", "2022-01-21T10:00:00Z", host="HOST_001"), alert("b", "2022-01-21T10:00:00Z", host="HOST_002")]
    renamed = [alert("a", "2022-01-21T10:00:00Z", host="HOST_999"), alert("b", "2022-01-21T10:00:00Z", host="HOST_100")]
    assert [(r["cluster_id"], r["doc_ids"]) for r in records(base)] == \
           [(r["cluster_id"], r["doc_ids"]) for r in records(renamed)]


def test_opensearch_source_gives_the_same_clusters_as_the_file(tmp_path, monkeypatch):
    """`--source opensearch`: OpenSearch trả alert theo thứ tự khác file, cụm và cluster_id vẫn phải giống hệt."""
    import gzip

    import pytest

    from src.pretriage import cluster as cl
    from src.tools.opensearch_store import OpenSearchClient

    alerts = [
        alert("a3", "2022-01-21T11:00:01.000000Z"),
        alert("a1", "2022-01-21T10:00:00.000000Z"),
        alert("b1", "2022-01-21T10:00:00.000000Z", rule="86601", src="10.0.0.9", sig="SURICATA TLS invalid record/traffic"),
        alert("a2", "2022-01-21T10:30:00.000000Z"),
    ]
    with gzip.open(tmp_path / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    requested: list[str] = []
    monkeypatch.setattr(OpenSearchClient, "index_exists", lambda self, index: requested.append(index) or True)
    monkeypatch.setattr(OpenSearchClient, "search_all", lambda self, index, query: iter(sorted(alerts, key=lambda a: a["doc_id"])))

    from_file, _ = cl.run_scenario("shaw", tmp_path, source="file")
    from_os, _ = cl.run_scenario("shaw", tmp_path / "unused", source="opensearch", opensearch_url="http://fake")

    assert from_os == from_file and requested == ["alerts-dev-shaw"]
    assert [r["doc_ids"] for r in from_os] == [["a1", "a2"], ["b1"], ["a3"]]
    monkeypatch.setattr(OpenSearchClient, "index_exists", lambda self, index: False)
    with pytest.raises(FileNotFoundError, match="load_opensearch"):
        cl.run_scenario("shaw", tmp_path, source="opensearch")
