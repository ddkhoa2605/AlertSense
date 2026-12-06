"""log_search (D1.3, demo MVP): 3 query template, chạy qua `run()` nên kiểm luôn hợp đồng tool_result.json."""

from __future__ import annotations

import pytest

import src.tools.log_search  # noqa: F401  (đăng ký template)
from src.agents.triage.contracts import validate
from src.tools.base import MAX_RECORDS, ToolContext, run
from src.tools.store import NormalizedStore
from tests.test_tools.test_store import alert, cluster, write_data

NMAP_UA = "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
WPSCAN_UA = "WPScan v3.8.20 (https://wpscan.com/wordpress-security-scanner)"


def _run(tmp_path, alerts, template, doc_ids=None):
    doc_ids = doc_ids if doc_ids is not None else [a["doc_id"] for a in alerts]
    norm, clusters_path = write_data(tmp_path, alerts, [cluster("cl-shaw-1", doc_ids)])
    ctx = ToolContext(store=NormalizedStore(norm, clusters_path), scenario="shaw", split="dev")
    result = run("log_search", template, {"cluster_id": "cl-shaw-1"}, ctx)
    assert validate(result, "tool_result") == []
    return result


def _pairs(result):
    return [(r["field"], r["value"], r["doc_id"]) for r in result["records"]]


def _ts(i: int) -> str:
    return f"2022-01-25T10:{i // 60:02d}:{i % 60:02d}.000000Z"


# ----------------------------------------------------------------- scanner_signature_in_cluster
def test_scanner_signature_one_record_per_distinct_value(tmp_path):
    alerts = [
        alert("d1", _ts(1), user_agent=NMAP_UA, url="/"),
        alert("d2", _ts(2), user_agent=NMAP_UA, url="/nmaplowercheck1642"),
        alert("d3", _ts(3), user_agent="curl/7.68", url="/index.php"),
    ]

    result = _run(tmp_path, alerts, "scanner_signature_in_cluster")

    assert result["status"] == "FOUND"
    assert result["total_hits"] == 3  # số lần khớp (alert, field): d1 UA; d2 UA + url
    assert result["host_alert_count_in_window"] == 3
    assert _pairs(result) == [("user_agent", NMAP_UA, "d1"), ("url", "/nmaplowercheck1642", "d2")]
    assert all(r["untrusted"] for r in result["records"])


def test_alert_with_both_nmap_ua_and_nmap_url_is_not_a_contract_error(tmp_path):
    """Review: một alert sinh 2 record; total_hits đếm theo (alert, field) nên không nhỏ hơn số record."""
    alerts = [alert("d1", _ts(1), user_agent=NMAP_UA, url="/nmaplowercheck123")]

    result = _run(tmp_path, alerts, "scanner_signature_in_cluster")

    assert result["status"] == "FOUND" and len(result["records"]) == 2 and result["total_hits"] == 2


def test_wpscan_agent_survives_many_nmap_urls(tmp_path):
    """Đặc tả: cụm wpscan có thể có hơn 50 alert Nmap đứng trước alert WPScan."""
    alerts = [alert(f"n{i:03d}", _ts(i), url=f"/nmaplowercheck{i}") for i in range(80)]
    alerts.append(alert("w1", _ts(90), user_agent=WPSCAN_UA, url="/wp-login.php"))

    result = _run(tmp_path, alerts, "scanner_signature_in_cluster")

    assert result["records"][0]["value"] == WPSCAN_UA
    assert result["truncated"] and len(result["records"]) == MAX_RECORDS and result["total_hits"] == 81


@pytest.mark.parametrize(
    "ua,url",
    [
        ("Mozilla/5.0 snmapp-monitor", "/images/unmapped.png"),  # chuỗi con, không phải từ nguyên
        ("Mozilla/5.0", "/static/nmaplowercheck1"),  # chỉ khớp ở đầu đường dẫn
    ],
)
def test_scanner_signature_uses_whole_word_patterns(tmp_path, ua, url):
    result = _run(tmp_path, [alert("d1", _ts(1), user_agent=ua, url=url)], "scanner_signature_in_cluster")

    assert result["status"] == "NONE" and result["host_alert_count_in_window"] == 1


# ----------------------------------------------------------------- distinct_urls_in_cluster
def test_distinct_urls_skip_empty_and_keep_first_alert(tmp_path):
    alerts = [
        alert("d1", _ts(1), url="/a"),
        alert("d2", _ts(2), url="/b"),
        alert("d3", _ts(3), url="/a"),
        alert("d4", _ts(4), url=""),
        alert("d5", _ts(5), url=None),
        alert("d6", _ts(6)),
    ]

    result = _run(tmp_path, alerts, "distinct_urls_in_cluster")

    assert _pairs(result) == [("url", "/a", "d1"), ("url", "/b", "d2")]
    assert result["total_hits"] == 2 and result["host_alert_count_in_window"] == 6


def test_cluster_without_urls_is_none_with_window_count(tmp_path):
    result = _run(tmp_path, [alert("d1", _ts(1)), alert("d2", _ts(2))], "distinct_urls_in_cluster")

    assert result["status"] == "NONE" and result["host_alert_count_in_window"] == 2


# ----------------------------------------------------------------- session_process
def test_session_process_distinct_values_and_alert_count(tmp_path):
    alerts = [
        alert("d1", _ts(1), process="sshd"),
        alert("d2", _ts(2), process="su"),
        alert("d3", _ts(3), process="sshd"),
        alert("d4", _ts(4)),
    ]

    result = _run(tmp_path, alerts, "session_process")

    assert _pairs(result) == [("process", "sshd", "d1"), ("process", "su", "d2")]
    assert result["total_hits"] == 3
    assert not any(r["untrusted"] for r in result["records"])  # process không thuộc untrusted_fields


def test_unknown_cluster_is_error_not_crash(tmp_path):
    norm, clusters_path = write_data(tmp_path, [], [cluster("cl-shaw-1", [])])
    ctx = ToolContext(store=NormalizedStore(norm, clusters_path), scenario="shaw", split="dev")

    result = run("log_search", "session_process", {"cluster_id": "cl-shaw-404"}, ctx)

    assert result["status"] == "ERROR" and "KeyError" in result["error"]


def test_cluster_count_preserves_total_when_records_are_truncated(tmp_path):
    alerts = [alert(f"d{i:03d}", _ts(i)) for i in range(60)]

    result = _run(tmp_path, alerts, "alerts_in_cluster_count")

    assert result["status"] == "FOUND"
    assert result["total_hits"] == result["host_alert_count_in_window"] == 60
    assert len(result["records"]) == MAX_RECORDS and result["truncated"]
    assert result["records"][0]["field"] == "rule.id"


def test_cluster_count_empty_and_wrong_context(tmp_path):
    result = _run(tmp_path, [], "alerts_in_cluster_count")
    assert result["status"] == "NONE" and result["host_alert_count_in_window"] == 0

    norm, clusters_path = write_data(tmp_path, [], [cluster("cl-shaw-1", [])])
    ctx = ToolContext(store=NormalizedStore(norm, clusters_path), scenario="russellmitchell", split="dev")
    result = run("log_search", "alerts_in_cluster_count", {"cluster_id": "cl-shaw-1"}, ctx)
    assert validate(result, "tool_result") == []
    assert result["status"] == "ERROR"
