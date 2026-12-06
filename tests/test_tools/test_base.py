"""Hợp đồng ToolResult (contracts/tool_result.json) và khung src/tools/base.py."""

from __future__ import annotations

import copy
import json
import time
from collections.abc import Callable
from typing import Any

import pytest

from src.agents.triage.contracts import CONTRACTS_DIR, validate
from src.tools import base
from src.tools.base import Hits, Record, ToolContext, ToolContractError, run

EXAMPLES = CONTRACTS_DIR / "examples"
CTX = ToolContext(store=None, scenario="russellmitchell", split="dev")  # type: ignore[arg-type]
IDX = "alerts-dev-russellmitchell"


@pytest.fixture
def examples() -> list[dict[str, Any]]:
    return json.loads((EXAMPLES / "tool_result.valid.json").read_text(encoding="utf-8"))


@pytest.fixture
def impl(monkeypatch):
    """Cài tạm hàm thân cho một template của DEMO_SPECS."""

    def _install(tool: str, template_id: str, fn: Callable) -> None:
        monkeypatch.setitem(base._IMPLS, (tool, template_id), fn)

    return _install


# --- Schema ---------------------------------------------------------------------------------


def test_examples_are_valid(examples) -> None:
    for ex in examples:
        assert validate(ex, "tool_result") == [], ex["template_id"]


def test_same_schema_version_as_other_contracts(examples) -> None:
    cluster = json.loads((CONTRACTS_DIR / "cluster.json").read_text(encoding="utf-8"))
    assert {ex["schema_version"] for ex in examples} == {cluster["properties"]["schema_version"]["const"]}


def _found(examples) -> dict[str, Any]:
    return copy.deepcopy(examples[0])


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: d.update(records=[], total_hits=0), id="found-without-records"),
        pytest.param(lambda d: d.update(error="x"), id="found-with-error"),
        pytest.param(lambda d: d.update(status="NONE"), id="none-with-records"),
        pytest.param(lambda d: d.update(status="ERROR", records=[], total_hits=0, truncated=False),
                     id="error-without-message"),
        pytest.param(lambda d: d["records"][0].update(value=None), id="null-value"),
        pytest.param(lambda d: d["records"][0].update(index="alerts-foo"), id="bad-index"),
        pytest.param(lambda d: d["records"][0].pop("untrusted"), id="missing-untrusted"),
        pytest.param(lambda d: d.update(tool="shell"), id="unknown-tool"),
        pytest.param(lambda d: d.update(query_hash="XYZ"), id="bad-hash"),
        pytest.param(lambda d: d.update(records=d["records"] * 26), id="over-50-records"),
        pytest.param(lambda d: d.update(host_alert_count_in_window=-1), id="negative-count"),
    ],
)
def test_schema_rejects(examples, mutate) -> None:
    doc = _found(examples)
    mutate(doc)
    assert validate(doc, "tool_result") != []


def test_maps_to_valid_evidence_entries(examples) -> None:
    """Investigation biến ToolResult thành EvidenceEntry: mọi trường cần có đều lấy được."""
    for n, tr in enumerate(examples):
        recs = tr["records"] or [None]
        for m, rec in enumerate(recs):
            entry = {
                "schema_version": "1",
                "evidence_id": f"ev-{n}-{m}",
                "run_id": "run-20261116-dev-D-01",
                "cluster_id": "cl-russellmitchell-31",
                "question_id": "web_scan#q1",
                "tool": tr["tool"],
                "query_template": tr["template_id"],
                "params": tr["params"],
                "status": tr["status"],
                "source": None if rec is None else {k: rec[k] for k in ("index", "doc_id", "field")},
                "value": None if rec is None else rec["value"],
                "host_alert_count_in_window": tr["host_alert_count_in_window"],
                "untrusted": False if rec is None else rec["untrusted"],
                "query_hash": tr["query_hash"],
                "retrieved_at": "2026-11-19T01:00:00Z",
            }
            assert validate(entry, "evidence") == [], (tr["template_id"], m)


# --- run() ----------------------------------------------------------------------------------

P_CLUSTER = {"cluster_id": "cl-russellmitchell-31"}


def test_found_result_is_valid_and_marks_untrusted(impl) -> None:
    impl("log_search", "scanner_signature_in_cluster", lambda p, c: Hits(
        [Record(IDX, "1.1", "user_agent", "Nmap Scripting Engine"), Record(IDX, "1.2", "rule.id", "31101")],
        host_alert_count_in_window=12,
    ))
    res = run("log_search", "scanner_signature_in_cluster", P_CLUSTER, CTX)
    assert validate(res, "tool_result") == []
    assert res["status"] == "FOUND" and res["total_hits"] == 2 and not res["truncated"]
    assert [r["untrusted"] for r in res["records"]] == [True, False]
    assert res["query_hash"] == base.query_hash("log_search", "scanner_signature_in_cluster", P_CLUSTER)


@pytest.mark.parametrize("field", ["dns_query", "http_hostname", "dns_queries"])
def test_dns_query_record_is_untrusted(impl, field) -> None:
    impl("log_search", "scanner_signature_in_cluster", lambda p, c: Hits(
        [Record(IDX, "1.1", field, "example.com")],
    ))
    res = run("log_search", "scanner_signature_in_cluster", P_CLUSTER, CTX)
    assert res["records"][0]["untrusted"] is True


def test_none_result(impl) -> None:
    impl("log_search", "session_process", lambda p, c: Hits([], host_alert_count_in_window=3))
    res = run("log_search", "session_process", P_CLUSTER, CTX)
    assert validate(res, "tool_result") == []
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 3


def test_truncates_to_max_records(impl) -> None:
    recs = [Record(IDX, f"d{i}", "rule.id", "31101") for i in range(120)]
    impl("log_search", "distinct_urls_in_cluster", lambda p, c: Hits(recs, total_hits=7634))
    res = run("log_search", "distinct_urls_in_cluster", P_CLUSTER, CTX)
    assert validate(res, "tool_result") == []
    assert len(res["records"]) == base.MAX_RECORDS and res["total_hits"] == 7634 and res["truncated"]


def test_exception_becomes_error(impl) -> None:
    def boom(p, c):
        raise RuntimeError("index hỏng")

    impl("log_search", "session_process", boom)
    res = run("log_search", "session_process", P_CLUSTER, CTX)
    assert validate(res, "tool_result") == []
    assert res["status"] == "ERROR" and "index hỏng" in res["error"]


def test_slow_template_becomes_timeout(impl) -> None:
    impl("log_search", "session_process", lambda p, c: (time.sleep(0.5), Hits([]))[1])
    res = run("log_search", "session_process", P_CLUSTER, CTX, timeout_s=0.05)
    assert validate(res, "tool_result") == []
    assert res["status"] == "TIMEOUT"


@pytest.mark.parametrize(
    ("tool", "template", "params"),
    [
        pytest.param("log_search", "khong_co", P_CLUSTER, id="unknown-template"),
        pytest.param("log_search", "session_process", {}, id="missing-param"),
        pytest.param("log_search", "session_process", {**P_CLUSTER, "x": "1"}, id="extra-param"),
        pytest.param("log_search", "session_process", {"cluster_id": ""}, id="empty-param"),
    ],
)
def test_programming_errors_raise(impl, tool, template, params) -> None:
    impl("log_search", "session_process", lambda p, c: Hits([]))
    with pytest.raises(ToolContractError):
        run(tool, template, params, CTX)


def test_unimplemented_template_raises(monkeypatch) -> None:
    monkeypatch.delitem(base._IMPLS, ("asset_lookup", "user_profile"), raising=False)  # không phụ thuộc thứ tự import
    with pytest.raises(ToolContractError):
        run("asset_lookup", "user_profile", {"user": "USER_0007"}, CTX)


def test_found_count_without_records_is_rejected(impl) -> None:
    impl("log_search", "session_process", lambda p, c: Hits([], total_hits=5))
    with pytest.raises(ToolContractError):
        run("log_search", "session_process", P_CLUSTER, CTX)


def test_register_requires_spec() -> None:
    with pytest.raises(ToolContractError):
        base.register("log_search", "khong_co")


def test_specs_match_families_draft_names() -> None:
    """Tên query_template của demo khớp docs/families.yaml (PR #94)."""
    names = {(s.tool, s.template_id) for s in base.DEMO_SPECS}
    assert names == {
        ("log_search", "scanner_signature_in_cluster"),
        ("log_search", "distinct_urls_in_cluster"),
        ("log_search", "session_process"),
        ("log_search", "alerts_in_cluster_count"),
        ("related_alerts", "same_source_scan_alerts"),
        ("related_alerts", "scan_alerts_before_on_host"),
        ("related_alerts", "priv_events_before_on_host"),
        ("related_alerts", "hosts_touched_by_source"),
        ("related_alerts", "peer_breadth_by_source"),  # A2a
        ("related_alerts", "observation_coverage"),  # coverage gate B
        ("related_alerts", "auth_failures_before_on_host"),
        ("related_alerts", "scan_alerts_from_source"),
        ("related_alerts", "suspicious_alerts_around_cluster"),
        ("log_search", "alerts_without_signature_in_cluster"),
        ("log_search", "alerts_not_known_noise_in_cluster"),  # infra_noise, 29/11
        ("log_search", "service_account_transition_in_cluster"),  # privilege_escalation v4, 4.4a
        ("log_search", "commands_in_cluster"),  # 4.4a
        ("related_alerts", "session_origin_scan"),  # 4.4a
        ("related_alerts", "host_changes_after_cluster"),  # 4.4a
        ("related_alerts", "ssh_activity_from_source_after"),  # recon_scan v2, 4.4b
        ("related_alerts", "auth_failures_from_source"),  # 4.4b
        ("related_alerts", "auth_success_from_source_after"),  # 4.4b
        ("related_alerts", "web_followup_from_source"),  # web_scan v4, 4.4c
        ("log_search", "all_urls_in_cluster"),  # 4.4c (Codex vòng 1): q7 đòi đủ mọi url
        ("log_search", "signatures_in_cluster"),
        ("related_alerts", "blockers_in_observed_window"),  # R43
        ("log_search", "dns_in_cluster_explained"),  # R42
        ("log_search", "apt_in_cluster_explained"),  # R42  # tls_noise v4, 4.4d
        ("related_alerts", "blockers_breakdown"),  # PR-B1 (R40)
        ("related_alerts", "same_signature_pair_before"),  # 4.4d
        ("asset_lookup", "user_profile"),
    }
    for s in base.DEMO_SPECS:
        assert not set(s.params) & base.UNTRUSTED_FIELDS, s.template_id


def test_d13c_specs_have_the_agreed_params() -> None:
    """Issue #141: bộ tham số hai template mới đã chốt; Khoa (extractor, policy) và Dương (hàm thân) cùng dựa vào đây."""
    assert base.spec("related_alerts", "hosts_touched_by_source").params == ("src_ip", "from", "to", "margin")
    # 4.4a (30/11): thêm `user` (thất bại của user khác không làm chứng cho phiên này). Dương review lại hợp đồng.
    assert base.spec("related_alerts", "auth_failures_before_on_host").params == ("host", "before", "window", "user")


def test_same_source_scan_alerts_excludes_own_rule() -> None:
    """Không có rule_id thì cụm 31101 tự khớp alert của chính nó: mọi cụm ra FOUND, kể cả benign."""
    assert "rule_id" in base.spec("related_alerts", "same_source_scan_alerts").params


@pytest.mark.parametrize("template", ["scanner_signature_in_cluster", "session_process"])
def test_distinct_value_templates_say_so(template) -> None:
    """Cụm 7.000 alert: cắt 50 record theo thời gian có thể làm mất alert WPScan đứng sau alert Nmap."""
    assert "phân biệt" in base.spec("log_search", template).records


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Mozilla/5.00 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", True),
        ("WPScan v3.8.20 (https://wpscan.com/wordpress-security-scanner)", True),
        ("nmap", True),
        ("Mozilla/5.0 snmapp-monitor/1.2", False),  # chuỗi con không phải Nmap
        ("unmapped-agent/1.0", False),
        ("Mozilla/5.0 (Windows NT 10.0)", False),
        ("-", False),
    ],
)
def test_scanner_user_agent_pattern_matches_whole_words_only(value, expected) -> None:
    assert bool(base.SCANNER_UA_PATTERN.search(value)) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("/nmaplowercheck1642996621", True),
        ("/NMAPLOWERCHECK", True),
        ("/images/unmapped.png", False),  # chứa chuỗi con "nmap"
        ("/docs/nmap-install.html", False),
        ("/a/nmaplowercheck1", False),  # chỉ nhận khi URL bắt đầu bằng /nmaplowercheck
        ("/wpscan", False),  # WPScan chỉ nhận qua User-Agent
    ],
)
def test_scanner_url_pattern_only_matches_nmap_lowercheck(value, expected) -> None:
    assert bool(base.SCANNER_URL_PATTERN.search(value)) is expected


@pytest.mark.parametrize(
    ("signature", "expected"),
    [("ET SCAN Possible Nmap User-Agent Observed", True), ("ET SCAN NMAP -sS window 1024", True),
     ("SURICATA TLS invalid handshake message", False), ("ET INFO unmapped resource", False)],
)
def test_nmap_signature_for_suricata_rule_86601(signature, expected) -> None:
    assert bool(base.NMAP_SIGNATURE.search(signature)) is expected


@pytest.mark.parametrize(("raw", "minutes"), [("60m", 60), ("2h", 120), ("10m", 10)])
def test_parse_window(raw, minutes) -> None:
    assert base.parse_window(raw).total_seconds() == minutes * 60


@pytest.mark.parametrize("raw", ["60", "0m", "1d", "-5m", "60 m"])
def test_parse_window_rejects(raw) -> None:
    with pytest.raises(ToolContractError):
        base.parse_window(raw)
