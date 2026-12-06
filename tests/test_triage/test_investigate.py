"""Investigation: ToolResult → ledger, qua FakeToolbox (không cần dữ liệu thật)."""

from __future__ import annotations

import pytest

from src.agents.triage.contracts import check_citations, validate
from src.agents.triage.facts import fill_slots
from src.agents.triage.investigate import ContextToolbox, EvidenceIds, investigate
from src.agents.triage.planner import plan
from src.agents.triage.policy import load_policies
from src.tools import base
from src.tools.base import Hits, Record, ToolContext
from tests.test_triage.fakes import IDX, FakeToolbox, rec, tool_result

POLICIES = load_policies()
WS = POLICIES["web_scan"]
CLUSTER = {
    "cluster_id": "cl-shaw-2339", "key": {"rule_id": "31101", "host": "HOST_004", "src_ip": "NET_EXT.122"},
    "first_ts": "2022-01-24T02:10:00.000000Z", "last_ts": "2022-01-24T03:46:00.000000Z",
}
ALERT = {"doc_id": "1.1", "user": "USER_0007"}


def _toolbox() -> FakeToolbox:
    return FakeToolbox({
        ("log_search", "scanner_signature_in_cluster"): lambda p: tool_result(
            "log_search", "scanner_signature_in_cluster", p,
            records=[rec("user_agent", "WPScan v3", "a", True), rec("url", "/nmaplowercheck1", "b", True)]),
        ("related_alerts", "same_source_scan_alerts"): lambda p: tool_result(
            "related_alerts", "same_source_scan_alerts", p, "FOUND",
            [rec("rule.id", "31151", "x1"), rec("rule.id", "31104", "x2")], count=400),
        ("log_search", "distinct_urls_in_cluster"): lambda p: tool_result(
            "log_search", "distinct_urls_in_cluster", p, "NONE", count=12),
        ("related_alerts", "hosts_touched_by_source"): lambda p: tool_result(  # v3 (2.2c): một record cho mỗi host
            "related_alerts", "hosts_touched_by_source", p, "FOUND", [rec("host", "HOST_001", "h1")], count=30),
    })


def _run(toolbox, cluster=CLUSTER, ids=None):
    planned = plan(cluster, ALERT, WS)
    return planned, investigate(planned, toolbox, run_id="run-20261121-dev-D", cluster_id=cluster["cluster_id"], ids=ids)


def test_found_result_becomes_one_entry_per_record() -> None:
    planned, inv = _run(_toolbox())
    q1 = [e for e in inv.ledger if e["question_id"] == "web_scan#q1"]
    assert [(e["source"]["field"], e["value"], e["untrusted"]) for e in q1] == [
        ("user_agent", "WPScan v3", True), ("url", "/nmaplowercheck1", True),
    ]
    assert all(e["status"] == "FOUND" and e["host_alert_count_in_window"] == 10 for e in q1)
    assert inv.statuses == {"web_scan#q1": "FOUND", "web_scan#q2": "FOUND", "web_scan#q4": "NONE", "web_scan#q5": "FOUND",
                            "web_scan#q6": "NONE", "web_scan#q7": "NONE", "web_scan#q8": "NONE",
                            "web_scan#q9": "FOUND"}  # v4: q6, q7 cùng template với q4; v6: q9 đếm đối tác


def test_none_result_becomes_one_entry_without_source() -> None:
    _, inv = _run(_toolbox())
    (q4,) = [e for e in inv.ledger if e["question_id"] == "web_scan#q4"]
    assert q4["status"] == "NONE" and q4["source"] is None and q4["value"] is None and q4["untrusted"] is False
    assert q4["host_alert_count_in_window"] == 12


def test_every_entry_is_a_valid_evidence_entry_with_unique_ids() -> None:
    _, inv = _run(_toolbox())
    assert all(validate(e, "evidence") == [] for e in inv.ledger)
    ids = [e["evidence_id"] for e in inv.ledger]
    assert len(ids) == len(set(ids)) == 10 and ids[0] == "ev-0001"  # v4 (4.4c): q6, q7, q8; v6 (W5): q9


def test_evidence_ids_continue_across_clusters_of_one_run() -> None:
    ids = EvidenceIds()
    _, first = _run(_toolbox(), ids=ids)
    _, second = _run(_toolbox(), ids=ids)
    assert {e["evidence_id"] for e in first.ledger}.isdisjoint(e["evidence_id"] for e in second.ledger)


def test_unrunnable_question_does_not_call_the_tool() -> None:
    toolbox = _toolbox()
    cluster = {**CLUSTER, "key": {**CLUSTER["key"], "src_ip": None}}
    planned, inv = _run(toolbox, cluster)
    assert inv.statuses["web_scan#q2"] == "UNRESOLVED"
    assert all(call[1] != "same_source_scan_alerts" for call in toolbox.calls)
    assert not [e for e in inv.ledger if e["question_id"] == "web_scan#q2"]


@pytest.mark.parametrize("status", ["ERROR", "TIMEOUT"])
def test_tool_failure_is_kept_in_the_ledger_but_is_not_evidence(status) -> None:
    toolbox = _toolbox()
    toolbox.responses[("related_alerts", "same_source_scan_alerts")] = lambda p: tool_result(
        "related_alerts", "same_source_scan_alerts", p, status, count=None, error="vượt 5000 ms")
    planned, inv = _run(toolbox)
    (q2,) = [e for e in inv.ledger if e["question_id"] == "web_scan#q2"]
    assert q2["status"] == status and q2["source"] is None
    assert fill_slots(planned, inv.ledger, WS)["scan_activity_same_source"].value == "UNRESOLVED"


def test_invalid_tool_result_is_rejected() -> None:
    toolbox = _toolbox()
    toolbox.responses[("log_search", "distinct_urls_in_cluster")] = lambda p: {**tool_result(
        "log_search", "distinct_urls_in_cluster", p, "NONE"), "records": [rec("url", "/x")]}  # NONE mà có record
    with pytest.raises(ValueError, match="sai hợp đồng"):
        _run(toolbox)


def test_tool_answering_a_different_question_is_rejected() -> None:
    toolbox = _toolbox()
    toolbox.responses[("log_search", "distinct_urls_in_cluster")] = lambda p: tool_result(
        "log_search", "session_process", p, "NONE")
    with pytest.raises(ValueError, match="hỏi log_search/distinct_urls_in_cluster"):
        _run(toolbox)


def test_ledger_supports_citations_of_the_same_run_and_cluster() -> None:
    """Ledger của investigate là thứ check_citations (D7) đối chiếu: trích dẫn lấy từ chính nó thì hợp lệ."""
    planned, inv = _run(_toolbox())
    fills = fill_slots(planned, inv.ledger, WS)
    verdict = {
        "run_id": "run-20261121-dev-D", "cluster_id": CLUSTER["cluster_id"],
        "evidence_refs": [], "fact_slots": {s: f.as_dict() for s, f in fills.items()}, "answers": [],
    }
    assert check_citations(verdict, inv.ledger) == []
    verdict["cluster_id"] = "cl-shaw-1"  # trích dẫn evidence của cụm khác
    assert check_citations(verdict, inv.ledger) != []


def test_context_toolbox_runs_registered_templates(monkeypatch) -> None:
    monkeypatch.setitem(
        base._IMPLS, ("log_search", "session_process"), lambda p, c: Hits([Record(IDX, "d1", "process", "sshd")]))
    toolbox = ContextToolbox(ToolContext(store=None, scenario="shaw", split="dev"))  # type: ignore[arg-type]
    result = toolbox.run("log_search", "session_process", {"cluster_id": "cl-shaw-1"})
    assert validate(result, "tool_result") == [] and result["status"] == "FOUND"
