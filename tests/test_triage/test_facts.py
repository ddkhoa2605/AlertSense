"""Fact Extractor tất định + Admissibility, trên ledger dựng tay (không cần dữ liệu thật)."""

from __future__ import annotations

import itertools
from typing import Any

import pytest

from src.agents.triage.entailment import UNRESOLVED, evaluate
from src.agents.triage.facts import (
    EXTRACTORS,
    MAX_EVIDENCE_PER_SLOT,
    UNRESOLVED_FILL,
    build_answers,
    fill_slots,
    unanswered_required,
)
from src.agents.triage.planner import plan
from src.agents.triage.policy import load_policies

POLICIES = load_policies()
WS, PE = POLICIES["web_scan"], POLICIES["privilege_escalation"]
IDX = "alerts-dev-shaw"
_ids = itertools.count(1)


def _cluster(rule_id: str, src_ip: str | None = "NET_EXT.122") -> dict[str, Any]:
    return {
        "cluster_id": "cl-shaw-9", "key": {"rule_id": rule_id, "host": "HOST_004", "src_ip": src_ip},
        "first_ts": "2022-01-24T02:10:00.000000Z", "last_ts": "2022-01-24T03:46:00.000000Z",
    }


ALERT = {"doc_id": "1.1", "user": "USER_0007"}


def _entry(qid: str, status: str = "FOUND", field: str | None = None, value: Any = None, doc: str = "d1",
           count: int | None = 10, index: str = IDX, tool: str = "log_search", template: str = "t") -> dict[str, Any]:
    found = status == "FOUND"
    return {
        "schema_version": "1", "evidence_id": f"ev-{next(_ids):04d}", "run_id": "run-20261121-dev-D",
        "cluster_id": "cl-shaw-9", "question_id": qid, "tool": tool, "query_template": template, "params": {},
        "status": status,
        "source": {"index": index, "doc_id": doc, "field": field} if found else None,
        "value": value if found else None,
        "host_alert_count_in_window": count, "untrusted": found and field in ("user_agent", "url"),
        "query_hash": "0123456789abcdef", "retrieved_at": "2026-11-21T01:00:00Z",
    }


def _fills(policy, rule_id, ledger, **cluster_kw):
    planned = plan(_cluster(rule_id, **cluster_kw), ALERT, policy)
    return planned, fill_slots(planned, ledger, policy)


def _value(fills, slot) -> str:
    return fills[slot].value


# --- value_map: slot FOUND / NONE ------------------------------------------------------------------


def test_found_value_map_cites_at_most_two_distinct_entries() -> None:
    q2 = [_entry("web_scan#q2", field="rule.id", value="31151", doc=f"d{i}") for i in range(30)]
    _, fills = _fills(WS, "31101", q2)
    fill = fills["scan_activity_same_source"]
    assert fill.value == "FOUND" and len(fill.evidence) == MAX_EVIDENCE_PER_SLOT
    assert set(fill.evidence) <= {e["evidence_id"] for e in q2}


def test_duplicate_events_count_once() -> None:
    same = [_entry("web_scan#q2", field="rule.id", value="31151", doc="dup") for _ in range(3)]
    _, fills = _fills(WS, "31101", same)
    assert len(fills["scan_activity_same_source"].evidence) == 1


def test_none_with_alerts_in_window_is_admissible() -> None:
    _, fills = _fills(WS, "31101", [_entry("web_scan#q2", "NONE", count=37)])
    assert _value(fills, "scan_activity_same_source") == "NONE"
    assert len(fills["scan_activity_same_source"].evidence) == 1


def test_none_with_empty_window_is_unresolved_d2() -> None:
    """Cửa sổ không có log thì 'không có X' không có nghĩa."""
    _, fills = _fills(WS, "31101", [_entry("web_scan#q2", "NONE", count=0)])
    assert fills["scan_activity_same_source"] == UNRESOLVED_FILL


@pytest.mark.parametrize("status", ["ERROR", "TIMEOUT"])
def test_tool_failure_is_unresolved(status) -> None:
    _, fills = _fills(WS, "31101", [_entry("web_scan#q2", status, count=None)])
    assert _value(fills, "scan_activity_same_source") == UNRESOLVED
    assert fills["scan_activity_same_source"].evidence == ()


def test_unrunnable_question_is_unresolved() -> None:
    planned, fills = _fills(WS, "31101", [], src_ip=None)  # q2 cần src_ip; ledger rỗng nên q1, q4 cũng chưa có bằng chứng
    assert {s: f.value for s, f in fills.items()} == {
        "scanner_signature": UNRESOLVED, "scan_activity_same_source": UNRESOLVED, "scan_breadth": UNRESOLVED,
        "source_host_breadth": UNRESOLVED, "probe_paths": UNRESOLVED, "request_explained": UNRESOLVED, "web_followup": UNRESOLVED,
        "source_peer_breadth": UNRESOLVED,
    }
    assert unanswered_required(planned, fills) == ["web_scan#q1", "web_scan#q2"]  # q4 không bắt buộc


def test_mixed_statuses_for_one_question_raise() -> None:
    ledger = [_entry("web_scan#q2", field="rule.id", value="1"), _entry("web_scan#q2", "NONE")]
    with pytest.raises(ValueError, match="nhiều trạng thái"):
        _fills(WS, "31101", ledger)


# --- scanner_signature --------------------------------------------------------------------------------


def test_wpscan_wins_over_nmap_in_the_same_cluster() -> None:
    q1 = [
        _entry("web_scan#q1", field="user_agent", value="Mozilla/5.0 (compatible; Nmap Scripting Engine)", doc="a"),
        _entry("web_scan#q1", field="user_agent", value="WPScan v3.8.20 (https://wpscan.com/)", doc="b"),
    ]
    _, fills = _fills(WS, "31101", q1)
    assert _value(fills, "scanner_signature") == "WPSCAN"
    assert fills["scanner_signature"].evidence == (q1[1]["evidence_id"],)


@pytest.mark.parametrize(
    ("field", "value"),
    [("user_agent", "Mozilla/5.00 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"),
     ("url", "/nmaplowercheck1642996740")],
)
def test_nmap_by_user_agent_or_url(field, value) -> None:
    _, fills = _fills(WS, "31101", [_entry("web_scan#q1", field=field, value=value)])
    assert _value(fills, "scanner_signature") == "NMAP"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("url", "/images/unmapped.png"),  # chứa chuỗi con "nmap"
        ("url", "/docs/nmap-install.html"),  # URL bình thường nhắc tới nmap không phải dấu vết quét
        ("url", "/a/nmaplowercheck1"),  # chỉ nhận khi URL bắt đầu bằng /nmaplowercheck
        ("user_agent", "Mozilla/5.0 snmapp-monitor/1.2"),
        ("user_agent", "unmapped-agent/1.0"),
        ("url", "/wpscan"),  # WPScan chỉ nhận qua User-Agent
        ("user_agent", "Mozilla/5.0 xwpscanx"),
    ],
)
def test_substring_lookalikes_are_not_scanner_traces(field, value) -> None:
    """Chuỗi con không đủ: nhầm thì cụm benign không được đóng, hoặc cụm khác bị gán nhầm công cụ."""
    _, fills = _fills(WS, "31101", [_entry("web_scan#q1", field=field, value=value)])
    assert _value(fills, "scanner_signature") == UNRESOLVED


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("user_agent", "Mozilla/5.00 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", "NMAP"),
        ("user_agent", "nmap", "NMAP"),
        ("user_agent", "WPScan v3.8.20 (https://wpscan.com/wordpress-security-scanner)", "WPSCAN"),
        ("url", "/nmaplowercheck1642996621", "NMAP"),
        ("url", "/NMAPLOWERCHECK", "NMAP"),
    ],
)
def test_real_scanner_traces_still_match(field, value, expected) -> None:
    _, fills = _fills(WS, "31101", [_entry("web_scan#q1", field=field, value=value)])
    assert _value(fills, "scanner_signature") == expected


def test_scanner_patterns_agree_between_tool_spec_and_extractor() -> None:
    """Tool (SCANNER_*_PATTERN trong base.py) lọc bằng mẫu nào thì bộ trích phải chấp nhận đúng những giá trị đó."""
    from src.tools.base import SCANNER_UA_PATTERN, SCANNER_URL_PATTERN

    samples = [
        ("user_agent", v) for v in ("Nmap Scripting Engine", "WPScan v3", "snmapp", "unmapped", "Mozilla/5.0", "-")
    ] + [("url", v) for v in ("/nmaplowercheck123", "/unmapped.png", "/nmap", "/index.php", "/wpscan")]
    for field, value in samples:
        by_tool = bool((SCANNER_UA_PATTERN if field == "user_agent" else SCANNER_URL_PATTERN).search(value))
        _, fills = _fills(WS, "31101", [_entry("web_scan#q1", field=field, value=value)])
        assert by_tool == (_value(fills, "scanner_signature") in ("NMAP", "WPSCAN")), (field, value)


def test_no_tool_trace_is_none() -> None:
    _, fills = _fills(WS, "31101", [_entry("web_scan#q1", "NONE", count=12)])
    assert _value(fills, "scanner_signature") == "NONE"


def test_found_but_unrecognised_value_is_unresolved() -> None:
    _, fills = _fills(WS, "31101", [_entry("web_scan#q1", field="user_agent", value="curl/7.81.0")])
    assert _value(fills, "scanner_signature") == UNRESOLVED


# --- scan_breadth ---------------------------------------------------------------------------------------


def _ws_peers(n):
    """related_alerts/peer_breadth_by_source (web_scan#q9, v6): một record cho mỗi đối tác."""
    return [_entry("web_scan#q9", field="dst_ip", value=f"NET_B.{i}", doc=f"p{i}") for i in range(n)]


def _hosts(n: int) -> list[dict[str, Any]]:
    """related_alerts/hosts_touched_by_source: MỘT record cho mỗi host phân biệt (v3, 2.2c)."""
    return [_entry("web_scan#q5", field="host", value=f"HOST_{i:03d}", doc=f"h{i}") for i in range(n)]


NEXTCLOUD_PREVIEW = "/remote.php/dav/files/USER_A/Photo.jpg?x=32&y=32&preview=1"


def _urls(n: int, repeat: bool = False, value: str | None = None) -> list[dict[str, Any]]:
    """v4 (4.4c): q4, q6, q7 cùng gọi distinct_urls_in_cluster nên mỗi câu có bộ entry riêng; q8 (web_followup) có log, không có gì."""
    def url(i: int) -> str:
        return value or ("/a" if repeat else f"/page{i}")
    return [_entry(q, field="url", value=url(i), doc=f"d{i}") for q in ("web_scan#q4", "web_scan#q6", "web_scan#q7") for i in range(n)] + [
        _entry("web_scan#q8", "NONE", count=5)]


@pytest.mark.parametrize(("n", "expected"), [(1, "NARROW"), (3, "NARROW"), (4, "WIDE"), (50, "WIDE")])
def test_scan_breadth_threshold_is_four_distinct_urls(n, expected) -> None:
    _, fills = _fills(WS, "31101", _urls(n))
    assert _value(fills, "scan_breadth") == expected


def test_repeating_one_url_is_narrow() -> None:
    _, fills = _fills(WS, "31101", _urls(10, repeat=True))
    assert _value(fills, "scan_breadth") == "NARROW"


# --- session_via, actor_class ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("processes", "expected"),
    [(["su"], "SU_SUDO"), (["sudo"], "SU_SUDO"), (["sshd"], "SSH"), (["sshd", "su"], "SU_SUDO"), (["cron"], "OTHER")],
)
def test_session_via(processes, expected) -> None:
    q1 = [_entry("privilege_escalation#q1", field="process", value=p, doc=f"d{i}") for i, p in enumerate(processes)]
    _, fills = _fills(PE, "5501", q1, src_ip=None)
    assert _value(fills, "session_via") == expected


def test_session_via_without_process_is_unresolved() -> None:
    _, fills = _fills(PE, "5501", [_entry("privilege_escalation#q1", "NONE", count=2)], src_ip=None)
    assert _value(fills, "session_via") == UNRESOLVED


@pytest.mark.parametrize(
    ("account_type", "expected"),
    [("privileged_admin", "PRIVILEGED_ADMIN"), ("service_account", "SERVICE_ACCOUNT"),
     ("mailbox_user", "MAILBOX_USER"), ("local_account", "LOCAL_ACCOUNT"), ("khong_ro", UNRESOLVED)],
)
def test_actor_class_from_cmdb_account_type(account_type, expected) -> None:
    q2 = [_entry("privilege_escalation#q2", field="account_type", value=account_type, doc="USER_0007", index="cmdb")]
    _, fills = _fills(PE, "5402", q2, src_ip=None)
    assert _value(fills, "actor_class") == expected


def test_actor_class_missing_profile_is_unresolved_without_hurting_other_slots() -> None:
    ledger = [
        _entry("privilege_escalation#q2", "NONE", count=None, tool="asset_lookup", template="user_profile"),
        _entry("privilege_escalation#q3", field="rule.id", value="31101", doc="s1"),
        _entry("privilege_escalation#q3", field="rule.id", value="31101", doc="s2"),
    ]
    planned, fills = _fills(PE, "5402", ledger, src_ip=None)
    assert fills["actor_class"] == UNRESOLVED_FILL
    assert _value(fills, "host_recently_attacked") == "FOUND"
    assert unanswered_required(planned, fills) == []  # q2 không bắt buộc


# --- answers, unanswered_required, đủ điều kiện cho verdict.json -----------------------------------------


def test_answers_follow_slot_values_and_carry_evidence() -> None:
    ledger = [
        _entry("web_scan#q1", field="user_agent", value="WPScan v3"),
        _entry("web_scan#q2", field="rule.id", value="31151", doc="x1"),
        _entry("web_scan#q2", field="rule.id", value="31104", doc="x2"),
        *_urls(2),
        *_hosts(1),
        *_ws_peers(1),
    ]
    planned, fills = _fills(WS, "31101", ledger)
    answers = {a["question_id"]: a for a in build_answers(planned, fills)}
    assert answers["web_scan#q1"]["answer"] == "YES"  # WPSCAN
    assert answers["web_scan#q2"]["answer"] == "YES"
    assert answers["web_scan#q4"]["answer"] == "NO"  # NARROW
    assert answers["web_scan#q5"]["answer"] == "NO"  # 1 host: NARROW
    assert all(a["evidence"] for a in answers.values())


def test_answer_is_unknown_when_slot_unresolved() -> None:
    planned, fills = _fills(WS, "31101", [_entry("web_scan#q2", "ERROR", count=None)])
    answers = {a["question_id"]: a for a in build_answers(planned, fills)}
    assert answers["web_scan#q2"] == {"question_id": "web_scan#q2", "answer": "UNKNOWN", "evidence": []}


def test_categorical_slots_have_no_answer() -> None:
    q1 = [_entry("privilege_escalation#q1", field="process", value="su")]
    planned, fills = _fills(PE, "5501", q1, src_ip=None)
    assert all(a["question_id"] != "privilege_escalation#q1" for a in build_answers(planned, fills))


@pytest.mark.parametrize("policy", [WS, PE], ids=["web_scan", "privilege_escalation"])
def test_every_classification_slot_has_an_extractor(policy) -> None:
    """Thêm slot phân loại vào policy mà quên hàm trích thì fail ở đây, không phải lúc demo."""
    for q in policy["questions"]:
        if not q.get("value_map"):
            assert q["slot"] in EXTRACTORS, f"{policy['family']}#{q['id']}: slot {q['slot']} thiếu hàm trích"


def test_slot_without_extractor_or_value_map_raises() -> None:
    import copy

    policy = copy.deepcopy(WS)
    policy["fact_slots"]["la_hoac"] = {"values": ["A", "B"]}
    policy["questions"].append(dict(policy["questions"][0], id="q9", slot="la_hoac"))
    ledger = [_entry("web_scan#q9", field="user_agent", value="x")]
    with pytest.raises(ValueError, match="la_hoac"):
        fill_slots(plan(_cluster("31101"), ALERT, policy), ledger, policy)


# --- Từ ledger tới verdict (slot + entailment) -------------------------------------------------------------


def _decide(policy, rule_id, ledger, **kw):
    planned, fills = _fills(policy, rule_id, ledger, **kw)
    return evaluate(policy, rule_id, {s: f.value for s, f in fills.items()}), fills


def test_wpscan_cluster_is_tp_high_with_evidence_for_every_slot() -> None:
    ledger = [
        _entry("web_scan#q1", field="user_agent", value="WPScan v3.8.20"),
        _entry("web_scan#q2", field="rule.id", value="31151", doc="x1"),
        _entry("web_scan#q2", field="rule.id", value="31104", doc="x2"),
        *_urls(5),
        *_hosts(1),
        *_ws_peers(1),
    ]
    decision, fills = _decide(WS, "31101", ledger)
    assert (decision.label, decision.priority, decision.matched_row) == ("TP", "HIGH", 1)
    assert all(f.evidence for f in fills.values())


def test_benign_cluster_is_btp_and_may_be_closed() -> None:
    # v4 (4.4c): dòng đóng đòi mọi URL là request ảnh thu nhỏ Nextcloud (q7 APP_BEHAVIOR).
    ledger = [_entry("web_scan#q1", "NONE", count=12), _entry("web_scan#q2", "NONE", count=40), *_urls(2, value=NEXTCLOUD_PREVIEW),
              *_hosts(2), *_ws_peers(1)]
    decision, _ = _decide(WS, "31101", ledger)
    assert (decision.label, decision.close_suggestion_allowed) == ("BTP", True)


def test_empty_window_turns_a_benign_looking_cluster_into_needs_evidence() -> None:
    ledger = [_entry("web_scan#q1", "NONE", count=12), _entry("web_scan#q2", "NONE", count=0), *_urls(2)]
    decision, _ = _decide(WS, "31101", ledger)
    assert decision.label == "NEEDS_EVIDENCE" and not decision.close_suggestion_allowed


def test_5402_after_scan_is_tp_critical() -> None:
    ledger = [
        _entry("privilege_escalation#q2", field="account_type", value="local_account", doc="USER_1", index="cmdb"),
        _entry("privilege_escalation#q3", field="rule.id", value="31101", doc="s1"),
        _entry("privilege_escalation#q3", field="rule.id", value="31101", doc="s2"),
    ]
    decision, fills = _decide(PE, "5402", ledger, src_ip=None)
    assert (decision.label, decision.priority) == ("TP", "CRITICAL")
    assert "session_via" not in fills  # không áp cho 5402


def test_every_resolved_slot_carries_evidence() -> None:
    """verdict.json: slot khác UNRESOLVED phải có ≥ 1 bằng chứng; UNRESOLVED thì không có."""
    ledger = [
        _entry("web_scan#q1", field="user_agent", value="WPScan v3"),
        _entry("web_scan#q2", "ERROR", count=None),
        *_urls(5),
    ]
    _, fills = _fills(WS, "31101", ledger)
    assert fills["scanner_signature"].value == "WPSCAN" and fills["scan_breadth"].value == "WIDE"
    for fill in fills.values():
        assert bool(fill.evidence) == (fill.value != UNRESOLVED)
    assert fills["scan_activity_same_source"].as_dict() == {"value": UNRESOLVED, "evidence": []}


# --- v3 (2.2c): source_host_breadth và auth_failures_before_session ---------------------------------------------


@pytest.mark.parametrize(("n", "expected"), [(1, "NARROW"), (2, "NARROW"), (3, "BROAD"), (6, "BROAD")])
def test_source_host_breadth_threshold_is_three_distinct_hosts(n, expected) -> None:
    """Ngưỡng 3: cụm benign dev chạm tối đa 2 host (report/de_xuat_template_va_entailment.md mục 1.3)."""
    _, fills = _fills(WS, "31101", _hosts(n))
    assert fills["source_host_breadth"].value == expected and fills["source_host_breadth"].evidence


def test_source_host_breadth_counts_distinct_hosts_not_records() -> None:
    same = [_entry("web_scan#q5", field="host", value="HOST_001", doc=f"d{i}") for i in range(5)]
    _, fills = _fills(WS, "31101", same)
    assert fills["source_host_breadth"].value == "NARROW"


def test_source_host_breadth_without_a_host_record_is_unresolved_not_guessed() -> None:
    other = [_entry("web_scan#q5", field="rule.id", value="31101")]
    _, fills = _fills(WS, "31101", other)
    assert fills["source_host_breadth"] == UNRESOLVED_FILL


@pytest.mark.parametrize("status", ["NONE", "ERROR", "TIMEOUT", "SKIPPED_BUDGET"])
def test_source_host_breadth_is_unresolved_when_the_source_cannot_be_counted(status) -> None:
    """Nguồn không có alert nào, tool lỗi hoặc hết ngân sách: không biết nguồn chạm bao nhiêu host, nên không được đóng."""
    _, fills = _fills(WS, "31101", [_entry("web_scan#q5", status, count=0 if status == "NONE" else None)])
    assert fills["source_host_breadth"] == UNRESOLVED_FILL


def test_source_host_breadth_unrunnable_without_src_ip() -> None:
    _, fills = _fills(WS, "31101", [], src_ip=None)
    assert fills["source_host_breadth"] == UNRESOLVED_FILL


def test_answers_for_the_new_slots_mean_yes_for_broad_and_found() -> None:
    planned, fills = _fills(WS, "31101", _hosts(3))
    answers = {a["question_id"]: a for a in build_answers(planned, fills)}
    assert answers["web_scan#q5"]["answer"] == "YES" and answers["web_scan#q5"]["evidence"]
    q4 = [_entry("privilege_escalation#q4", field="rule.id", value="2501", doc="f1", tool="related_alerts",
                 template="auth_failures_before_on_host")]
    planned, fills = _fills(PE, "5501", q4, src_ip=None)
    answers = {a["question_id"]: a for a in build_answers(planned, fills)}
    assert fills["auth_failures_before_session"].value == "FOUND" and answers["privilege_escalation#q4"]["answer"] == "YES"


def test_nmap_on_a_broad_source_is_tp_low_even_without_other_activity() -> None:
    """Dev: cl-russellmitchell-1330 / 1349 / 1350 (q1 NMAP, q2 NONE, chạm 6 host)."""
    ledger = [_entry("web_scan#q1", field="user_agent", value="Mozilla/5.0 (compatible; Nmap Scripting Engine)"),
              _entry("web_scan#q2", "NONE", count=40), *_urls(2), *_hosts(6)]
    decision, _ = _decide(WS, "31101", ledger)
    assert (decision.label, decision.priority, decision.close_suggestion_allowed) == ("TP", "LOW", False)


def test_a_benign_looking_cluster_is_never_closed_when_the_source_is_broad_or_unknown() -> None:
    base = [_entry("web_scan#q1", "NONE", count=12), _entry("web_scan#q2", "NONE", count=40), *_urls(2)]
    for hosts in (_hosts(3), []):  # BROAD, và không có q5 trong ledger (UNRESOLVED)
        decision, _ = _decide(WS, "31101", [*base, *hosts])
        assert (decision.label, decision.close_suggestion_allowed) == ("NEEDS_EVIDENCE", False)


# --- A2a (04/12): source_peer_breadth của tls_noise / infra_noise ------------------------------------------------

TLS = POLICIES["tls_noise"]


def _tls_fills(ledger):
    cluster = {**_cluster("86601"), "suricata_signatures": ["SURICATA TLS invalid record/traffic"]}
    planned = plan(cluster, ALERT, TLS)
    return planned, fill_slots(planned, ledger, TLS)


def _peers(*pairs: tuple[str, str]) -> list[dict[str, Any]]:
    """related_alerts/peer_breadth_by_source: một record cho mỗi dst_ip (86601) hoặc host (alert khác) phân biệt."""
    return [_entry("tls_noise#q2", field=field, value=value, doc=f"p{i}") for i, (field, value) in enumerate(pairs)]


@pytest.mark.parametrize(
    ("pairs", "expected"),
    [
        ((("dst_ip", "NET_B.1"),), "NARROW"),
        ((("dst_ip", "NET_B.1"), ("host", "HOST_001")), "NARROW"),
        ((("dst_ip", "NET_B.1"), ("dst_ip", "NET_B.2"), ("dst_ip", "NET_B.3")), "BROAD"),
        # cận trên: hai máy có thể bị đếm thành bốn (IP và tên), không bao giờ đếm thiếu
        ((("dst_ip", "NET_B.1"), ("dst_ip", "NET_B.2"), ("host", "HOST_001"), ("host", "HOST_002")), "BROAD"),
    ],
)
def test_source_peer_breadth_adds_destinations_and_hosts(pairs, expected) -> None:
    _, fills = _tls_fills(_peers(*pairs))
    assert fills["source_peer_breadth"].value == expected and fills["source_peer_breadth"].evidence


@pytest.mark.parametrize("status", ["NONE", "ERROR", "TIMEOUT", "SKIPPED_BUDGET"])
def test_source_peer_breadth_is_unresolved_without_records(status) -> None:
    _, fills = _tls_fills([_entry("tls_noise#q2", status, count=0 if status == "NONE" else None)])
    assert fills["source_peer_breadth"] == UNRESOLVED_FILL


def test_source_peer_breadth_counts_one_ip_once_across_both_directions() -> None:
    _, fills = _tls_fills(_peers(("dst_ip", "NET_B.1"), ("src_ip", "NET_B.1"), ("src_ip", "NET_B.2")))
    assert fills["source_peer_breadth"].value == "NARROW"
    _, fills = _tls_fills(_peers(("dst_ip", "NET_B.1"), ("src_ip", "NET_B.2"), ("src_ip", "NET_B.3")))
    assert fills["source_peer_breadth"].value == "BROAD"
