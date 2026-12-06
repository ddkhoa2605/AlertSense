"""related_alerts: định nghĩa "alert quét", loại rule của cụm, cửa sổ, và host_alert_count_in_window."""

from __future__ import annotations

from typing import Any

import pytest

from src.agents.triage.contracts import validate
from src.tools import related_alerts as ra
from src.tools.base import ToolContext, ToolContractError, run
from tests.test_tools.fakes import InMemoryStore, make_alert

SRC = "NET_EXT.122"
P_SAME = {"src_ip": SRC, "host": "HOST_004", "from": "2022-01-24T02:10:00Z", "to": "2022-01-24T03:46:00Z",
          "margin": "60m", "rule_id": "31101"}


def ctx_for(*alerts) -> ToolContext:
    return ToolContext(store=InMemoryStore(alerts), scenario="shaw", split="dev")


def same_source(*alerts, **override):
    return run("related_alerts", "same_source_scan_alerts", {**P_SAME, **override}, ctx_for(*alerts))


def test_other_rule_from_same_source_on_same_host_is_found() -> None:
    res = same_source(
        make_alert("own1", "2022-01-24T02:30:00Z", "31101"),  # chính cụm: bị loại
        make_alert("a1", "2022-01-24T03:00:00Z", "31151"),
        make_alert("a2", "2022-01-24T03:05:00Z", "31104"),
    )
    assert validate(res, "tool_result") == []
    assert res["status"] == "FOUND" and res["total_hits"] == 2
    assert [(r["field"], r["value"]) for r in res["records"]] == [("rule.id", "31151"), ("rule.id", "31104")]
    assert res["records"][0]["index"] == "alerts-dev-shaw" and not res["records"][0]["untrusted"]
    assert res["host_alert_count_in_window"] == 3  # mọi alert của host trong cửa sổ, kể cả alert của cụm


def test_cluster_own_rule_alone_is_none_not_found() -> None:
    """Cụm benign chỉ có alert của chính nó: phải ra NONE (khác cửa sổ rỗng), nếu không mọi cụm đều là FOUND."""
    res = same_source(*[make_alert(f"own{i}", f"2022-01-24T02:{10 + i}:00Z", "31101") for i in range(5)])
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 5


def test_empty_window_is_none_with_zero_count() -> None:
    res = same_source(make_alert("far", "2022-01-25T09:00:00Z", "31151"))  # ngoài cửa sổ
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 0


@pytest.mark.parametrize(
    ("alert", "why"),
    [
        (make_alert("x", "2022-01-24T03:00:00Z", "31151", src_ip="NET_EXT.9"), "nguồn khác"),
        (make_alert("x", "2022-01-24T03:00:00Z", "31151", host="HOST_009"), "host khác"),
        (make_alert("x", "2022-01-24T03:00:00Z", "31151", scenario="russellmitchell"), "kịch bản khác"),
        (make_alert("x", "2022-01-24T03:00:00Z", "5503"), "không phải rule quét"),
        (make_alert("x", "2022-01-24T03:00:00Z", "86601", signature="SURICATA TLS invalid handshake"), "Suricata không phải Nmap"),
        (make_alert("x", "2022-01-24T05:00:00Z", "31151"), "ngoài to + margin (04:46)"),
        (make_alert("x", "2022-01-24T00:50:00Z", "31151"), "trước from - margin (01:10)"),
    ],
)
def test_alerts_that_must_not_match(alert, why) -> None:
    assert same_source(alert)["status"] == "NONE", why


def test_suricata_nmap_signature_counts_as_scan() -> None:
    res = same_source(make_alert("n1", "2022-01-24T03:00:00Z", "86601", signature="ET SCAN Possible Nmap User-Agent Observed"))
    assert res["status"] == "FOUND" and res["records"][0]["value"] == "86601"


def test_margin_is_applied_on_both_sides() -> None:
    early = make_alert("e", "2022-01-24T01:15:00Z", "31151")  # from - margin = 01:10
    late = make_alert("l", "2022-01-24T04:40:00Z", "31151")  # to + margin = 04:46
    assert same_source(early)["status"] == same_source(late)["status"] == "FOUND"
    assert same_source(early, margin="1m")["status"] == "NONE"


def test_large_result_keeps_true_total_and_caps_records() -> None:
    alerts = [make_alert(f"a{i}", "2022-01-24T03:00:00Z", "31151") for i in range(120)]
    res = same_source(*alerts)
    assert validate(res, "tool_result") == []
    assert (res["total_hits"], len(res["records"]), res["truncated"]) == (120, 50, True)


# --- scan_alerts_before_on_host ---------------------------------------------------------------------------

P_BEFORE = {"host": "HOST_004", "before": "2022-01-24T03:00:00Z", "window": "60m"}


def before(*alerts, **override):
    return run("related_alerts", "scan_alerts_before_on_host", {**P_BEFORE, **override}, ctx_for(*alerts))


def test_scan_before_on_host_any_source_found() -> None:
    res = before(
        make_alert("s1", "2022-01-24T02:30:00Z", "31101", src_ip="NET_EXT.50"),
        make_alert("pam", "2022-01-24T02:31:00Z", "5501", src_ip=None),
    )
    assert validate(res, "tool_result") == []
    assert res["status"] == "FOUND" and res["total_hits"] == 1
    assert res["records"][0]["doc_id"] == "s1" and res["host_alert_count_in_window"] == 2


def test_window_is_half_open_and_ends_before_the_cluster() -> None:
    at_cluster_start = make_alert("t", "2022-01-24T03:00:00Z", "31101")  # = before: không tính
    just_before = make_alert("j", "2022-01-24T02:59:59Z", "31101")
    at_window_start = make_alert("w", "2022-01-24T02:00:00Z", "31101")  # = before - 60m: tính
    assert before(at_cluster_start)["status"] == "NONE"
    assert before(just_before)["status"] == "FOUND"
    assert before(at_window_start)["status"] == "FOUND"


def test_host_without_logs_before_is_none_with_zero_count() -> None:
    res = before(make_alert("later", "2022-01-24T04:00:00Z", "31101"))
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 0


def test_other_host_scan_does_not_count() -> None:
    assert before(make_alert("o", "2022-01-24T02:30:00Z", "31101", host="HOST_009"))["status"] == "NONE"


def test_is_scan_alert_uses_the_web_scan_selector() -> None:
    from src.tools.base import WEB_SCAN_RULE_IDS

    assert all(ra.is_scan_alert(make_alert("x", "2022-01-24T03:00:00Z", r)) for r in WEB_SCAN_RULE_IDS)
    assert not ra.is_scan_alert(make_alert("x", "2022-01-24T03:00:00Z", "31509"))  # đăng nhập CMS, không phải quét


def test_priv_events_filter_process_and_keep_window_count() -> None:
    alerts = [
        make_alert("su", "2022-01-24T02:50:00Z", "5304"),
        make_alert("session", "2022-01-24T02:55:00Z", "5501", process="sudo"),
        make_alert("ssh", "2022-01-24T02:56:00Z", "5501", process="sshd"),
        make_alert("missing", "2022-01-24T02:57:00Z", "5502"),
        make_alert("boundary", "2022-01-24T03:00:00Z", "5402"),
        make_alert("other", "2022-01-24T02:58:00Z", "5403", host="HOST_009"),
    ]
    result = run("related_alerts", "priv_events_before_on_host", P_BEFORE, ctx_for(*alerts))
    assert validate(result, "tool_result") == []
    assert [r["doc_id"] for r in result["records"]] == ["su", "session"]
    assert [(r["field"], r["value"]) for r in result["records"]] == [
        ("rule.id", "5304"), ("process", "sudo")
    ]
    assert result["total_hits"] == 2 and result["host_alert_count_in_window"] == 4


def test_priv_events_none_with_and_without_host_logs() -> None:
    unrelated = make_alert("ssh", "2022-01-24T02:30:00Z", "5501", process="sshd")
    for alerts, count in [((unrelated,), 1), ((), 0)]:
        result = run("related_alerts", "priv_events_before_on_host", P_BEFORE, ctx_for(*alerts))
        assert validate(result, "tool_result") == []
        assert result["status"] == "NONE" and result["host_alert_count_in_window"] == count


# --- D1.3c (#141): hosts_touched_by_source -----------------------------------------------------------------------


def touched(*alerts, **override):
    params = {"src_ip": SRC, "from": "2022-01-24T02:10:00Z", "to": "2022-01-24T03:46:00Z", "margin": "10m"}
    return run("related_alerts", "hosts_touched_by_source", {**params, **override}, ctx_for(*alerts))


def test_hosts_touched_counts_distinct_hosts_across_the_scenario() -> None:
    res = touched(
        make_alert("a1", "2022-01-24T02:12:00Z", "31101", host="HOST_004"),
        make_alert("a2", "2022-01-24T02:13:00Z", "31151", host="HOST_004"),  # cùng host: một record
        make_alert("a3", "2022-01-24T02:20:00Z", "5706", host="HOST_005"),
        make_alert("a4", "2022-01-24T03:50:00Z", "31101", host="HOST_006"),  # trong margin 10 phút sau `to`
    )
    assert validate(res, "tool_result") == []
    assert res["status"] == "FOUND"
    assert [(r["field"], r["value"]) for r in res["records"]] == [
        ("host", "HOST_004"), ("host", "HOST_005"), ("host", "HOST_006")]
    assert not any(r["untrusted"] for r in res["records"]) and res["records"][0]["index"] == "alerts-dev-shaw"
    assert res["total_hits"] == res["host_alert_count_in_window"] == 4  # đếm alert, không đếm host


def test_hosts_touched_window_is_half_open_and_only_same_source_and_scenario() -> None:
    res = touched(
        make_alert("in_lo", "2022-01-24T02:00:00Z", "31101", host="HOST_001"),  # đúng from - margin: tính
        make_alert("at_hi", "2022-01-24T03:56:00Z", "31101", host="HOST_002"),  # đúng to + margin: không tính
        make_alert("other_src", "2022-01-24T02:30:00Z", "31101", host="HOST_003", src_ip="NET_EXT.9"),
        make_alert("no_src", "2022-01-24T02:30:00Z", "31101", host="HOST_004", src_ip=None),
        make_alert("other_scenario", "2022-01-24T02:30:00Z", "31101", host="HOST_005", scenario="russellmitchell"),
    )
    assert [r["value"] for r in res["records"]] == ["HOST_001"]
    assert res["total_hits"] == 1


def test_hosts_touched_unknown_source_is_none_with_zero_count() -> None:
    """Nguồn không có alert nào: NONE và count 0, tức không kết luận được (slot UNRESOLVED), không phải 'nguồn hẹp'."""
    res = touched(make_alert("a1", "2022-01-24T02:30:00Z", "31101", src_ip="NET_EXT.9"))
    assert res["status"] == "NONE" and res["total_hits"] == 0 and res["host_alert_count_in_window"] == 0


# --- D1.3c (#141): auth_failures_before_on_host ------------------------------------------------------------------


def failure(doc_id: str, ts: str, rule_id: str = "5503", groups=("authentication_failed",), host: str = "HOST_004"):
    a = make_alert(doc_id, ts, rule_id, host=host)
    a["rule"]["groups"] = list(groups) if groups is not None else None
    return a


def auth_failures(*alerts, **override):
    params = {"host": "HOST_004", "before": "2022-01-24T03:00:00Z", "window": "60m", "user": "USER_A"}
    return run("related_alerts", "auth_failures_before_on_host", {**params, **override}, ctx_for(*alerts))


def test_auth_failures_found_by_wazuh_group_not_by_rule_id() -> None:
    res = auth_failures(
        failure("f1", "2022-01-24T02:10:00Z", "5503", ("authentication_failed",)),
        failure("f2", "2022-01-24T02:20:00Z", "5551", ("authentication_failures",)),
        failure("f3", "2022-01-24T02:30:00Z", "5710", ("sshd", "authentication_failed")),  # rule không có trên dev
        failure("ok", "2022-01-24T02:40:00Z", "5501", ("pam", "authentication_success")),  # đăng nhập thành công
    )
    assert validate(res, "tool_result") == []
    assert res["status"] == "FOUND" and res["total_hits"] == 3
    assert [(r["field"], r["value"]) for r in res["records"]] == [
        ("rule.id", "5503"), ("rule.id", "5551"), ("rule.id", "5710")]
    assert res["host_alert_count_in_window"] == 4  # mọi alert của host trong cửa sổ


def test_auth_failures_window_is_half_open_and_filters_host() -> None:
    res = auth_failures(
        failure("lo", "2022-01-24T02:00:00Z"),  # đúng before - window: tính
        failure("at_before", "2022-01-24T03:00:00Z"),  # đúng before: không tính
        failure("other_host", "2022-01-24T02:30:00Z", host="HOST_009"),
    )
    assert [r["value"] for r in res["records"]] == ["5503"] and res["total_hits"] == 1
    assert [r["doc_id"] for r in res["records"]] == ["lo"]  # đúng alert ở biên dưới, không phải alert ở biên trên
    assert res["host_alert_count_in_window"] == 1


def test_auth_failures_none_with_logs_differs_from_empty_window() -> None:
    """Host có log nhưng không thất bại: NONE có nghĩa. Cửa sổ trống: NONE nhưng count 0, không kết luận được (D2)."""
    with_logs = auth_failures(failure("x", "2022-01-24T02:30:00Z", "5501", ("pam", "authentication_success")))
    assert with_logs["status"] == "NONE" and with_logs["host_alert_count_in_window"] == 1
    empty = auth_failures(failure("far", "2022-01-25T09:00:00Z"))
    assert empty["status"] == "NONE" and empty["host_alert_count_in_window"] == 0


@pytest.mark.parametrize("groups", [None, ()], ids=["groups-none", "groups-empty"])
def test_auth_failures_alert_without_groups_is_not_evidence_of_no_failure(groups) -> None:
    """Codex review 26/11: alert thiếu rule.groups (normalize mặc định []) trước đây ra NONE có log, tức 'không có thất bại'. Giờ ra ERROR
    (slot UNRESOLVED): không phân loại được thì không kết luận phủ định."""
    res = auth_failures(failure("n", "2022-01-24T02:30:00Z", groups=groups))
    assert validate(res, "tool_result") == []
    assert res["status"] == "ERROR" and "rule.groups" in res["error"]


def test_auth_failures_missing_groups_key_is_also_unclassifiable() -> None:
    a = failure("n", "2022-01-24T02:30:00Z")
    del a["rule"]["groups"]
    assert auth_failures(a)["status"] == "ERROR"


def test_auth_failures_clear_failure_still_found_next_to_an_unclassifiable_alert() -> None:
    res = auth_failures(failure("f", "2022-01-24T02:10:00Z"), failure("n", "2022-01-24T02:30:00Z", groups=None))
    assert res["status"] == "FOUND" and [r["doc_id"] for r in res["records"]] == ["f"]


def test_auth_failures_window_ends_before_the_later_session_of_a_cluster() -> None:
    """Giới hạn đã biết (docstring): before = first_ts bỏ sót thất bại giữa hai phiên của cùng cụm; before = last_ts thì thấy."""
    first_session, failed, second_session = "2022-01-24T02:00:00Z", "2022-01-24T02:09:00Z", "2022-01-24T02:10:00Z"
    ok = ("pam", "authentication_success")
    alerts = (failure("s1", first_session, "5501", ok), failure("bad", failed), failure("s2", second_session, "5501", ok))
    assert auth_failures(*alerts, before=first_session)["status"] == "NONE"
    assert auth_failures(*alerts, before=second_session)["status"] == "FOUND"
    assert auth_failures(*alerts, before=failed)["status"] == "NONE"  # đúng tại biên trên: loại trừ


def test_hosts_touched_orders_by_parsed_time_across_timezone_formats() -> None:
    """Fake store và store thật phải sắp theo thời gian đã parse: 16:59+07:00 = 09:59Z, sớm hơn 10:00Z."""
    res = touched(
        make_alert("late", "2022-01-24T10:00:00Z", "31101", host="HOST_005"),
        make_alert("early", "2022-01-24T16:59:00+07:00", "31101", host="HOST_004"),
        **{"from": "2022-01-24T09:55:00Z", "to": "2022-01-24T10:05:00Z"},
    )
    assert [r["doc_id"] for r in res["records"]] == ["early", "late"]


def test_hosts_touched_truncated_follows_cut_records_not_alert_count() -> None:
    four_alerts_three_hosts = touched(
        make_alert("a1", "2022-01-24T02:12:00Z", "31101", host="HOST_004"),
        make_alert("a2", "2022-01-24T02:13:00Z", "31151", host="HOST_004"),
        make_alert("a3", "2022-01-24T02:20:00Z", "5706", host="HOST_005"),
        make_alert("a4", "2022-01-24T02:21:00Z", "5503", host="HOST_006"),
    )
    assert validate(four_alerts_three_hosts, "tool_result") == []
    assert four_alerts_three_hosts["total_hits"] == 4 and len(four_alerts_three_hosts["records"]) == 3
    assert four_alerts_three_hosts["truncated"] is False


def test_hosts_touched_one_and_two_hosts_are_not_truncated() -> None:
    one = touched(*[make_alert(f"a{i}", f"2022-01-24T02:{10 + i}:00Z", "31101", host="HOST_004") for i in range(5)])
    assert [r["value"] for r in one["records"]] == ["HOST_004"]
    assert one["total_hits"] == 5 and one["truncated"] is False
    two = touched(
        make_alert("b1", "2022-01-24T02:12:00Z", "31101", host="HOST_004"),
        make_alert("b2", "2022-01-24T02:13:00Z", "31101", host="HOST_005"),
        make_alert("b3", "2022-01-24T02:14:00Z", "31101", host="HOST_005"),
    )
    assert [r["value"] for r in two["records"]] == ["HOST_004", "HOST_005"]
    assert two["total_hits"] == 3 and two["truncated"] is False


def test_hosts_touched_truncated_only_when_hosts_exceed_max_records() -> None:
    exactly = touched(*[make_alert(f"e{i}", "2022-01-24T02:30:00Z", "31101", host=f"HOST_{i:03}") for i in range(50)])
    assert len(exactly["records"]) == 50 and exactly["truncated"] is False
    over = touched(*[make_alert(f"o{i}", "2022-01-24T02:30:00Z", "31101", host=f"HOST_{i:03}") for i in range(51)])
    assert len(over["records"]) == 50 and over["total_hits"] == 51 and over["truncated"] is True


# --- Review #142: nhóm SSHD thật và biên cửa sổ -------------------------------------------------------------------

# Nhóm của rule SSHD trong ruleset Wazuh (ruleset/rules/0095-sshd_rules.xml, v4.9.2). Không có trên dev, nên ghi lại ở đây.
SSHD_RULE_GROUPS = [
    ("5710", ("authentication_failed", "invalid_login"), True),  # login bằng user không tồn tại
    ("5712", ("authentication_failures",), True),  # brute force
    ("5716", ("authentication_failed",), True),
    ("5720", ("authentication_failures",), True),  # nhiều lần thất bại
    ("5706", ("recon",), False),  # quét sshd, không phải đăng nhập thất bại
    ("5715", ("authentication_success",), False),
]


@pytest.mark.parametrize(("rule_id", "groups", "is_failure"), SSHD_RULE_GROUPS)
def test_real_sshd_rule_groups_are_classified(rule_id: str, groups: tuple[str, ...], is_failure: bool) -> None:
    res = auth_failures(failure("s", "2022-01-24T02:30:00Z", rule_id, ("syslog", "sshd", *groups)))
    assert (res["status"] == "FOUND") is is_failure
    if is_failure:
        assert [r["value"] for r in res["records"]] == [rule_id]


def test_sibling_templates_share_the_same_half_open_window() -> None:
    """`same_source_scan_alerts` và `hosts_touched_by_source` dùng cùng from / to / margin: cùng biên [lo, hi)."""
    lo, hi = "2022-01-24T02:00:00Z", "2022-01-24T03:56:00Z"  # from - margin, to + margin (margin 10m)
    same = same_source(
        make_alert("lo", lo, "31151"), make_alert("hi", hi, "31151"), make_alert("own", "2022-01-24T02:30:00Z", "31101"),
        margin="10m", **{"from": "2022-01-24T02:10:00Z", "to": "2022-01-24T03:46:00Z"},
    )
    assert [r["value"] for r in same["records"]] == ["31151"] and same["total_hits"] == 1  # chỉ "lo"
    both = touched(make_alert("lo", lo, "31101", host="HOST_001"), make_alert("hi", hi, "31101", host="HOST_002"))
    assert [r["value"] for r in both["records"]] == ["HOST_001"]


# --- M2b: hai câu theo NGUỒN (scan_alerts_from_source, suspicious_alerts_from_source) -------------------------------

CLUSTER_ID = "cl-shaw-77"
P_SOURCE = {"src_ip": SRC, "from": "2022-01-24T02:10:00Z", "to": "2022-01-24T03:46:00Z", "margin": "60m",
            "cluster_id": CLUSTER_ID}


def _cluster_of(*own_docs: str) -> dict[str, Any]:
    return {
        "schema_version": "1", "cluster_id": CLUSTER_ID, "cluster_config_version": "v1", "scenario": "shaw",
        "split": "dev", "key": {"rule_id": "86601", "host": "HOST_SENSOR", "src_ip": SRC},
        "first_ts": "2022-01-24T02:10:00Z", "last_ts": "2022-01-24T03:46:00Z", "alert_count": len(own_docs),
        "doc_ids": list(own_docs), "representative_doc_id": own_docs[0] if own_docs else "none",
        "suricata_signatures": [], "suppression": None, "reopen": False,
    }


def _ctx_src(own, alerts) -> ToolContext:
    store = InMemoryStore(alerts, {CLUSTER_ID: _cluster_of(*own)})
    return ToolContext(store=store, scenario="shaw", split="dev")


def from_source(template: str, own, *alerts, **override):
    return run("related_alerts", template, {**P_SOURCE, **override}, _ctx_src(own, alerts))


PEER = "NET_EXT.55"


def _noise(doc_id: str, ts: str, **kw):
    """Alert 86601 chỉ có chữ ký nhiễu TLS: không phải bằng chứng IP đáng ngờ.

    Có `dst_ip` mặc định vì `suspicious_alerts_around_cluster` đòi mọi alert của cụm xác định được CẢ HAI phía: thiếu một
    phía thì không biết IP còn lại là ai (Codex review 27/11)."""
    kw.setdefault("dst_ip", PEER)
    return make_alert(doc_id, ts, "86601", signature="SURICATA TLS invalid record/traffic", **kw)


def test_scan_from_source_sees_other_hosts_unlike_same_source_scan_alerts() -> None:
    """Điểm khác chính: nguồn quét máy KHÁC vẫn thấy. Cùng dữ liệu, same_source_scan_alerts (khoá theo host của cụm) ra NONE."""
    own = _noise("own1", "2022-01-24T02:11:00Z", host="HOST_SENSOR")
    elsewhere = make_alert("s1", "2022-01-24T02:30:00Z", "31101", host="HOST_009")
    res = from_source("scan_alerts_from_source", ("own1",), own, elsewhere)
    assert validate(res, "tool_result") == []
    assert res["status"] == "FOUND" and [r["doc_id"] for r in res["records"]] == ["s1"]
    # count theo NGUỒN (không theo host) và ĐÃ LOẠI alert của chính cụm: 2 alert của nguồn trừ 1 alert của cụm.
    assert res["total_hits"] == 1 and res["host_alert_count_in_window"] == 1
    same = run("related_alerts", "same_source_scan_alerts",
               {**P_SAME, "host": "HOST_SENSOR", "rule_id": "86601"}, _ctx_src(("own1",), (own, elsewhere)))
    assert same["status"] == "NONE"


def test_from_source_excludes_the_clusters_own_alerts_by_doc_id_not_by_rule() -> None:
    """Cụm 86601 nhiễu TLS và alert quét Nmap của cùng nguồn đều là rule 86601: loại theo rule sẽ bỏ mất đúng bằng chứng
    cần tìm, nên tool loại theo doc_id."""
    own = _noise("own1", "2022-01-24T02:11:00Z")
    nmap = make_alert("nm", "2022-01-24T02:40:00Z", "86601", host="HOST_009",
                      signature="ET SCAN Possible Nmap User-Agent Observed")
    res = from_source("scan_alerts_from_source", ("own1",), own, nmap)
    assert res["status"] == "FOUND" and [r["doc_id"] for r in res["records"]] == ["nm"]


def test_from_source_never_reports_the_cluster_itself() -> None:
    """Alert quét nằm TRONG cụm không được tính là hoạt động khác, và cũng không được tính là quan sát: count 0 nên slot
    thành UNRESOLVED (D2) chứ không phải "nguồn sạch"."""
    scan_in_cluster = make_alert("own_scan", "2022-01-24T02:12:00Z", "31101", host="HOST_009")
    res = from_source("scan_alerts_from_source", ("own_scan",), scan_in_cluster)
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 0


def test_from_source_window_is_half_open_and_filters_source_and_scenario() -> None:
    own = _noise("own1", "2022-01-24T02:11:00Z")
    res = from_source(
        "scan_alerts_from_source", ("own1",), own,
        make_alert("in_lo", "2022-01-24T01:10:00Z", "31101", host="HOST_009"),  # đúng from - margin: tính
        make_alert("at_hi", "2022-01-24T04:46:00Z", "31101", host="HOST_009"),  # đúng to + margin: không tính
        make_alert("other_src", "2022-01-24T02:30:00Z", "31101", host="HOST_009", src_ip="NET_EXT.9"),
        make_alert("other_scn", "2022-01-24T02:30:00Z", "31101", host="HOST_009", scenario="russellmitchell"),
    )
    assert [r["doc_id"] for r in res["records"]] == ["in_lo"]


def test_from_source_without_a_source_cannot_run() -> None:
    """src_ip null (PAM, ClamAV, SELinux) → placeholder rỗng, run() coi là không chạy được (D6) nên slot UNRESOLVED,
    KHÔNG phải NONE. Đây là lý do template generic vô hại với 52507 / 80730."""
    own = _noise("own1", "2022-01-24T02:11:00Z")
    with pytest.raises(ToolContractError, match="src_ip"):
        from_source("scan_alerts_from_source", ("own1",), own, src_ip="")


# --- câu CHẶN ĐÓNG: suspicious_alerts_around_cluster (không nhận src_ip; tự lấy IP từ alert của cụm) -----------------

P_AROUND = {"from": "2022-01-24T02:10:00Z", "to": "2022-01-24T03:46:00Z", "margin": "60m", "cluster_id": CLUSTER_ID}


def around(own, *alerts, **override):
    """Mọi alert phải nằm trong khoảng dữ liệu của kịch bản, nếu không tool ném lỗi (kiểm coverage). Hai alert biên dưới
    đây mở rộng khoảng đó để các ca khác không bị chặn vì lý do coverage."""
    edges = (make_alert("edge_lo", "2022-01-23T00:00:00Z", "52507", host="HOST_EDGE", src_ip=None),
             make_alert("edge_hi", "2022-01-25T00:00:00Z", "52507", host="HOST_EDGE", src_ip=None))
    return run("related_alerts", "suspicious_alerts_around_cluster", {**P_AROUND, **override},
               _ctx_src(own, (*alerts, *edges)))


def test_around_cluster_is_broader_than_scan_on_the_same_data() -> None:
    """Một nguồn vừa gây nhiễu TLS vừa dò mật khẩu SSH: câu hẹp (quét) KHÔNG thấy, câu chặn đóng phải thấy — đây là ca âm
    mà dev không có (report/question_template_report.md mục 7.3) và là lý do tls_noise dùng câu rộng."""
    own = _noise("own1", "2022-01-24T02:11:00Z")
    brute = make_alert("bf", "2022-01-24T02:30:00Z", "5710", host="HOST_009")
    brute["rule"]["groups"] = ["sshd", "authentication_failed"]
    narrow = from_source("scan_alerts_from_source", ("own1",), own, brute)
    broad = around(("own1",), own, brute)
    assert narrow["status"] == "NONE"
    assert broad["status"] == "FOUND" and [r["value"] for r in broad["records"]] == ["5710"]


def test_around_cluster_also_checks_the_peer_side_not_only_the_source() -> None:
    """Với Suricata, src_ip của cụm có thể là máy đang TRẢ LỜI máy quét (label_definitions ca 4): cuộc quét nằm ở phía đối
    tác. Câu chỉ theo nguồn bỏ lọt ca này (Codex review 27/11)."""
    victim, attacker = SRC, "NET_EXT.44"
    own = make_alert("own1", "2022-01-24T02:11:00Z", "86601", host="HOST_SENSOR", src_ip=victim,
                     signature="SURICATA TLS invalid record/traffic", dst_ip=attacker)
    scan_by_peer = make_alert("nm", "2022-01-24T02:12:00Z", "31101", host="HOST_009", src_ip=attacker)
    by_source_only = from_source("scan_alerts_from_source", ("own1",), own, scan_by_peer)
    both_sides = around(("own1",), own, scan_by_peer)
    assert by_source_only["status"] == "NONE"  # nguồn (nạn nhân) trông sạch
    assert both_sides["status"] == "FOUND" and [r["doc_id"] for r in both_sides["records"]] == ["nm"]


def test_around_cluster_finds_an_alert_where_the_peer_is_the_destination() -> None:
    """Máy quét A bị HAI máy trả lời: cụm đang xét là "V -> A", và alert đáng ngờ là "W -> A". A thuộc peers nhưng chỉ ở
    phía ĐÍCH của alert đó, nên truy vấn một chiều theo src_ip bỏ lọt nó (Codex review 27/11). Tool phải tra mỗi IP theo cả
    hai chiều."""
    attacker, victim, other_victim = "NET_EXT.44", SRC, "NET_EXT.77"
    own = make_alert("own1", "2022-01-24T02:11:00Z", "86601", host="HOST_SENSOR", src_ip=victim, dst_ip=attacker,
                     signature="SURICATA TLS invalid record/traffic")
    noise_bg = make_alert("bg", "2022-01-24T02:15:00Z", "86601", host="HOST_009", src_ip=victim, dst_ip=attacker,
                          signature="SURICATA TLS invalid record/traffic")
    reply_from_third = make_alert("w2a", "2022-01-24T02:13:00Z", "86601", host="HOST_010", src_ip=other_victim,
                                  dst_ip=attacker, signature="SURICATA SMTP invalid reply")
    res = around(("own1",), own, noise_bg, reply_from_third)
    assert res["status"] == "FOUND" and [r["doc_id"] for r in res["records"]] == ["w2a"]


def test_around_cluster_ignores_known_noise_only() -> None:
    own = _noise("own1", "2022-01-24T02:11:00Z")
    res = around(
        ("own1",), own,
        _noise("n2", "2022-01-24T02:20:00Z", host="HOST_009"),  # nhiễu TLS ở host khác: bỏ qua
        make_alert("clam", "2022-01-24T02:21:00Z", "52507", host="HOST_009"),  # D1.8 đã duyệt: bỏ qua
        make_alert("selinux", "2022-01-24T02:22:00Z", "80730", host="HOST_009"),  # D1.8 đã duyệt: bỏ qua
    )
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 3


@pytest.mark.parametrize("signature", [
    "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management",
    "ET INFO Observed DNS Query to .biz TLD",
])
def test_around_cluster_does_not_treat_apt_or_dns_as_noise(signature: str) -> None:
    """Hai nhóm này từng được coi là nhiễu vô điều kiện rồi BỎ (Codex review 27/11, lỗ hổng 5): User-Agent APT giả được, và
    truy vấn DNS tới TLD bất kỳ có thể là kênh rút dữ liệu (AIT-ADS có kịch bản dnsteal). Muốn bỏ qua chúng thì phải kiểm
    NỘI DUNG (miền hoặc đích thuộc allowlist đã duyệt), mà tool tra allowlist chưa có."""
    own = _noise("own1", "2022-01-24T02:11:00Z")
    other = make_alert("x", "2022-01-24T02:30:00Z", "86601", host="HOST_009", signature=signature)
    res = around(("own1",), own, other)
    assert res["status"] == "FOUND" and [r["doc_id"] for r in res["records"]] == ["x"]


def test_around_cluster_rejects_a_cluster_alert_missing_one_ip_side() -> None:
    """Thiếu `dst_ip` thì không biết phía kia là ai, nên một cuộc quét từ phía đó sẽ không bao giờ vào kết quả: phải
    UNRESOLVED chứ không phải NONE (Codex review 27/11, lỗ hổng 4)."""
    own = make_alert("own1", "2022-01-24T02:11:00Z", "86601", host="HOST_SENSOR",
                     signature="SURICATA TLS invalid record/traffic", dst_ip=None)
    noise_elsewhere = _noise("n2", "2022-01-24T02:20:00Z", host="HOST_009")
    res = around(("own1",), own, noise_elsewhere)
    assert res["status"] == "ERROR" and "thiếu src_ip hoặc dst_ip" in res["error"]


@pytest.mark.parametrize("signature", [
    "SURICATA TLS invalid SSLv2 header",  # hệ quả của Nmap, có trong cụm tấn công dev (web_scan ca 4)
    "SURICATA SMTP no server welcome message",
    "ET SCAN Possible Nmap User-Agent Observed",
    "ET MALWARE Win32/Trojan CnC Checkin",
    "chữ ký chưa từng thấy",
])
def test_around_cluster_treats_any_other_signature_as_suspicious(signature: str) -> None:
    """Mặc định an toàn: chỉ bốn mẫu trong NOISE_SIGNATURE_PATTERNS là nhiễu; mọi chữ ký khác chặn dòng đóng."""
    own = _noise("own1", "2022-01-24T02:11:00Z")
    other = make_alert("x", "2022-01-24T02:30:00Z", "86601", host="HOST_009", signature=signature)
    res = around(("own1",), own, other)
    assert res["status"] == "FOUND" and [r["doc_id"] for r in res["records"]] == ["x"]


def test_around_cluster_rejects_a_window_beyond_the_collected_data() -> None:
    """Cửa sổ vượt khoảng dữ liệu: ERROR (slot UNRESOLVED), không phải NONE. Trên dev, ±24 giờ làm 1.507 / 3.715 cụm
    TLS-only rơi vào trường hợp này; đây là lý do policy dùng ±6 giờ."""
    own = _noise("own1", "2022-01-24T02:11:00Z")
    res = run("related_alerts", "suspicious_alerts_around_cluster", {**P_AROUND, "margin": "24h"},
              _ctx_src(("own1",), (own,)))
    assert res["status"] == "ERROR" and "vượt khoảng dữ liệu" in res["error"]


def test_around_cluster_does_not_count_the_clusters_own_alerts_as_observation() -> None:
    """Nếu đếm cả alert của cụm thì một cụm tự làm chứng cho chính nó: NONE sẽ vượt Admissibility dù ngoài cụm không có
    quan sát nào (Codex review 27/11)."""
    own = _noise("own1", "2022-01-24T02:11:00Z")
    res = around(("own1",), own)
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 0  # chỉ còn alert biên (khác nguồn)


def test_around_cluster_without_any_ip_cannot_run() -> None:
    own = make_alert("own1", "2022-01-24T02:11:00Z", "86601", host="HOST_SENSOR", src_ip=None, dst_ip=None,
                     signature="SURICATA TLS invalid record/traffic")
    res = around(("own1",), own)
    assert res["status"] == "ERROR" and "thiếu src_ip hoặc dst_ip" in res["error"]


def test_from_source_groups_records_by_rule_and_host() -> None:
    """Một nguồn ồn ào không đẩy 50 record cùng rule vào ledger: một record cho mỗi cặp (rule, host)."""
    own = _noise("own1", "2022-01-24T02:11:00Z")
    many = [make_alert(f"m{i}", f"2022-01-24T02:{20 + i}:00Z", "31101", host="HOST_009") for i in range(5)]
    two_hosts = make_alert("other", "2022-01-24T02:40:00Z", "31101", host="HOST_010")
    res = from_source("scan_alerts_from_source", ("own1",), own, *many, two_hosts)
    assert [r["doc_id"] for r in res["records"]] == ["m0", "other"]  # gộp theo (rule, host)
    assert res["total_hits"] == 6  # total_hits vẫn đếm alert


def test_scan_from_source_empty_window_is_none_with_zero_count() -> None:
    """Nguồn không có alert nào trong cửa sổ: NONE nhưng count 0 nên Admissibility ra UNRESOLVED (D2), không đóng được."""
    own = _noise("own1", "2022-01-24T02:11:00Z")
    res = from_source("scan_alerts_from_source", ("own1",), own, make_alert("far", "2022-01-25T09:00:00Z", "31101"))
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 0


def test_hosts_touched_ignores_suricata_sensor_hosts() -> None:
    """Review #142: một nguồn nói chuyện với 1 máy qua 3 cảm biến Suricata không được thành 3 'host' (BROAD giả)."""
    res = touched(
        make_alert("s1", "2022-01-24T02:12:00Z", "86601", host="HOST_SENSOR1", dst_ip="NET_INT.7"),
        make_alert("s2", "2022-01-24T02:13:00Z", "86601", host="HOST_SENSOR2", dst_ip="NET_INT.7"),
        make_alert("s3", "2022-01-24T02:14:00Z", "86601", host="HOST_SENSOR3", dst_ip="NET_INT.7"),
        make_alert("web", "2022-01-24T02:15:00Z", "31101", host="HOST_WEB"),
    )
    assert [r["value"] for r in res["records"]] == ["HOST_WEB"]
    assert res["total_hits"] == 1 and res["host_alert_count_in_window"] == 4


def test_hosts_touched_source_with_only_suricata_alerts_is_none() -> None:
    """Nguồn chỉ có alert 86601: không biết máy bị chạm, ra NONE (slot UNRESOLVED), không vi phạm hợp đồng tool."""
    res = touched(make_alert("s1", "2022-01-24T02:12:00Z", "86601", host="HOST_SENSOR1"))
    assert res["status"] == "NONE" and res["records"] == [] and res["total_hits"] == 0


# --- A2a (04/12): peer_breadth_by_source -------------------------------------------------------------------------


def breadth(*alerts, **override):
    params = {"src_ip": SRC, "from": "2022-01-24T02:10:00Z", "to": "2022-01-24T03:46:00Z", "margin": "10m"}
    # hai alert của nguồn khác ở hai đầu: khoảng dữ liệu đã thu phủ trọn cửa sổ
    edges = [make_alert("lo", "2022-01-24T00:00:00Z", "5501", src_ip="NET_EXT.9"),
             make_alert("hi", "2022-01-24T06:00:00Z", "5501", src_ip="NET_EXT.9")]  # fmt: skip
    return run("related_alerts", "peer_breadth_by_source", {**params, **override}, ctx_for(*alerts, *edges))


def tls(doc_id: str, ts: str, dst_ip: str | None, host: str = "HOST_SENSOR"):
    return make_alert(doc_id, ts, "86601", host=host, dst_ip=dst_ip, signature="SURICATA TLS invalid record/traffic")


def test_peer_breadth_counts_destinations_of_suricata_and_hosts_of_other_alerts() -> None:
    res = breadth(
        tls("a1", "2022-01-24T02:12:00Z", "NET_B.1", host="HOST_S1"),
        tls("a2", "2022-01-24T02:13:00Z", "NET_B.1", host="HOST_S2"),  # cùng đích qua cảm biến khác: một peer
        tls("a3", "2022-01-24T02:14:00Z", "NET_B.2"),
        make_alert("a4", "2022-01-24T02:20:00Z", "5706", host="HOST_004"),
        make_alert("a5", "2022-01-24T02:21:00Z", "5503", host="HOST_005"),
    )
    assert validate(res, "tool_result") == []
    assert [(r["field"], r["value"]) for r in res["records"]] == [
        ("dst_ip", "NET_B.1"), ("dst_ip", "NET_B.2"), ("host", "HOST_004"), ("host", "HOST_005")]
    assert res["total_hits"] == res["host_alert_count_in_window"] == 5


def test_peer_breadth_cannot_count_a_suricata_alert_without_destination() -> None:
    res = breadth(tls("a1", "2022-01-24T02:12:00Z", "NET_B.1"), tls("a2", "2022-01-24T02:13:00Z", None))
    assert res["status"] == "ERROR" and "dst_ip" in res["error"]


def test_peer_breadth_refuses_narrow_when_window_exceeds_collected_data() -> None:
    res = breadth(tls("a1", "2022-01-24T02:12:00Z", "NET_B.1"), margin="24h")
    assert res["status"] == "ERROR" and "vượt khoảng dữ liệu" in res["error"]


def test_peer_breadth_still_reports_broad_when_window_exceeds_collected_data() -> None:
    """Ba peer đã thấy là cận dưới: phần chưa thu không thể làm nguồn hẹp lại."""
    res = breadth(*[tls(f"a{i}", f"2022-01-24T02:1{i}:00Z", f"NET_B.{i}") for i in range(3)], margin="24h")
    assert res["status"] == "FOUND" and len(res["records"]) == 3


def test_peer_breadth_unknown_source_is_none_with_zero_count() -> None:
    res = breadth(make_alert("a1", "2022-01-24T02:30:00Z", "31101", src_ip="NET_EXT.8"))
    assert res["status"] == "NONE" and res["total_hits"] == 0 and res["host_alert_count_in_window"] == 0


def test_peer_breadth_counts_the_return_direction_of_suricata_alerts_once() -> None:
    """Chữ ký TLS invalid có thể ghi chiều server -> client: A -> V1, V2 -> A, V3 -> A là ba peer của A, không phải một."""
    res = breadth(
        tls("a1", "2022-01-24T02:12:00Z", "NET_B.1"),
        make_alert("r1", "2022-01-24T02:13:00Z", "86601", src_ip="NET_B.1", dst_ip=SRC, signature="x"),  # chiều về của V1
        make_alert("r2", "2022-01-24T02:14:00Z", "86601", src_ip="NET_B.2", dst_ip=SRC, signature="x"),
        make_alert("r3", "2022-01-24T02:15:00Z", "86601", src_ip="NET_B.3", dst_ip=SRC, signature="x"),
        make_alert("in", "2022-01-24T02:16:00Z", "5706", src_ip="NET_B.9", dst_ip=SRC, host="HOST_009"),  # alert khác hướng vào: không tính
    )
    assert validate(res, "tool_result") == []
    assert [(r["field"], r["value"]) for r in res["records"]] == [
        ("dst_ip", "NET_B.1"), ("src_ip", "NET_B.2"), ("src_ip", "NET_B.3")]
    assert res["total_hits"] == 4
