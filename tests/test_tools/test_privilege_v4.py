"""4.4a (30/11): bốn template mới của privilege_escalation v4 và bộ lọc `user` của auth_failures_before_on_host.

Mỗi template có ca FOUND, ca NONE có log, và ca phải ném lỗi (ERROR, slot UNRESOLVED) thay vì trả NONE đoán mò.
"""

from __future__ import annotations

from typing import Any

import src.tools.log_search  # noqa: F401 — đăng ký template
import src.tools.related_alerts  # noqa: F401
from src.agents.triage.contracts import validate
from src.tools.base import ToolContext, run
from tests.test_tools.fakes import InMemoryStore, make_alert

CID = "cl-shaw-500"
HOST = "HOST_004"
WWW, ALICE, ROOT, GHOST = "USER_WWW", "USER_ALICE", "USER_ROOT", "USER_GHOST"
ADMIN_IP, SCANNER_IP = "NET_INT.7", "NET_EXT.66"


class FakeCmdb:
    """Chỉ phần SimulatedCMDB.asset_lookup mà template dùng. Token không có trong bảng -> None (như mapping store thiếu token)."""

    PROFILES = {WWW: "service_account", ALICE: "local_account", ROOT: "privileged_admin"}

    def asset_lookup(self, entity: str) -> dict[str, Any] | None:
        kind = self.PROFILES.get(entity)
        return None if kind is None else {"user": entity, "account_type": kind, "privileged": kind == "privileged_admin"}


def _cluster(own: list[dict[str, Any]], rule_id: str) -> dict[str, Any]:
    return {"cluster_id": CID, "scenario": "shaw", "split": "dev", "key": {"rule_id": rule_id, "host": HOST, "src_ip": None},
            "first_ts": own[0]["@timestamp"], "last_ts": own[-1]["@timestamp"], "doc_ids": [a["doc_id"] for a in own]}


def _run(template: str, own: list[dict[str, Any]], other: list[dict[str, Any]] = (), *, tool: str = "log_search",
         rule_id: str = "5402", **params: str) -> dict[str, Any]:
    store = InMemoryStore([*own, *other], {CID: _cluster(own, rule_id)})
    res = run(tool, template, {"cluster_id": CID, **params}, ToolContext(store=store, scenario="shaw", split="dev", cmdb=FakeCmdb()))
    assert validate(res, "tool_result") == []
    return res


def _su(doc: str, ts: str, src: str | None, dst: str = ALICE, rule: str = "5304", **extra: Any) -> dict[str, Any]:
    return make_alert(doc, ts, rule, host=HOST, src_ip=None, src_user=src, dst_user=dst, user=src, process="su", **extra)


# --- log_search/service_account_transition_in_cluster (q5) ---------------------------------------------------------


def test_service_account_switching_user_is_found_with_the_actor_as_evidence() -> None:
    res = _run("service_account_transition_in_cluster", [_su("a1", "2022-01-29T15:20:51Z", WWW), _su("a2", "2022-01-29T15:21:00Z", ALICE)])
    assert res["status"] == "FOUND" and res["total_hits"] == 1
    assert [(r["field"], r["value"], r["doc_id"]) for r in res["records"]] == [("src_user", WWW, "a1")]
    assert res["host_alert_count_in_window"] == 2


def test_an_ordinary_or_admin_actor_is_none_with_logs() -> None:
    res = _run("service_account_transition_in_cluster", [_su("a1", "2022-01-29T15:20:51Z", ALICE, ROOT, "5402")])
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 1


def test_a_transition_without_a_known_different_target_is_an_error() -> None:
    """Codex vòng 2, MAJOR 1: thiếu dst_user hoặc dst_user trùng src_user thì không phải "đổi sang user khác"."""
    for dst in (None, WWW):
        res = _run("service_account_transition_in_cluster", [_su("a1", "2022-01-29T15:20:51Z", WWW, dst)])
        assert res["status"] == "ERROR" and "dst_user" in res["error"], dst


def test_no_actor_at_all_is_an_error_not_a_none() -> None:
    res = _run("service_account_transition_in_cluster", [_su("a1", "2022-01-29T15:20:51Z", None)])
    assert res["status"] == "ERROR" and "src_user" in res["error"]


def test_an_actor_missing_from_the_cmdb_blocks_a_none_but_not_a_found() -> None:
    unknown = _run("service_account_transition_in_cluster", [_su("a1", "2022-01-29T15:20:51Z", GHOST)])
    assert unknown["status"] == "ERROR"
    mixed = _run("service_account_transition_in_cluster", [_su("a1", "2022-01-29T15:20:51Z", GHOST), _su("a2", "2022-01-29T15:20:52Z", WWW)])
    assert mixed["status"] == "FOUND" and [r["value"] for r in mixed["records"]] == [WWW]


# --- log_search/commands_in_cluster (q7) -----------------------------------------------------------------------------


def test_commands_are_distinct_and_flagged_untrusted() -> None:
    own = [_su(f"c{i}", f"2022-01-29T15:21:0{i}Z", ALICE, ROOT, "5402", command_line=cmd)
           for i, cmd in enumerate(["list", "/bin/cat /etc/shadow", "/bin/cat /etc/shadow", None])]
    res = _run("commands_in_cluster", own)
    assert res["status"] == "FOUND" and res["total_hits"] == 3
    assert [(r["value"], r["untrusted"]) for r in res["records"]] == [("list", True), ("/bin/cat /etc/shadow", True)]
    assert res["host_alert_count_in_window"] == 4


def test_no_command_is_none() -> None:
    res = _run("commands_in_cluster", [_su("c1", "2022-01-29T15:21:00Z", ALICE, ROOT, "5402")])
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 1


# --- related_alerts/session_origin_scan (q9) -------------------------------------------------------------------------


def _session(doc: str, ts: str, process: str = "sshd", user: str = ALICE) -> dict[str, Any]:
    return make_alert(doc, ts, "5501", host=HOST, src_ip=None, dst_user=user, user=user, process=process)


def _login(doc: str, ts: str, src_ip: str = SCANNER_IP, user: str = ALICE) -> dict[str, Any]:
    a = make_alert(doc, ts, "5715", host=HOST, src_ip=src_ip, dst_user=user, user=user, process="sshd")
    a["rule"]["groups"] = ["syslog", "sshd", "authentication_success"]
    return a


def _origin(own, other) -> dict[str, Any]:
    return _run("session_origin_scan", own, other, tool="related_alerts", rule_id="5501", window="60m")


def test_ssh_session_from_a_source_that_ran_nmap_is_found_with_the_login_link() -> None:
    other = [_login("l1", "2022-01-24T12:00:00Z"),
             make_alert("s1", "2022-01-24T11:30:00Z", "31104", host="HOST_WEB", src_ip=SCANNER_IP)]  # tấn công web trên host KHÁC
    res = _origin([_session("p1", "2022-01-24T12:00:00Z")], other)
    assert res["status"] == "FOUND" and res["total_hits"] == 2
    # Bằng chứng nối phiên -> nguồn -> quét (Codex vòng 1, MAJOR 3): alert đăng nhập trước, rồi alert quét.
    assert [(r["doc_id"], r["field"], r["value"]) for r in res["records"]] == [("l1", "src_ip", SCANNER_IP), ("s1", "rule.id", "31104")]
    assert res["host_alert_count_in_window"] == 2  # đăng nhập + quét của nguồn phiên


def test_two_candidate_origins_for_one_session_are_unresolved() -> None:
    """Codex vòng 1, MAJOR 3: đăng nhập từ IP sạch đúng giây phiên mở, và từ IP quét 59 giây sau: không biết nguồn nào là của phiên."""
    other = [_login("l1", "2022-01-24T12:00:00Z", src_ip=ADMIN_IP), _login("l2", "2022-01-24T12:00:59Z"),
             make_alert("s1", "2022-01-24T11:30:00Z", "31104", host="HOST_WEB", src_ip=SCANNER_IP)]
    res = _origin([_session("p1", "2022-01-24T12:00:00Z")], other)
    assert res["status"] == "ERROR" and "đúng một nguồn" in res["error"]


def test_the_login_tolerance_includes_both_60_second_bounds() -> None:
    """Codex vòng 1, MINOR 5: store coi end là biên mở; đăng nhập lệch đúng +60 giây vẫn là nguồn của phiên."""
    for ts in ("2022-01-24T11:59:00Z", "2022-01-24T12:01:00Z"):
        other = [_login("l1", ts), make_alert("s1", "2022-01-24T11:30:00Z", "31104", host="HOST_WEB", src_ip=SCANNER_IP)]
        assert _origin([_session("p1", "2022-01-24T12:00:00Z")], other)["status"] == "FOUND", ts


def test_more_distinct_commands_than_can_be_returned_is_an_error() -> None:
    """Codex vòng 1, MINOR 4: 51 lệnh vô hại rồi `cat /etc/shadow`: phần bị cắt đổi phân loại, nên không kết luận."""
    own = [_su(f"c{i:02d}", f"2022-01-29T15:{i // 60:02d}:{i % 60:02d}Z", ALICE, ROOT, "5402", command_line=f"/bin/true {i}")
           for i in range(51)]
    own.append(_su("c99", "2022-01-29T15:59:00Z", ALICE, ROOT, "5402", command_line="/bin/cat /etc/shadow"))
    res = _run("commands_in_cluster", own)
    assert res["status"] == "ERROR" and "quá 50" in res["error"]


def test_plain_http_4xx_from_the_source_is_not_a_scan() -> None:
    """Dev: IP mà user SSH vào hằng ngày cũng sinh hàng nghìn 31101; phiên SSH mới của nó là BENIGN (cl-shaw-2498)."""
    other = [_login("l1", "2022-01-24T12:00:00Z"), make_alert("w1", "2022-01-24T11:50:00Z", "31101", host="HOST_WEB", src_ip=SCANNER_IP)]
    res = _origin([_session("p1", "2022-01-24T12:00:00Z")], other)
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 2


def test_the_login_of_another_user_or_outside_60_seconds_is_not_the_origin() -> None:
    other = [_login("l1", "2022-01-24T12:00:00Z", user="USER_BOB"), _login("l2", "2022-01-24T12:02:00Z"),
             make_alert("s1", "2022-01-24T11:30:00Z", "31104", host="HOST_WEB", src_ip=SCANNER_IP)]
    res = _origin([_session("p1", "2022-01-24T12:00:00Z")], other)
    assert res["status"] == "ERROR" and "không biết nguồn" in res["error"]


def test_a_su_or_sudo_session_has_no_ssh_origin() -> None:
    res = _origin([_session("p1", "2022-01-24T12:00:00Z", process="su")], [])
    assert res["status"] == "ERROR" and "sshd" in res["error"]


def test_a_scan_from_one_session_origin_is_found_even_if_another_session_has_none() -> None:
    own = [_session("p1", "2022-01-24T12:00:00Z"), _session("p2", "2022-01-24T12:20:00Z")]
    other = [_login("l1", "2022-01-24T12:00:00Z"), make_alert("s1", "2022-01-24T11:45:00Z", "31151", host="HOST_WEB", src_ip=SCANNER_IP)]
    assert _origin(own, other)["status"] == "FOUND"


def test_a_scan_after_the_session_window_does_not_count() -> None:
    other = [_login("l1", "2022-01-24T12:00:00Z"), make_alert("s1", "2022-01-24T12:05:00Z", "31104", host="HOST_WEB", src_ip=SCANNER_IP),
             make_alert("s0", "2022-01-24T10:55:00Z", "31104", host="HOST_WEB", src_ip=SCANNER_IP)]  # trước first_ts - 60m
    res = _origin([_session("p1", "2022-01-24T12:00:00Z")], other)
    assert res["status"] == "NONE"


# --- related_alerts/host_changes_after_cluster (q10) -----------------------------------------------------------------


def _change(doc: str, ts: str, rule: str, groups: list[str] | None) -> dict[str, Any]:
    a = make_alert(doc, ts, rule, host=HOST, src_ip=None)
    a["rule"]["groups"] = groups
    return a


def _changes(own, other) -> dict[str, Any]:
    return _run("host_changes_after_cluster", own, other, tool="related_alerts", rule_id="5402", window="60m")


def test_a_new_user_after_sudo_is_found_with_the_matched_group() -> None:
    own = [_su("o1", "2022-01-29T15:21:04Z", ALICE, ROOT, "5402")]
    other = [_change("n1", "2022-01-29T15:30:00Z", "5902", ["syslog", "adduser"]),
             _change("n2", "2022-01-29T15:31:00Z", "2902", ["syslog", "dpkg", "config_changed"]),
             _change("n3", "2022-01-29T15:32:00Z", "5715", ["sshd", "authentication_success"])]
    res = _changes(own, other)
    assert res["status"] == "FOUND" and res["total_hits"] == 2
    assert [(r["field"], r["value"]) for r in res["records"]] == [("rule.groups", "adduser"), ("rule.groups", "config_changed")]


def test_changes_before_the_cluster_or_after_the_window_are_ignored() -> None:
    own = [_su("o1", "2022-01-29T15:21:04Z", ALICE, ROOT, "5402")]
    other = [_change("b1", "2022-01-29T15:00:00Z", "5902", ["adduser"]), _change("a1", "2022-01-29T16:30:00Z", "5902", ["adduser"]),
             _change("q1", "2022-01-29T15:40:00Z", "5715", ["sshd", "authentication_success"])]
    res = _changes(own, other)
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 1


def test_no_change_but_an_alert_without_groups_is_an_error() -> None:
    own = [_su("o1", "2022-01-29T15:21:04Z", ALICE, ROOT, "5402")]
    res = _changes(own, [_change("x1", "2022-01-29T15:30:00Z", "9999", None)])
    assert res["status"] == "ERROR" and "rule.groups" in res["error"]


# --- related_alerts/auth_failures_before_on_host: bộ lọc user (sửa, 4.4a) -------------------------------------------


def _failure(doc: str, ts: str, user: str | None) -> dict[str, Any]:
    a = make_alert(doc, ts, "5503", host=HOST, src_ip=None, user=user)
    a["rule"]["groups"] = ["pam", "authentication_failed"]
    return a


def _auth(*alerts, user: str = ALICE) -> dict[str, Any]:
    params = {"host": HOST, "before": "2022-01-24T12:00:00Z", "window": "60m", "user": user}
    return run("related_alerts", "auth_failures_before_on_host", params,
               ToolContext(store=InMemoryStore(list(alerts)), scenario="shaw", split="dev"))


def test_p06_failures_of_another_user_do_not_count_for_this_session() -> None:
    """P06 (review triage §14.2): thất bại của user B không làm chứng cho phiên của user A."""
    res = _auth(_failure("f1", "2022-01-24T11:30:00Z", "USER_BOB"))
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 1


def test_failures_of_the_same_user_or_without_any_user_count() -> None:
    assert _auth(_failure("f1", "2022-01-24T11:30:00Z", ALICE))["status"] == "FOUND"
    assert _auth(_failure("f2", "2022-01-24T11:30:00Z", None))["status"] == "FOUND"  # không ghi user: không loại trừ được


def test_a_scan_exactly_at_the_scan_window_end_does_not_count() -> None:
    """Codex vòng 2, MINOR 4: biên đăng nhập gồm +60 giây, nhưng cửa sổ quét vẫn nửa mở [first_ts - window, last_ts + 60 giây)."""
    other = [_login("l1", "2022-01-24T12:00:00Z"), make_alert("s1", "2022-01-24T12:01:00Z", "31104", host="HOST_WEB", src_ip=SCANNER_IP)]
    assert _origin([_session("p1", "2022-01-24T12:00:00Z")], other)["status"] == "NONE"
