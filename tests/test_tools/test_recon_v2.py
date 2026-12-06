"""4.4b (30/11): ba template theo NGUỒN của recon_scan v2. Mỗi template: FOUND, NONE có log, loại alert của cụm, biên cửa sổ, và lỗi
khi alert của nguồn thiếu rule.groups (không phân loại được)."""

from __future__ import annotations

from typing import Any

import src.tools.related_alerts  # noqa: F401 — đăng ký template
from src.agents.triage.contracts import validate
from src.tools.base import ToolContext, run
from tests.test_tools.fakes import InMemoryStore, make_alert

CID = "cl-shaw-600"
SRC = "NET_EXT.33"


def _alert(doc: str, ts: str, rule: str, groups: list[str] | None, *, host: str = "HOST_MAIL", src: str = SRC) -> dict[str, Any]:
    a = make_alert(doc, ts, rule, host=host, src_ip=src)
    a["rule"]["groups"] = groups
    return a


SCAN = _alert("own", "2022-01-29T10:00:00Z", "5706", ["syslog", "sshd", "recon"], host="HOST_SSH")


def _run(template: str, *other: dict[str, Any], **override: str) -> dict[str, Any]:
    cluster = {"cluster_id": CID, "scenario": "shaw", "split": "dev", "doc_ids": [SCAN["doc_id"]]}
    params = {"src_ip": SRC, "from": "2022-01-29T10:00:00Z", "to": "2022-01-29T10:00:00Z", "cluster_id": CID}
    params |= {"margin": "60m"} if template == "auth_failures_from_source" else {"window": "60m"}
    res = run("related_alerts", template, {**params, **override},
              ToolContext(store=InMemoryStore([SCAN, *other], {CID: cluster}), scenario="shaw", split="dev"))
    assert validate(res, "tool_result") == []
    return res


FAIL = ["syslog", "sshd", "authentication_failed", "invalid_login"]
OK = ["syslog", "sshd", "authentication_success"]


# --- ssh_activity_from_source_after (q3) ----------------------------------------------------------------------------


def test_real_ssh_exchange_after_the_scan_is_found_but_more_scans_are_not() -> None:
    res = _run("ssh_activity_from_source_after", _alert("s2", "2022-01-29T10:05:00Z", "5706", ["syslog", "sshd", "recon"]),
               _alert("f1", "2022-01-29T10:10:00Z", "5710", FAIL))
    assert res["status"] == "FOUND" and [r["value"] for r in res["records"]] == ["5710"]
    assert res["host_alert_count_in_window"] == 2  # alert của cụm đã loại


def test_ssh_before_the_scan_or_after_the_window_does_not_count() -> None:
    res = _run("ssh_activity_from_source_after", _alert("b", "2022-01-29T09:59:00Z", "5715", OK),
               _alert("a", "2022-01-29T11:00:00Z", "5715", OK), _alert("w", "2022-01-29T10:30:00Z", "31101", ["web", "accesslog"]))
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 1


def test_a_source_with_nothing_else_is_none_with_zero_count() -> None:
    res = _run("ssh_activity_from_source_after")
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 0  # Admissibility: UNRESOLVED


# --- auth_failures_from_source (q5) ---------------------------------------------------------------------------------


def test_failures_from_the_source_on_any_host_are_found() -> None:
    res = _run("auth_failures_from_source", _alert("f1", "2022-01-29T09:30:00Z", "5503", ["pam", "authentication_failed"], host="HOST_A"),
               _alert("f2", "2022-01-29T10:30:00Z", "5551", ["pam", "authentication_failures"], host="HOST_B"),
               _alert("x", "2022-01-29T10:30:00Z", "5503", ["pam", "authentication_failed"], src="NET_EXT.99"))
    assert res["status"] == "FOUND" and res["total_hits"] == 2


def test_failures_outside_the_margin_do_not_count() -> None:
    res = _run("auth_failures_from_source", _alert("f1", "2022-01-29T08:59:00Z", "5503", ["authentication_failed"]),
               _alert("f2", "2022-01-29T11:00:00Z", "5503", ["authentication_failed"]),
               _alert("w", "2022-01-29T10:30:00Z", "31101", ["web"]))
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 1


def test_an_unclassifiable_alert_blocks_a_none() -> None:
    res = _run("auth_failures_from_source", _alert("u", "2022-01-29T10:10:00Z", "9999", None))
    assert res["status"] == "ERROR" and "rule.groups" in res["error"]


# --- auth_success_from_source_after (q6) ----------------------------------------------------------------------------


def test_a_login_after_the_scan_is_found_but_one_before_is_not() -> None:
    assert _run("auth_success_from_source_after", _alert("ok", "2022-01-29T10:20:00Z", "5715", OK))["status"] == "FOUND"
    before = _run("auth_success_from_source_after", _alert("ok", "2022-01-29T09:50:00Z", "5715", OK),
                  _alert("w", "2022-01-29T10:20:00Z", "31101", ["web"]))
    assert before["status"] == "NONE"
