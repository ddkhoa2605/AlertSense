"""4.4c (30/11): template related_alerts/web_followup_from_source và hai hàm trích URL của web_scan v4 (probe_paths, request_explained)."""

from __future__ import annotations

from typing import Any

import pytest

import src.tools.related_alerts  # noqa: F401 — đăng ký template
from src.agents.triage.contracts import validate
from src.agents.triage.facts import DETERMINISTIC_ONLY, EXTRACTORS
from src.tools.base import ToolContext, run
from tests.test_tools.fakes import InMemoryStore, make_alert

CID = "cl-shaw-700"
SRC = "NET_EXT.44"
WEB = "HOST_WEB"
PREVIEW = "/remote.php/dav/files/USER_A/Photo.jpg?x=32&y=32&preview=1"


def _a(doc: str, ts: str, rule: str, groups: list[str] | None, *, host: str = WEB, src: str | None = SRC, **extra: Any) -> dict[str, Any]:
    a = make_alert(doc, ts, rule, host=host, src_ip=src, **extra)
    a["rule"]["groups"] = groups
    return a


OWN = _a("own", "2022-01-29T10:00:00Z", "31101", ["web", "accesslog", "attack"])
EDGES = [_a("e0", "2022-01-29T06:00:00Z", "52507", ["clamd"], host="HOST_X", src=None),
         _a("e1", "2022-01-29T14:00:00Z", "52507", ["clamd"], host="HOST_X", src=None)]  # khoảng dữ liệu phủ cửa sổ
LOGIN = ["syslog", "sshd", "authentication_success"]


def _followup(*other: dict[str, Any], edges: bool = True) -> dict[str, Any]:
    cluster = {"cluster_id": CID, "scenario": "shaw", "split": "dev", "doc_ids": ["own"], "key": {"rule_id": "31101", "host": WEB, "src_ip": SRC},
               "first_ts": OWN["@timestamp"], "last_ts": OWN["@timestamp"]}
    alerts = [OWN, *other, *(EDGES if edges else [])]
    res = run("related_alerts", "web_followup_from_source",
              {"src_ip": SRC, "from": OWN["@timestamp"], "to": OWN["@timestamp"], "window": "60m", "cluster_id": CID},
              ToolContext(store=InMemoryStore(alerts, {CID: cluster}), scenario="shaw", split="dev"))
    assert validate(res, "tool_result") == []
    return res


def test_ssh_login_or_successful_web_attack_after_the_probe_is_found() -> None:
    res = _followup(_a("l1", "2022-01-29T10:20:00Z", "5715", LOGIN, host="HOST_SSH"), _a("w1", "2022-01-29T10:30:00Z", "31106", ["web", "attack"]))
    assert res["status"] == "FOUND" and sorted(r["value"] for r in res["records"]) == ["31106", "5715"]


def test_other_source_activity_or_activity_before_or_after_the_window_does_not_count() -> None:
    res = _followup(_a("b", "2022-01-29T09:50:00Z", "5715", LOGIN, host="HOST_SSH"),
                    _a("a", "2022-01-29T11:00:00Z", "5715", LOGIN, host="HOST_SSH"),
                    _a("o", "2022-01-29T10:20:00Z", "5715", LOGIN, host="HOST_SSH", src="NET_EXT.99"),
                    _a("n", "2022-01-29T10:10:00Z", "31101", ["web", "accesslog", "attack"]))
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 1  # host web còn log (n) sau cụm


def test_a_quiet_host_is_none_with_zero_count_so_it_never_means_no_followup() -> None:
    res = _followup()
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 0  # Admissibility: UNRESOLVED


def test_a_window_beyond_the_collected_data_is_an_error() -> None:
    res = _followup(edges=False)
    assert res["status"] == "ERROR" and "khoảng dữ liệu" in res["error"]


def test_collected_positive_evidence_is_found_even_when_the_window_exceeds_the_data() -> None:
    """Codex vòng 1, MAJOR 1: đăng nhập 10:20 đã thu thập, dữ liệu dừng 10:30, cửa sổ tới 11:00: vẫn FOUND (chặn đóng)."""
    res = _followup(_a("l1", "2022-01-29T10:20:00Z", "5715", LOGIN, host="HOST_SSH"),
                    _a("e0", "2022-01-29T06:00:00Z", "52507", ["clamd"], host="HOST_X", src=None),
                    _a("end", "2022-01-29T10:30:00Z", "52507", ["clamd"], host="HOST_X", src=None), edges=False)
    assert res["status"] == "FOUND" and [r["value"] for r in res["records"]] == ["5715"]


# --- log_search/all_urls_in_cluster (q7) ----------------------------------------------------------------------------


def _all_urls(*urls: str | None) -> dict[str, Any]:
    own = [_a(f"u{i}", f"2022-01-29T10:00:{i:02d}Z", "31101", ["web"], url=u) for i, u in enumerate(urls)]
    store = InMemoryStore(own, {CID: {"cluster_id": CID, "doc_ids": [a["doc_id"] for a in own]}})
    res = run("log_search", "all_urls_in_cluster", {"cluster_id": CID}, ToolContext(store=store, scenario="shaw", split="dev"))
    assert validate(res, "tool_result") == []
    return res


def test_all_urls_returns_every_distinct_url() -> None:
    res = _all_urls(PREVIEW, PREVIEW, "/x.jpg")
    assert res["status"] == "FOUND" and [r["value"] for r in res["records"]] == [PREVIEW, "/x.jpg"]


def test_an_alert_without_url_is_an_error_not_a_partial_answer() -> None:
    """Codex vòng 1, MAJOR 4 ca A: không biết request của alert thiếu url, nên không kết luận được 'mọi URL'."""
    res = _all_urls(PREVIEW, None)
    assert res["status"] == "ERROR" and "thiếu url" in res["error"]


def test_more_urls_than_can_be_returned_is_an_error() -> None:
    """Codex vòng 1, MAJOR 4 ca B: 50 url xem trước rồi /.env: run() sẽ cắt mất /.env."""
    res = _all_urls(*[f"/remote.php/dav/files/USER_A/p{i}.jpg?preview=1" for i in range(50)], "/.env")
    assert res["status"] == "ERROR" and "quá 50" in res["error"]


def test_an_unclassifiable_source_alert_blocks_a_none() -> None:
    res = _followup(_a("u", "2022-01-29T10:10:00Z", "9999", None, host="HOST_SSH"))
    assert res["status"] == "ERROR" and "rule.groups" in res["error"]


# --- hàm trích URL (q6, q7) ---------------------------------------------------------------------------------------


def _urls(*values: str) -> list[dict[str, Any]]:
    return [{"status": "FOUND", "evidence_id": f"e{i}", "value": v, "source": {"field": "url"}} for i, v in enumerate(values)]


@pytest.mark.parametrize(("urls", "expected"), [
    ((PREVIEW,), "NO_PROBE"),
    (("/HNAP1",), "PROBING"),
    (("/sdk", "/index.php"), "PROBING"),
    (("/nmaplowercheck1642996621",), "PROBING"),
    (("/_mem_bin/x",), "PROBING"),
    (("/wp-config-sample.php",), "PROBING"),
    (("/a/../../etc/passwd",), "PROBING"),
    (("/.git/HEAD",), "PROBING"),
    (("/backup.sql",), "PROBING"),
    (("/images/sdk-logo.png",), "NO_PROBE"),  # /sdk chỉ khớp nguyên đường dẫn
])
def test_probe_paths(urls, expected) -> None:
    assert EXTRACTORS["probe_paths"](_urls(*urls))[0] == expected


@pytest.mark.parametrize(("urls", "expected"), [
    ((PREVIEW,), "APP_BEHAVIOR"),
    ((PREVIEW, "/remote.php/dav/files/USER_B/Lake.jpg?x=32&y=32&forceIcon=0&preview=1"), "APP_BEHAVIOR"),
    ((PREVIEW, "/index.php"), "UNEXPLAINED"),  # MỌI URL phải khớp
    (("/remote.php/dav/files/USER_A/../../config.php?preview=1",), "UNEXPLAINED"),  # có .. thì không bao giờ khớp
    (("/remote.php/dav/files/USER_A/%2e%2e/x.jpg?preview=1",), "UNEXPLAINED"),  # ký tự mã hoá
    (("/remote.php/dav/files/USER_A/Photo.jpg?x=32",), "UNEXPLAINED"),  # không phải request xem trước
    (("/remote.php/dav/files/USER_A/Photo.jpg?preview=10",), "UNEXPLAINED"),
    # Codex vòng 1, MAJOR 2: đường dò tìm nằm trong đường dẫn xem trước; MAJOR 3: mã hoá trong query, trước hoặc sau preview=1.
    (("/remote.php/dav/files/USER_A/etc/passwd?preview=1",), "UNEXPLAINED"),
    (("/remote.php/dav/files/USER_A/.git/config?preview=1",), "UNEXPLAINED"),
    (("/remote.php/dav/files/USER_A/Photo.jpg?preview=1&target=%2Fetc%2Fpasswd",), "UNEXPLAINED"),
    (("/remote.php/dav/files/USER_A/Photo.jpg?t=%2e%2e&preview=1",), "UNEXPLAINED"),
])
def test_request_explained(urls, expected) -> None:
    assert EXTRACTORS["request_explained"](_urls(*urls))[0] == expected


def test_no_url_is_unresolved_and_both_slots_are_deterministic_only() -> None:
    none = [{"status": "NONE", "evidence_id": "n"}]
    assert EXTRACTORS["probe_paths"](none) is None and EXTRACTORS["request_explained"](none) is None
    assert {"probe_paths", "request_explained"} <= DETERMINISTIC_ONLY  # url do client gửi: không để LLM chọn
