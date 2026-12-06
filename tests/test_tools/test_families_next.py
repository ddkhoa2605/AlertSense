"""Template của family infra_noise (29/11): log_search/alerts_not_known_noise_in_cluster.

`related_alerts/scan_alerts_around_cluster` (recon_scan x 86601) đã BỎ sau Codex review vòng 2: một IP liên quan ở gần hoạt động
quét không chứng minh cụm bất thường giao thức là do quét (bất thường SMTP thường + máy quét khác quét nạn nhân -> TP nhầm)."""

from __future__ import annotations

from typing import Any

import pytest

from src.agents.triage.contracts import validate
from src.tools.base import ToolContext, run
from tests.test_tools.fakes import InMemoryStore, make_alert

CID = "cl-shaw-77"
VICTIM = "NET_INT.10"
APT = "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"
WINDOW = {"from": "2022-01-24T02:10:00Z", "to": "2022-01-24T02:20:00Z"}


def _cluster(*own: str) -> dict[str, Any]:
    return {
        "schema_version": "1", "cluster_id": CID, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": "86601", "host": "HOST_SENSOR", "src_ip": VICTIM}, "first_ts": WINDOW["from"],
        "last_ts": WINDOW["to"], "alert_count": len(own), "doc_ids": list(own), "representative_doc_id": own[0],
        "suricata_signatures": [], "suppression": None, "reopen": False,
    }


def _run(template: str, own: tuple[str, ...], *alerts, tool: str, params):
    ctx = ToolContext(store=InMemoryStore(alerts, {CID: _cluster(*own)}), scenario="shaw", split="dev")
    return run(tool, template, params, ctx)


# --- alerts_not_known_noise_in_cluster -------------------------------------------------------------------------------


def _apt(doc: str, host: str | None, dst: str):
    return make_alert(doc, "2022-01-24T02:12:00Z", "86601", src_ip=VICTIM, dst_ip=dst, signature=APT, http_hostname=host)


def _q4(*alerts):
    return _run("alerts_not_known_noise_in_cluster", tuple(a["doc_id"] for a in alerts), *alerts, tool="log_search",
                params={"cluster_id": CID})


def test_apt_to_an_unauthorized_mirror_is_not_noise_for_either_template() -> None:
    """A4b: mục mirror đang commit là INFERRED. Alert vẫn là blocker, và chỉ có record chữ ký (không record http_hostname nào có thể ra ALL_APPROVED)."""
    alert = _apt("a1", "archive.ubuntu.com", "91.189.88.142")
    assert [r["doc_id"] for r in _q4(alert)["records"]] == ["a1"]
    res = _run("apt_in_cluster_explained", ("a1",), alert, tool="log_search", params={"cluster_id": CID})
    assert [(r["field"], r["doc_id"]) for r in res["records"]] == [("suricata_signature", "a1")]


@pytest.mark.usefixtures("authorized_allowlist")
def test_apt_to_approved_mirror_is_noise() -> None:
    res = _q4(_apt("a1", "archive.ubuntu.com", "91.189.88.142"),
              make_alert("t1", "2022-01-24T02:13:00Z", "86601", signature="SURICATA TLS invalid record/traffic"))
    assert validate(res, "tool_result") == []
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 2


@pytest.mark.usefixtures("authorized_allowlist")
def test_apt_to_fake_mirror_inside_the_cluster_is_found() -> None:
    """Ca chính: chữ ký APT chỉ chọn cụm. Host header đúng nhưng đích là IP công khai lạ (mirror giả) thì không phải nhiễu, và
    q1 quanh cụm không thấy được vì loại alert của chính cụm."""
    res = _q4(_apt("a1", "archive.ubuntu.com", "91.189.88.142"), _apt("a2", "archive.ubuntu.com", "203.0.113.7"))
    assert res["status"] == "FOUND" and [r["doc_id"] for r in res["records"]] == ["a2"]


def test_missing_host_header_signature_or_other_signature_is_found() -> None:
    res = _q4(_apt("a1", None, "91.189.88.142"),
              make_alert("n1", "2022-01-24T02:13:00Z", "86601", signature=None),
              make_alert("d1", "2022-01-24T02:14:00Z", "86601", signature="ET INFO Observed DNS Query to .cloud TLD",
                         dns_query="x.oath.cloud"))
    assert res["status"] == "FOUND" and res["total_hits"] == 3  # DNS chưa bao giờ là nhiễu (Codex review 29/11)
