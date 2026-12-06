"""Tích hợp infra_noise (29/11): bộ chọn -> store -> tool THẬT -> Admissibility -> Verifier -> gợi ý đóng.

Ca tổng hợp ở tests/infra_noise/*.json chỉ bơm giá trị slot vào `evaluate()`; dev không có cụm APT nào là tấn công. Các test ở đây
dựng alert trong bộ nhớ và chạy pipeline thật, để một hồi quy làm pipeline bỏ qua q4 hay hiểu sai kết quả của nó thì đỏ
(Codex review vòng 2, MAJOR 4). Mỗi ca chỉ đổi đúng một chỗ so với ca đóng được.
"""

from __future__ import annotations

import dataclasses
import gzip
import json
from typing import Any

import pytest
from cryptography.fernet import Fernet

from src.agents.triage.budget import Budget
from src.agents.triage.environment import build_environment
from src.agents.triage.guard.mapping_store import EncryptedMappingStore
from src.agents.triage.pipeline import run_clusters
from src.context import SimulatedCMDB
from tests.test_tools.fakes import InMemoryStore, make_alert

pytestmark = pytest.mark.usefixtures("attested_sensor")  # coverage gate B: dòng đóng cần phê duyệt bao phủ

APT = "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"
TLS = "SURICATA TLS invalid record/traffic"
CLIENT, MIRROR_IP = "NET_INT.20", "91.189.88.142"  # dải Canonical 91.189.88.0/21 (config/allowlist.yaml)
CID = "cl-shaw-900"


def _apt(doc: str, ts: str, *, host_header: str | None = "archive.ubuntu.com", dst: str | None = MIRROR_IP,
         signature: str | None = APT, url: str = "/ubuntu/dists/bionic/InRelease") -> dict[str, Any]:
    return make_alert(doc, ts, "86601", host="HOST_SENSOR", src_ip=CLIENT, dst_ip=dst, signature=signature,
                      http_hostname=host_header, url=url)


PPA, PPA_IP = "ppa.launchpad.net", "91.189.95.85"
OISF = "/oisf/suricata-stable/ubuntu/dists/bionic/InRelease"


def _baseline() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(alert của cụm, alert khác). Ca đóng được: hai alert APT tới kho chính thức; quanh cụm chỉ có nhiễu TLS của cùng hai IP (cửa sổ
    có quan sát, không có gì đáng ngờ); hai alert của máy khác ở 2 đầu để khoảng dữ liệu phủ ±6 giờ."""
    own = [_apt("o1", "2022-01-24T12:00:00Z"), _apt("o2", "2022-01-24T12:05:00Z")]
    other = [
        make_alert("tls1", "2022-01-24T13:00:00Z", "86601", host="HOST_SENSOR", src_ip=CLIENT, dst_ip=MIRROR_IP, signature=TLS),
        make_alert("edge0", "2022-01-24T05:00:00Z", "52507", host="HOST_X", src_ip=None),
        make_alert("edge1", "2022-01-24T19:00:00Z", "52507", host="HOST_X", src_ip=None),
    ]
    return own, other


def _triage(tmp_path, own: list[dict[str, Any]], other: list[dict[str, Any]], *, budget: Budget | None = None) -> dict[str, Any]:
    signatures = sorted({a["suricata_signature"] for a in own if a.get("suricata_signature")})
    cluster = {
        "schema_version": "1", "cluster_id": CID, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": "86601", "host": "HOST_SENSOR", "src_ip": CLIENT}, "first_ts": own[0]["@timestamp"],
        "last_ts": own[-1]["@timestamp"], "alert_count": len(own), "doc_ids": [a["doc_id"] for a in own],
        "representative_doc_id": own[0]["doc_id"], "suricata_signatures": signatures, "suppression": None, "reopen": False,
    }
    alerts = own + other
    norm = tmp_path / "norm"
    norm.mkdir()
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    cmdb = SimulatedCMDB(EncryptedMappingStore(tmp_path / "m.enc", Fernet.generate_key()))
    env = build_environment(InMemoryStore(alerts, {CID: cluster}), cmdb=cmdb, norm_dir=norm)
    if budget is not None:
        env = dataclasses.replace(env, budget=budget)
    return run_clusters([CID], env, config="D").verdicts[0]


def _slots(v: dict[str, Any]) -> dict[str, str]:
    return {k: f["value"] for k, f in v["fact_slots"].items()}


def test_apt_to_an_unauthorized_mirror_never_closes(tmp_path) -> None:
    """A4b: cùng cụm sạch, config đang commit (mirror INFERRED): không đóng, alert APT của cụm là nhiễu CHƯA được xác nhận."""
    v = _triage(tmp_path, *_baseline())
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)
    assert _slots(v)["cluster_unverified_noise"] == "FOUND"


@pytest.mark.usefixtures("authorized_allowlist")
def test_apt_to_official_archive_with_quiet_surroundings_closes(tmp_path) -> None:
    v = _triage(tmp_path, *_baseline())
    assert (v["family"], v["label"], v["close_suggestion_allowed"], v["verifier"]) == ("infra_noise", "BTP", True, "pass")
    assert _slots(v) == {"related_ip_activity": "NONE", "source_peer_breadth": "NARROW",
                         "cluster_unexplained_alerts": "NONE", "cluster_unverified_noise": "NONE",
                         "observation_coverage": "VERIFIED"}
    # MAJOR 3: câu quyết định q4 phải có câu trả lời (NO) trong verdict, không chỉ trong fact_slots.
    answers = {a["question_id"]: a["answer"] for a in v["answers"]}
    assert {q: answers[f"infra_noise#{q}"] for q in ("q1", "q3", "q4")} == {"q1": "NO", "q3": "NO", "q4": "NO"}


def _mutate(own, other, **change):
    own = [dict(a) for a in own]
    own[1].update(change)
    return own, other


@pytest.mark.parametrize("change, slot, value", [
    ({"dst_ip": "203.0.113.7"}, "cluster_unverified_noise", "FOUND"),            # mirror giả trên IP công khai, Host header đúng
    ({"http_hostname": "ppa.launchpad.net"}, "cluster_unverified_noise", "FOUND"),  # PPA: kho người dùng tự đăng gói (vòng 2)
    ({"http_hostname": None}, "cluster_unverified_noise", "FOUND"),               # không có Host header
    ({"suricata_signature": None}, "cluster_unexplained_alerts", "FOUND"),        # alert thiếu chữ ký trong cụm
    ({"dst_ip": None}, "related_ip_activity", "UNRESOLVED"),                      # thiếu một phía IP: không biết đủ các bên
])
def test_one_bad_alert_inside_the_cluster_blocks_closure(tmp_path, change, slot, value) -> None:
    v = _triage(tmp_path, *_mutate(*_baseline(), **change))
    assert v["family"] == "infra_noise" and v["label"] == "NEEDS_EVIDENCE" and not v["close_suggestion_allowed"], change
    assert _slots(v)[slot] == value


def test_suspicious_alert_around_the_cluster_blocks_closure(tmp_path) -> None:
    own, other = _baseline()
    ppa_nearby = _apt("near", "2022-01-24T14:00:00Z", host_header="ppa.launchpad.net")  # ngoài cụm, cùng client
    v = _triage(tmp_path, own, other + [ppa_nearby])
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)
    assert _slots(v)["related_ip_activity"] == "FOUND"


def test_no_surrounding_observation_is_not_clean(tmp_path) -> None:
    """Không có alert nào khác của các IP liên quan: q1 NONE với count 0, tức UNRESOLVED (D2), không phải "sạch"."""
    own, other = _baseline()
    v = _triage(tmp_path, own, [a for a in other if a["doc_id"] != "tls1"])
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)
    assert _slots(v)["related_ip_activity"] == "UNRESOLVED"


def test_window_beyond_collected_data_is_not_clean(tmp_path) -> None:
    """Dữ liệu kết thúc trước last_ts + 6 giờ: q1 ném lỗi (collected_window), UNRESOLVED, không đóng."""
    own, other = _baseline()
    v = _triage(tmp_path, own, [a for a in other if a["doc_id"] != "edge1"])
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)
    assert _slots(v)["related_ip_activity"] == "UNRESOLVED"


# --- Nhánh PPA (Codex review vòng 3): chỉ kho OISF theo đường dẫn là nhiễu; thử cả trong cụm lẫn quanh cụm ----------------


@pytest.mark.usefixtures("authorized_allowlist")
def test_approved_oisf_ppa_inside_the_cluster_closes(tmp_path) -> None:
    own, other = _mutate(*_baseline(), http_hostname=PPA, dst_ip=PPA_IP, url=OISF)
    v = _triage(tmp_path, own, other)
    assert (v["label"], v["close_suggestion_allowed"]) == ("BTP", True)


@pytest.mark.parametrize("url", [
    "/ondrej/php/ubuntu/dists/bionic/InRelease",                  # PPA cá nhân chưa duyệt
    "/attacker/payload/ubuntu/dists/bionic/InRelease",            # PPA của kẻ tấn công
    "/oisf/suricata-stablex/ubuntu/dists/bionic/InRelease",       # tiền tố giả
    "/oisf/suricata-stable/../../attacker/payload/x",              # thành phần ".."
    "/oisf/suricata-stable/%2e%2e/attacker/x",                     # mã hoá
])
def test_unapproved_ppa_path_inside_the_cluster_blocks_closure(tmp_path, url) -> None:
    v = _triage(tmp_path, *_mutate(*_baseline(), http_hostname=PPA, dst_ip=PPA_IP, url=url))
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False), url
    assert _slots(v)["cluster_unverified_noise"] == "FOUND"


@pytest.mark.parametrize(("url", "closes"), [(OISF, True), ("/ondrej/php/ubuntu/dists/bionic/InRelease", False)])
@pytest.mark.usefixtures("authorized_allowlist")
def test_ppa_alert_around_the_cluster_follows_the_same_rule(tmp_path, url, closes) -> None:
    own, other = _baseline()
    near = make_alert("near", "2022-01-24T14:00:00Z", "86601", host="HOST_SENSOR", src_ip=CLIENT, dst_ip=PPA_IP,
                      signature=APT, http_hostname=PPA, url=url)
    v = _triage(tmp_path, own, other + [near])
    assert v["close_suggestion_allowed"] is closes, url


# --- q4 không chạy được: UNKNOWN, không đóng ------------------------------------------------------------------------


def test_q4_tool_error_is_unknown_and_never_closes(tmp_path, monkeypatch) -> None:
    import src.tools.log_search as log_search

    def boom(alert):
        raise RuntimeError("lỗi tra allowlist")

    monkeypatch.setattr(log_search, "is_known_noise", boom)
    v = _triage(tmp_path, *_baseline())
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)
    assert _slots(v)["cluster_unverified_noise"] == "UNRESOLVED"
    assert {a["question_id"]: a["answer"] for a in v["answers"]}["infra_noise#q4"] == "UNKNOWN"


def test_budget_exhausted_before_q4_never_closes(tmp_path) -> None:
    v = _triage(tmp_path, *_baseline(), budget=Budget(max_tool_calls=2))
    assert v["close_suggestion_allowed"] is False and v["label"] != "BTP"
    unresolved = [s for s, val in _slots(v).items() if val == "UNRESOLVED" and s != "source_peer_breadth"]
    assert unresolved, _slots(v)  # ít nhất một câu chặn đóng không được hỏi vì hết ngân sách
