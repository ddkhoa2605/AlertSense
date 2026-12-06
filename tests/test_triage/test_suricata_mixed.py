"""R42: family suricata_mixed (cụm Suricata 86601 lẫn TLS / DNS TLD / APT / `.ga` / bất thường giao thức), hai tool tự kiểm toàn bộ cụm.

Dòng đóng duy nhất cần bằng chứng DƯƠNG cho từng loại alert TRONG cụm: DNS được giải thích theo R41 (miền + resolver đã duyệt), APT tới mirror đã duyệt
theo R30. Không có dòng TP. Không miền nào được duyệt trong config thật ngoài `oath.cloud` (do Khoa duyệt), nên test dựng cấu hình riêng.
"""

from __future__ import annotations

import gzip
import json
from typing import Any

import pytest

import src.tools.log_search as log_search
import src.tools.related_alerts as related
from src.agents.triage.contracts import validate
from src.agents.triage.environment import build_environment
from src.agents.triage.facts import EXTRACTORS
from src.agents.triage.graph import run_clusters_graph
from src.agents.triage.pipeline import run_clusters
from src.agents.triage.policy import load_policies, select_family
from src.tools import blockers
from src.tools.base import ToolContext, run
from tests.test_tools.fakes import InMemoryStore, make_alert
from tests.test_tools.test_privilege_v4 import FakeCmdb

CID = "cl-shaw-961"
A, B, RESOLVER, STRANGER = "NET_INT.1", "NET_INT.2", "NET_INT.9", "NET_INT.77"
TLS = "SURICATA TLS invalid record/traffic"
DNS_CLOUD = "ET INFO Observed DNS Query to .cloud TLD"
DNS_GA = "ET INFO DNS Query for Suspicious .ga Domain"
APT = "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"
HTTP_ANOMALY = "SURICATA HTTP unable to match response to request"
DOMAINS = (("yahoo_test", ("oath.cloud",)),)
CANONICAL_IP = "91.189.88.10"  # dải Canonical đã duyệt trong config/allowlist.yaml
T0 = "2022-01-29T10:00:00Z"


pytestmark = pytest.mark.usefixtures("authorized_allowlist", "attested_sensor")  # A4b: module này kiểm logic đóng khi mirror ĐÃ được phê duyệt


class ResolverCmdb(FakeCmdb):
    def is_approved_resolver(self, scenario: str, ip: str) -> bool | None:
        return {RESOLVER: True, B: False}.get(ip)


@pytest.fixture(autouse=True)
def approved(monkeypatch):
    for module in (related, log_search):
        monkeypatch.setattr(module, "approved_dns_domains", lambda: DOMAINS)


def dns(doc: str, ts: str, name: str, *, sig: str = DNS_CLOUD, dst: str = RESOLVER) -> dict[str, Any]:
    return make_alert(doc, ts, "86601", host="HOST_SENSOR", src_ip=A, dst_ip=dst, signature=sig,
                      dns_query=name, dns_queries=[name], dns_rrtypes=["A"])


def apt(doc: str, ts: str, *, host: str = "archive.ubuntu.com", dst: str = CANONICAL_IP) -> dict[str, Any]:
    return make_alert(doc, ts, "86601", host="HOST_SENSOR", src_ip=A, dst_ip=dst, signature=APT, http_hostname=host, url="/ubuntu/dists/x")


def tls(doc: str, ts: str) -> dict[str, Any]:
    return make_alert(doc, ts, "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature=TLS)


GOOD_OWN = [tls("o1", T0), dns("o2", "2022-01-29T10:01:00Z", "a.oath.cloud"), apt("o3", "2022-01-29T10:02:00Z")]
EDGE_LO = make_alert("e0", "2022-01-28T06:00:00Z", "52507", host="HOST_X", src_ip=None)
EDGE_HI = make_alert("e1", "2022-01-29T19:00:00Z", "52507", host="HOST_X", src_ip=None)


def _ctx(own: list[dict[str, Any]], cmdb: Any = ResolverCmdb()) -> ToolContext:
    cluster = {"cluster_id": CID, "scenario": "shaw", "split": "dev", "doc_ids": [a["doc_id"] for a in own]}
    return ToolContext(store=InMemoryStore([*own, EDGE_LO, EDGE_HI], {CID: cluster}), scenario="shaw", split="dev", cmdb=cmdb)


def _call(template: str, own: list[dict[str, Any]], **kw):
    res = run("log_search", template, {"cluster_id": CID}, _ctx(own, **kw))
    assert validate(res, "tool_result") == []
    return res


def _kinds(res):
    return [(r["field"], r["value"]) for r in res["records"]]


# --- tool dns_in_cluster_explained ------------------------------------------------------------------------------------------------------


def test_dns_tool_explained_alerts_become_dns_query_and_dst_ip_records() -> None:
    res = _call("dns_in_cluster_explained", [tls("o1", T0), dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud"), dns("d2", "2022-01-29T10:02:00Z", "b.oath.cloud")])
    assert res["status"] == "FOUND" and _kinds(res) == [("dns_query", "a.oath.cloud"), ("dns_query", "b.oath.cloud"), ("dst_ip", RESOLVER)]


def test_dns_tool_without_dns_alerts_is_none_not_an_error() -> None:
    res = _call("dns_in_cluster_explained", [tls("o1", T0)])
    assert res["status"] == "NONE" and res["records"] == []


@pytest.mark.parametrize(
    "alerts",
    [
        [dns("d1", "2022-01-29T10:01:00Z", "a.evil.example")],  # miền chưa duyệt
        [dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud", dst=STRANGER)],  # resolver không biết
        [dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud", dst=B)],  # đích là máy khác
        [dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud", sig=DNS_GA)],  # `.ga` không có đường được giải thích, dù tên thuộc miền đã duyệt
        [dns(f"d{i}", f"2022-01-29T10:{i:02d}:00Z", f"n{i}.oath.cloud") for i in range(7)],  # 7 tên phân biệt vượt trần
        [dns(f"d{i}", f"2022-01-29T10:{i:02d}:00Z", "a.oath.cloud") for i in range(21)],  # 21 alert chặn vượt trần
    ],
    ids=["unapproved-domain", "unknown-resolver", "wrong-host", "ga-never", "seven-names", "twenty-one-alerts"],
)
def test_dns_tool_never_explains_counterexamples(alerts) -> None:
    res = _call("dns_in_cluster_explained", [tls("o1", T0), *alerts])
    assert res["status"] == "FOUND" and {f for f, _ in _kinds(res)} == {"suricata_signature"}


def test_dns_tool_one_good_dns_alert_never_explains_a_bad_one_with_the_same_signature() -> None:
    """Đột biến Codex bắt được (02/12): một alert DNS được duyệt khiến các alert DNS CÙNG chữ ký được coi là hợp lệ, cụm đổi sang BTP. Mỗi alert phải tự đạt
    điều kiện; chỉ cần một alert chưa giải thích là còn record `suricata_signature` và cụm KHÔNG ALL_APPROVED."""
    good = dns("g1", "2022-01-29T10:01:00Z", "a.oath.cloud")
    for bad in (
        dns("b1", "2022-01-29T10:02:00Z", "a.evil.example"),  # miền chưa duyệt, cùng chữ ký .cloud
        dns("b1", "2022-01-29T10:02:00Z", "a.oath.cloud", dst=STRANGER),  # cùng tên miền đã duyệt nhưng resolver lạ
        dns("b1", "2022-01-29T10:02:00Z", "a.oath.cloud", dst=B),  # cùng tên miền nhưng đích là máy khác
    ):
        res = _call("dns_in_cluster_explained", [tls("o1", T0), good, bad])
        kinds = _kinds(res)
        assert ("suricata_signature", DNS_CLOUD) in kinds, kinds
        assert EXTRACTORS["dns_in_cluster_explained"](_entries(*kinds))[0] == "NOT_ALL_APPROVED"


def _seven_names_across_signatures():
    """7 tên phân biệt dưới CÙNG một mục allowlist nhưng chia qua ba chữ ký DNS TLD: trần 6 tên tính theo MỤC, không theo chữ ký."""
    sigs = [DNS_CLOUD, "ET INFO Observed DNS Query to .biz TLD", "ET DNS Query for .to TLD"]
    return [dns(f"d{i}", f"2022-01-29T10:{i + 1:02d}:00Z", f"n{i}.oath.cloud", sig=sigs[i % 3]) for i in range(7)]


def test_dns_tool_name_cap_is_per_allowlist_entry_not_per_signature() -> None:
    """Đột biến Codex bắt được (02/12): tách việc giải thích theo từng chữ ký DNS thì 7 tên chia qua `.cloud` / `.biz` / `.to` đều dưới trần mỗi nhóm và cụm
    đóng được. Trần 6 tên là của cả mục allowlist."""
    res = _call("dns_in_cluster_explained", [tls("o1", T0), *_seven_names_across_signatures()])
    assert {f for f, _ in _kinds(res)} == {"suricata_signature"}
    six = _call("dns_in_cluster_explained", [tls("o1", T0), *_seven_names_across_signatures()[:6]])
    assert {f for f, _ in _kinds(six)} == {"dns_query", "dst_ip"}  # đúng trần 6 tên: vẫn giải thích được


def test_dns_tool_cluster_cap_counts_every_unexplained_alert_not_only_dns() -> None:
    """Trần 20 alert chặn tính MỌI alert của cụm không phải nhiễu đã biết: 18 DNS + 3 bất thường HTTP = 21, nên không alert DNS nào được giải thích
    (không được lọc DNS trước rồi mới đếm, nếu không thì chia nhỏ theo loại sẽ lách được trần; Codex 02/12)."""
    dns_alerts = [dns(f"d{i}", f"2022-01-29T10:{i:02d}:00Z", "a.oath.cloud") for i in range(18)]
    http = [make_alert(f"h{i}", f"2022-01-29T11:0{i}:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature=HTTP_ANOMALY) for i in range(3)]
    res = _call("dns_in_cluster_explained", [*dns_alerts, *http])
    assert {f for f, _ in _kinds(res)} == {"suricata_signature"}
    ok = _call("dns_in_cluster_explained", [*dns_alerts, *http[:2]])  # 20 alert chặn: đúng trần, vẫn giải thích được
    assert {f for f, _ in _kinds(ok)} == {"dns_query", "dst_ip"}


def test_dns_tool_errors_when_an_alert_has_no_signature() -> None:
    res = _call("dns_in_cluster_explained", [tls("o1", T0), make_alert("x1", "2022-01-29T10:05:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B)])
    assert res["status"] == "ERROR" and "thiếu chữ ký" in res["error"]


def test_dns_tool_without_resolver_check_explains_nothing() -> None:
    res = _call("dns_in_cluster_explained", [dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud")], cmdb=FakeCmdb())  # CMDB không có is_approved_resolver
    assert {f for f, _ in _kinds(res)} == {"suricata_signature"}


# --- tool apt_in_cluster_explained --------------------------------------------------------------------------------------------------------


def test_apt_tool_confirmed_mirror_becomes_http_hostname_record() -> None:
    res = _call("apt_in_cluster_explained", [tls("o1", T0), apt("a1", "2022-01-29T10:01:00Z")])
    assert res["status"] == "FOUND" and _kinds(res) == [("http_hostname", "archive.ubuntu.com")]


def test_apt_tool_without_apt_alerts_is_none() -> None:
    res = _call("apt_in_cluster_explained", [tls("o1", T0)])
    assert res["status"] == "NONE" and res["records"] == []


@pytest.mark.parametrize(
    "bad",
    [
        apt("a1", "2022-01-29T10:01:00Z", dst="203.0.113.5"),  # mirror giả trên IP công khai: Host header khớp nhưng IP đích không
        apt("a1", "2022-01-29T10:01:00Z", host="evil-mirror.example"),  # Host header lạ
        apt("a1", "2022-01-29T10:01:00Z", host="ppa.launchpad.net") | {"url": "/other/ppa/"},  # kho dùng chung sai đường dẫn
    ],
    ids=["fake-ip", "unknown-host", "shared-repo-wrong-path"],
)
def test_apt_tool_unverified_alert_is_reported_even_next_to_a_good_one(bad) -> None:
    res = _call("apt_in_cluster_explained", [tls("o1", T0), apt("a0", "2022-01-29T10:00:30Z"), bad])
    assert _kinds(res)[0] == ("suricata_signature", APT) and ("http_hostname", "archive.ubuntu.com") in _kinds(res)


# --- bộ trích tất định ---------------------------------------------------------------------------------------------------------------------


def _entries(*pairs: tuple[str, str]) -> list[dict[str, Any]]:
    return [{"status": "FOUND", "evidence_id": f"ev-{i}", "value": v, "source": {"index": "i", "doc_id": f"d{i}", "field": f}} for i, (f, v) in enumerate(pairs)]


@pytest.mark.parametrize(
    ("signatures", "expected"),
    [
        ([TLS], "BACKGROUND_CANDIDATE"),
        ([TLS, DNS_CLOUD, APT], "BACKGROUND_CANDIDATE"),
        ([TLS, DNS_CLOUD, DNS_GA], "HAS_GA"),
        ([TLS, "ET INFO Suspicious Domain (*.ga) in TLS SNI"], "HAS_GA"),
        ([TLS, HTTP_ANOMALY], "HAS_PROTOCOL_ANOMALY"),
        ([TLS, "SURICATA TLS invalid record type"], "HAS_PROTOCOL_ANOMALY"),  # `record type` KHÔNG phải nhiễu TLS
        ([TLS, "SURICATA TLS invalid SSLv2 header"], "HAS_PROTOCOL_ANOMALY"),
        ([DNS_GA, HTTP_ANOMALY], "HAS_PROTOCOL_ANOMALY"),  # nặng hơn thắng
        (["ET SCAN Behavioral Unusual Port 445 traffic Potential Scan or Infection", HTTP_ANOMALY, DNS_GA], "HAS_SCAN"),
        ([TLS, "ET MALWARE Win32/Trojan CnC Checkin"], "OTHER"),
        ([TLS, "ET INFO Observed DNS Query to .cloud TLD extra"], "OTHER"),  # chuỗi chính xác, không tiền tố
    ],
)
def test_composition_takes_the_heaviest_class(signatures, expected) -> None:
    assert EXTRACTORS["cluster_composition"](_entries(*[("suricata_signature", s) for s in signatures]))[0] == expected


def test_composition_without_signature_records_is_unresolved() -> None:
    assert EXTRACTORS["cluster_composition"]([]) is None and EXTRACTORS["cluster_composition"](_entries(("rule.id", "86601"))) is None


@pytest.mark.parametrize("slot", ["dns_in_cluster_explained", "apt_in_cluster_explained"])
def test_explained_extractor(slot) -> None:
    ex = EXTRACTORS[slot]
    assert ex(_entries(("dns_query", "a.oath.cloud"), ("dst_ip", RESOLVER)))[0] == "ALL_APPROVED"
    assert ex(_entries(("http_hostname", "archive.ubuntu.com")))[0] == "ALL_APPROVED"
    assert ex(_entries(("dns_query", "a.oath.cloud"), ("suricata_signature", DNS_GA)))[0] == "NOT_ALL_APPROVED"  # còn một alert chưa giải thích
    assert ex(_entries(("rule.id", "31101"))) is None and ex([]) is None
    none_entry = [{"status": "NONE", "evidence_id": "ev-n", "value": None, "source": None}]
    assert ex(none_entry)[0] == "NONE_IN_CLUSTER"  # cụm không có alert loại đó
    assert ex([*none_entry, {"status": "ERROR", "evidence_id": "ev-e", "value": None, "source": None}]) is None  # không bao giờ suy từ lỗi


def test_signature_class_sets_match_the_policy_selectors() -> None:
    """Tập chữ ký trong blockers.py (nguồn cho bộ trích) phải KHỚP selectors của policy (nguồn cho bộ chọn family), hai nơi không được lệch."""
    policy = load_policies()["suricata_mixed"]
    import re

    selectors = policy["selectors"]
    union = {*blockers.DNS_TLD_SIGNATURES, *blockers.GA_SIGNATURES, *blockers.PROTOCOL_ANOMALY_SIGNATURES, *blockers.SCAN_BEHAVIORAL_SIGNATURES}
    companions = {"SURICATA TLS invalid handshake message", "SURICATA TLS invalid record/traffic", blockers.APT_SIGNATURE}
    for patterns, signatures in ((selectors["suricata_signatures"], union), (selectors["suricata_companion_signatures"], companions)):
        assert len(patterns) == len(signatures)
        for sig in signatures:
            assert sum(bool(re.search(rx, sig)) for rx in patterns) == 1, sig
        for rx in patterns:
            assert rx.startswith("^") and rx.endswith("$")


# --- chạy thật: pipeline + Verifier ----------------------------------------------------------------------------------------------------------


def _env(tmp_path, own, other=(), cmdb=None):
    # t1: một alert nhiễu quanh cụm để cửa sổ ±6 giờ CÓ quan sát (Admissibility D2: NONE khi cửa sổ không có alert nào là UNRESOLVED).
    quiet = make_alert("t1", "2022-01-29T12:00:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=STRANGER, signature=TLS)
    alerts = [*own, EDGE_LO, EDGE_HI, quiet, *other]
    signatures = sorted({a["suricata_signature"] for a in own if a.get("suricata_signature")})
    cluster = {
        "schema_version": "1", "cluster_id": CID, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": "86601", "host": "HOST_SENSOR", "src_ip": A}, "first_ts": own[0]["@timestamp"], "last_ts": own[-1]["@timestamp"],
        "alert_count": len(own), "doc_ids": [a["doc_id"] for a in own], "representative_doc_id": own[0]["doc_id"], "suricata_signatures": signatures,
        "suppression": None, "reopen": False,
    }
    norm = tmp_path / "norm"
    norm.mkdir(parents=True)
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    return build_environment(InMemoryStore(alerts, {CID: cluster}), cmdb=cmdb or ResolverCmdb(), norm_dir=norm)


def _v(tmp_path, own, **kw):
    out = run_clusters([CID], _env(tmp_path, own, **kw), config="D", run_id="run-r42-test")
    return out.verdicts[0], out


def test_every_dns_and_apt_alert_explained_closes_with_the_second_row_and_cited_evidence(tmp_path) -> None:
    v, out = _v(tmp_path, GOOD_OWN)
    assert v["family"] == "suricata_mixed" and v["label"] == "BTP" and v["matched_row"] == 2 and v["close_suggestion_allowed"] is True
    assert v["verifier"] == "pass" and "ne_reason" not in v and validate(v, "verdict") == []
    slots = {k: s["value"] for k, s in v["fact_slots"].items()}
    assert slots["cluster_composition"] == "BACKGROUND_CANDIDATE" and slots["dns_in_cluster_explained"] == "ALL_APPROVED"
    assert slots["apt_in_cluster_explained"] == "ALL_APPROVED" and slots["related_ip_activity"] == "NONE"
    by_id = {e["evidence_id"]: e for e in out.ledger}
    cited = v["fact_slots"]["dns_in_cluster_explained"]["evidence"]
    assert cited and {by_id[c]["source"]["field"] for c in cited} <= {"dns_query", "dst_ip"}


def test_answers_say_yes_when_something_is_not_approved(tmp_path) -> None:
    """q5 / q6 hỏi "còn alert CHƯA được giải thích không": YES = NOT_ALL_APPROVED, nên cụm sạch ra NO và cụm có resolver / mirror giả ra YES
    (Codex review 02/12: câu hỏi từng viết ngược chiều nên `Verdict.answers` báo sai bằng chứng)."""
    v, _ = _v(tmp_path, GOOD_OWN)
    answers = {a["question_id"]: a["answer"] for a in v["answers"]}
    assert answers["suricata_mixed#q5"] == "NO" and answers["suricata_mixed#q6"] == "NO"
    bad = [tls("o1", T0), dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud", dst=STRANGER), apt("a1", "2022-01-29T10:02:00Z", host="evil-mirror.example")]
    v2, _ = _v(tmp_path / "bad", bad)
    answers2 = {a["question_id"]: a["answer"] for a in v2["answers"]}
    assert answers2["suricata_mixed#q5"] == "YES" and answers2["suricata_mixed#q6"] == "YES" and v2["label"] == "NEEDS_EVIDENCE"


def test_graph_equals_plain_pipeline(tmp_path) -> None:
    env = _env(tmp_path, GOOD_OWN)
    plain = run_clusters([CID], env, config="D", run_id="run-r42-test").verdicts
    graph = run_clusters_graph([CID], env, config="D", run_id="run-r42-test").verdicts
    strip = lambda v: {k: x for k, x in v.items() if k != "latency_ms"}  # noqa: E731
    assert [strip(v) for v in plain] == [strip(v) for v in graph] and graph[0]["label"] == "BTP"


@pytest.mark.parametrize(
    ("own", "other"),
    [
        ([tls("o1", T0), dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud", sig=DNS_GA)], []),  # `.ga`
        ([tls("o1", T0), dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud"), dns("d2", "2022-01-29T10:02:00Z", "a.oath.cloud", sig=DNS_GA)], []),  # DNS + `.ga`
        ([tls("o1", T0), dns("d1", "2022-01-29T10:01:00Z", "a.evil.example")], []),  # miền chưa duyệt
        ([tls("o1", T0), dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud", dst=STRANGER)], []),  # resolver lạ
        ([tls("o1", T0), dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud"), apt("a1", "2022-01-29T10:02:00Z", host="evil-mirror.example")], []),  # APT mirror giả
        ([tls("o1", T0), dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud"), make_alert("h1", "2022-01-29T10:02:00Z", "86601", host="HOST_SENSOR", src_ip=A,
                                                                                         dst_ip=B, signature=HTTP_ANOMALY)], []),  # bất thường giao thức
        ([tls("o1", T0), dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud"), make_alert("u1", "2022-01-29T10:02:00Z", "86601", host="HOST_SENSOR", src_ip=A,
                                                                                         dst_ip=B)], []),  # alert thiếu chữ ký
        (GOOD_OWN, [make_alert("w1", "2022-01-29T11:00:00Z", "31101", host="HOST_W", src_ip=A)]),  # alert quanh cụm: IP liên quan còn lỗi web
        (GOOD_OWN, [make_alert("s1", "2022-01-29T11:00:00Z", "5715", host="HOST_W", src_ip=A)]),  # đăng nhập SSH
        (GOOD_OWN, [dns("n1", "2022-01-29T11:00:00Z", "a.oath.cloud")]),  # DNS quanh cụm (ngoài cụm) vẫn chặn đóng ở v1
    ],
    ids=["ga", "dns-plus-ga", "unapproved-domain", "unknown-resolver", "fake-mirror", "protocol-anomaly", "alert-without-signature", "web-error-around",
         "ssh-login-around", "dns-around"],
)
def test_counterexamples_never_close_and_never_become_tp(tmp_path, own, other) -> None:
    v, _ = _v(tmp_path, own, other=other)
    assert v["label"] == "NEEDS_EVIDENCE" and v["close_suggestion_allowed"] is False
    assert v["label"] != "TP" and validate(v, "verdict") == []


@pytest.mark.parametrize(
    "bad",
    [
        dns("b1", "2022-01-29T10:02:00Z", "a.evil.example"),  # cùng chữ ký .cloud, miền chưa duyệt
        dns("b1", "2022-01-29T10:02:00Z", "a.oath.cloud", dst=STRANGER),  # cùng miền đã duyệt, resolver lạ
        dns("b1", "2022-01-29T10:02:00Z", "a.oath.cloud", dst=B),  # cùng miền, đích là máy khác
    ],
    ids=["unapproved-domain", "unknown-resolver", "wrong-host"],
)
def test_a_good_dns_alert_next_to_a_bad_one_of_the_same_signature_never_closes(tmp_path, bad) -> None:
    v, _ = _v(tmp_path, [tls("o1", T0), dns("g1", "2022-01-29T10:01:00Z", "a.oath.cloud"), bad])
    assert v["label"] == "NEEDS_EVIDENCE" and v["close_suggestion_allowed"] is False
    assert v["fact_slots"]["dns_in_cluster_explained"]["value"] == "NOT_ALL_APPROVED" and v["verifier"] in ("pass", "skipped")


def test_seven_names_across_three_signatures_never_close(tmp_path) -> None:
    v, _ = _v(tmp_path, [tls("o1", T0), *_seven_names_across_signatures()])
    assert v["label"] == "NEEDS_EVIDENCE" and v["close_suggestion_allowed"] is False
    assert v["fact_slots"]["dns_in_cluster_explained"]["value"] == "NOT_ALL_APPROVED"


def test_protocol_anomaly_is_needs_evidence_with_high_attention_never_tp(tmp_path) -> None:
    anomaly = make_alert("h1", "2022-01-29T10:01:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature=HTTP_ANOMALY)
    v, _ = _v(tmp_path, [tls("o1", T0), anomaly], other=[make_alert("w1", "2022-01-29T11:00:00Z", "31101", host="HOST_W", src_ip=A)] * 3)
    assert v["label"] == "NEEDS_EVIDENCE" and v["matched_row"] == 1 and v["ne_reason"]["attention"] == "HIGH"
    assert v["fact_slots"]["cluster_composition"]["value"] == "HAS_PROTOCOL_ANOMALY"


def test_ga_cluster_is_high_even_when_everything_around_is_background(tmp_path) -> None:
    v, _ = _v(tmp_path, [tls("o1", T0), dns("d1", "2022-01-29T10:01:00Z", "a.oath.cloud", sig=DNS_GA)])
    assert v["label"] == "NEEDS_EVIDENCE" and v["ne_reason"]["attention"] == "HIGH"


def test_routine_only_when_own_cluster_is_clean_and_blockers_are_background(tmp_path) -> None:
    """Cụm sạch bên trong (mọi DNS / APT giải thích) nhưng IP liên quan còn alert nền (DNS quanh cụm, miền chưa duyệt): vẫn NEEDS_EVIDENCE ở v1,
    nhưng chỉ cần xem theo lô (ROUTINE). Chỉ đổi alert quanh cụm sang loại lạ là lên HIGH."""
    around_bg = dns("n1", "2022-01-29T11:00:00Z", "a.evil.example")
    v, _ = _v(tmp_path, GOOD_OWN, other=[around_bg])
    assert v["label"] == "NEEDS_EVIDENCE" and v["ne_reason"]["attention"] == "ROUTINE"
    v2, _ = _v(tmp_path / "x", GOOD_OWN, other=[make_alert("w1", "2022-01-29T11:00:00Z", "31101", host="HOST_W", src_ip=A)])
    assert v2["ne_reason"]["attention"] == "HIGH"


ROUTINE_BASE = {
    "cluster_composition": "BACKGROUND_CANDIDATE", "cluster_unexplained_alerts": "NONE", "related_ip_activity": "FOUND",
    "dns_in_cluster_explained": "ALL_APPROVED", "apt_in_cluster_explained": "NONE_IN_CLUSTER", "blockers_summary": "BACKGROUND_ONLY",
}


@pytest.mark.parametrize(
    ("slot", "value"),
    [
        ("cluster_composition", "HAS_GA"), ("cluster_composition", "HAS_PROTOCOL_ANOMALY"), ("cluster_composition", "HAS_SCAN"),
        ("cluster_composition", "OTHER"), ("cluster_composition", "UNRESOLVED"),
        ("cluster_unexplained_alerts", "FOUND"), ("cluster_unexplained_alerts", "UNRESOLVED"),
        ("dns_in_cluster_explained", "NOT_ALL_APPROVED"), ("dns_in_cluster_explained", "UNRESOLVED"),
        ("apt_in_cluster_explained", "NOT_ALL_APPROVED"), ("apt_in_cluster_explained", "UNRESOLVED"),
        ("blockers_summary", "OTHER_PRESENT"), ("blockers_summary", "UNRESOLVED"),
    ],
)
def test_attention_drops_to_routine_only_when_every_own_cluster_slot_is_clean(slot, value) -> None:
    """Từng slot "chính cụm" hỏng riêng một mình đã đủ giữ HIGH (Codex vòng 4: bỏ một kiểm tra trong `attention_of` không test nào bắt)."""
    from src.agents.triage.ne_reason import attention_of

    policy = load_policies()["suricata_mixed"]
    assert attention_of(policy, ROUTINE_BASE) == "ROUTINE"
    assert attention_of(policy, {**ROUTINE_BASE, slot: value}) == "HIGH"


def test_selector_never_overlaps_other_families() -> None:
    policies = load_policies()
    cases = {
        (TLS,): "tls_noise",
        (APT,): "infra_noise",
        (TLS, APT): "infra_noise",
        (DNS_CLOUD,): "suricata_mixed",
        (TLS, DNS_CLOUD, APT): "suricata_mixed",
        ("ET SCAN Possible Nmap User-Agent Observed",): "web_scan",
        (DNS_CLOUD, "ET SCAN Possible Nmap User-Agent Observed"): None,
    }
    for signatures, family in cases.items():
        chosen = select_family({"cluster_id": "x", "key": {"rule_id": "86601"}, "suricata_signatures": list(signatures)}, policies)
        assert (chosen["family"] if chosen else None) == family, signatures
