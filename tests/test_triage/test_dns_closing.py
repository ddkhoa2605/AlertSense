"""PR-B2 (R41): q8 giải thích alert DNS chặn, slot ALL_EXPLAINED và dòng đóng thứ hai của tls_noise v6.

Cụm chỉ được gợi ý đóng ở dòng này khi MỌI alert chặn quanh cụm là truy vấn DNS tới miền đã duyệt qua resolver đã duyệt, VÀ chính cụm sạch.
Không có miền nào được duyệt trong config thật (để trống), nên các test dựng cấu hình riêng bằng cách thay `approved_dns_domains`.
"""

from __future__ import annotations

import gzip
import json
from typing import Any

import pytest

import src.tools.related_alerts as related
from src.agents.triage.contracts import validate
from src.agents.triage.environment import build_environment
from src.agents.triage.facts import EXTRACTORS
from src.agents.triage.graph import run_clusters_graph
from src.agents.triage.pipeline import run_clusters
from src.agents.triage.policy import load_policies
from src.tools.base import ToolContext, run
from tests.test_tools.fakes import InMemoryStore, make_alert
from tests.test_tools.test_privilege_v4 import FakeCmdb

pytestmark = pytest.mark.usefixtures("attested_sensor")  # coverage gate B: dòng đóng cần phê duyệt bao phủ

CID = "cl-shaw-960"
A, B, RESOLVER, STRANGER = "NET_INT.1", "NET_INT.2", "NET_INT.9", "NET_INT.77"
TLS = "SURICATA TLS invalid record/traffic"
DNS_CLOUD = "ET INFO Observed DNS Query to .cloud TLD"
DNS_BIZ = "ET INFO Observed DNS Query to .biz TLD"
APT = "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"
DOMAINS = (("yahoo_test", ("oath.cloud",)), ("neu_test", ("neustar.biz",)))
OWN = [make_alert("o1", "2022-01-29T10:00:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature=TLS)]
EDGE_LO = make_alert("e0", "2022-01-28T06:00:00Z", "52507", host="HOST_X", src_ip=None)
EDGE_HI = make_alert("e1", "2022-01-29T19:00:00Z", "52507", host="HOST_X", src_ip=None)
PARAMS = {"from": "2022-01-29T10:00:00Z", "to": "2022-01-29T10:00:00Z", "margin": "6h", "cluster_id": CID}


class ResolverCmdb(FakeCmdb):
    """FakeCmdb + `is_approved_resolver` như SimulatedCMDB (#191): True cho RESOLVER, False cho B (một máy khác), None cho IP lạ."""

    def is_approved_resolver(self, scenario: str, ip: str) -> bool | None:
        if ip == "NET_BAD":
            raise ValueError("không phải IP token")  # IP công khai / nhiều host cùng IP: hàm thật ném ValueError (#191)
        return {RESOLVER: True, B: False}.get(ip)


def dns(doc: str, ts: str, name: str, *, sig: str = DNS_CLOUD, dst: str = RESOLVER, types: tuple[str, ...] = ("A",), queries: list[str] | None = None,
        first: str | None = None) -> dict[str, Any]:
    qs = queries if queries is not None else [name]
    return make_alert(doc, ts, "86601", host="HOST_SENSOR", src_ip=A, dst_ip=dst, signature=sig,
                      dns_query=first if first is not None else name, dns_queries=qs, dns_rrtypes=list(types) * len(qs) if len(types) == 1 else list(types))


@pytest.fixture(autouse=True)
def approved(monkeypatch):
    monkeypatch.setattr(related, "approved_dns_domains", lambda: DOMAINS)


def _ctx(other: list[dict[str, Any]], own: list[dict[str, Any]] = OWN, cmdb: Any = ResolverCmdb()) -> ToolContext:
    cluster = {"cluster_id": CID, "scenario": "shaw", "split": "dev", "doc_ids": [a["doc_id"] for a in own]}
    return ToolContext(store=InMemoryStore([*own, EDGE_LO, EDGE_HI, *other], {CID: cluster}), scenario="shaw", split="dev", cmdb=cmdb)


def _breakdown(other, **kw):
    res = run("related_alerts", "blockers_breakdown", PARAMS, _ctx(other, **kw))
    assert validate(res, "tool_result") == []
    return res


def _kinds(res):
    return [(r["field"], r["value"]) for r in res["records"]]


# --- template -----------------------------------------------------------------------------------------------------------------------


def test_explained_dns_blockers_become_dns_query_and_dst_ip_records_not_signature_records() -> None:
    res = _breakdown([dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud"), dns("d2", "2022-01-29T11:05:00Z", "b.oath.cloud")])
    assert _kinds(res) == [("dns_query", "a.oath.cloud"), ("dns_query", "b.oath.cloud"), ("dst_ip", RESOLVER)]
    assert [r["doc_id"] for r in res["records"]] == ["d1", "d2", "d1"] and res["total_hits"] == 3  # 2 alert, 3 record: nâng lên bằng số record (hợp đồng ToolResult)


def test_default_empty_config_keeps_the_b1_behaviour(monkeypatch) -> None:
    monkeypatch.setattr(related, "approved_dns_domains", lambda: ())
    res = _breakdown([dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud")])
    assert _kinds(res) == [("suricata_signature", DNS_CLOUD)]


@pytest.mark.parametrize("cmdb", [None, FakeCmdb(), object()], ids=["no-cmdb", "cmdb-without-method", "plain-object"])
def test_no_resolver_knowledge_means_nothing_is_explained(cmdb) -> None:
    res = _breakdown([dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud")], cmdb=cmdb)
    assert _kinds(res) == [("suricata_signature", DNS_CLOUD)]


def test_a_resolver_check_that_raises_is_treated_as_unknown() -> None:
    res = _breakdown([dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud", dst="NET_BAD")])
    assert res["status"] == "FOUND" and _kinds(res) == [("suricata_signature", DNS_CLOUD)]


def test_a_group_partly_explained_keeps_a_signature_record_for_the_unexplained_alert() -> None:
    res = _breakdown([dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud"), dns("d2", "2022-01-29T11:05:00Z", "x.evil.example")])
    kinds = _kinds(res)
    assert ("suricata_signature", DNS_CLOUD) in kinds and ("dns_query", "a.oath.cloud") in kinds
    sig = next(r for r in res["records"] if r["field"] == "suricata_signature")
    assert sig["doc_id"] == "d2"  # alert KHÔNG giải thích được, không phải alert đầu tiên của nhóm


def test_other_blockers_stay_as_signature_or_rule_records_next_to_the_explained_ones() -> None:
    res = _breakdown([dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud"), make_alert("w1", "2022-01-29T10:30:00Z", "31101", host="HOST_W", src_ip=A)])
    assert _kinds(res) == [("dns_query", "a.oath.cloud"), ("dst_ip", RESOLVER), ("rule.id", "31101")]


def test_q1_still_counts_explained_dns_as_blockers() -> None:
    """Không nới `is_known_noise`: alert DNS vẫn là alert chặn ở q1 (giải thích chỉ ở q8, có dấu vết trong ledger)."""
    other = [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud")]
    q1 = run("related_alerts", "suspicious_alerts_around_cluster", PARAMS, _ctx(other))
    assert q1["status"] == "FOUND" and [r["value"] for r in q1["records"]] == ["86601"]


# --- bộ trích -----------------------------------------------------------------------------------------------------------------------


def _entries(*pairs: tuple[str, str]) -> list[dict[str, Any]]:
    return [{"status": "FOUND", "evidence_id": f"ev{i}", "value": v, "source": {"index": "alerts-dev-shaw", "doc_id": f"d{i}", "field": f}}
            for i, (f, v) in enumerate(pairs)]


def test_extractor_all_explained_only_when_no_signature_or_rule_record_remains() -> None:
    ex = EXTRACTORS["blockers_summary"]
    assert ex(_entries(("dns_query", "a.oath.cloud"), ("dst_ip", RESOLVER)))[0] == "ALL_EXPLAINED"
    assert ex(_entries(("dns_query", "a.oath.cloud"), ("dst_ip", RESOLVER), ("suricata_signature", DNS_CLOUD)))[0] == "BACKGROUND_ONLY"
    assert ex(_entries(("dns_query", "a.oath.cloud"), ("dst_ip", RESOLVER), ("rule.id", "31101")))[0] == "OTHER_PRESENT"
    assert ex(_entries(("dns_query", "a.oath.cloud"), ("suricata_signature", "ET NEW 2030 Thing")))[0] == "OTHER_PRESENT"
    assert ex(_entries(("user_agent", "x"))) is None and ex([]) is None


# --- chạy thật: pipeline + Verifier ---------------------------------------------------------------------------------------------------


def _env(tmp_path, other, own=OWN, cmdb=None):
    alerts = [*own, EDGE_LO, EDGE_HI, make_alert("t1", "2022-01-29T12:00:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=STRANGER, signature=TLS), *other]
    cluster = {
        "schema_version": "1", "cluster_id": CID, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": "86601", "host": "HOST_SENSOR", "src_ip": A}, "first_ts": own[0]["@timestamp"], "last_ts": own[-1]["@timestamp"],
        "alert_count": len(own), "doc_ids": [a["doc_id"] for a in own], "representative_doc_id": "o1", "suricata_signatures": [TLS],
        "suppression": None, "reopen": False,
    }
    norm = tmp_path / "norm"
    norm.mkdir(parents=True)
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    return build_environment(InMemoryStore(alerts, {CID: cluster}), cmdb=cmdb or ResolverCmdb(), norm_dir=norm)


def _v(tmp_path, other, **kw):
    out = run_clusters([CID], _env(tmp_path, other, **kw), config="D", run_id="run-b2-test")
    return out.verdicts[0], out


def test_every_blocker_explained_closes_with_the_second_row_and_cited_evidence(tmp_path) -> None:
    v, out = _v(tmp_path, [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud"), dns("d2", "2022-01-29T11:05:00Z", "x.neustar.biz", sig=DNS_BIZ)])
    assert v["label"] == "BTP" and v["matched_row"] == 3 and v["close_suggestion_allowed"] is True and v["verifier"] == "pass"
    assert out.traces[0].rounds == 2 and "ne_reason" not in v
    assert v["fact_slots"]["related_ip_activity"]["value"] == "FOUND" and v["fact_slots"]["blockers_summary"]["value"] == "ALL_EXPLAINED"
    q8 = {e["evidence_id"]: e for e in out.ledger if e["question_id"] == "tls_noise#q8"}
    cited = v["fact_slots"]["blockers_summary"]["evidence"]
    assert cited and set(cited) <= set(q8) and {q8[c]["source"]["field"] for c in cited} <= {"dns_query", "dst_ip"}
    assert validate(v, "verdict") == []


@pytest.mark.parametrize(
    "blockers",
    [
        [dns("d1", "2022-01-29T11:00:00Z", "a.evil.example")],  # miền chưa duyệt
        [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud", dst=STRANGER)],  # resolver không biết: kiểu dnsteal
        [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud", dst=B)],  # đích là máy khác
        [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud", types=("TXT",))],
        [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud", queries=["a.oath.cloud", "data.evil.example"])],  # câu sau lạ
        [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud", queries=None, first="a.oath.cloud") | {"dns_queries": None}],  # dns_queries null, dns_query hợp lệ
        [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud", first="data.evil.to")],  # dns_query mâu thuẫn với dns_queries[0]
        [dns("d1", "2022-01-29T11:00:00Z", "evil-oath.cloud")],
        [dns("d1", "2022-01-29T11:00:00Z", "oath.cloud.evil.to")],
        [dns("d1", "2022-01-29T11:00:00Z", "a." + "b" * 40 + ".oath.cloud")],  # nhãn dài
        [dns("d1", "2022-01-29T11:00:00Z", "a.b.c.d.e.f.oath.cloud")],  # quá 5 nhãn
        [dns(f"d{i}", f"2022-01-29T11:{i:02d}:00Z", f"n{i}.oath.cloud") for i in range(7)],  # 7 tên phân biệt
        [dns(f"d{i}", f"2022-01-29T11:{i:02d}:00Z", "a.oath.cloud") for i in range(21)],  # 21 alert chặn
        [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud"), make_alert("w1", "2022-01-29T10:30:00Z", "31101", host="HOST_W", src_ip=A)],  # lẫn lỗi web
        [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud"), make_alert("s1", "2022-01-29T10:30:00Z", "5715", host="HOST_W", src_ip=A)],  # lẫn SSH
        [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud"), make_alert("p1", "2022-01-29T10:40:00Z", "86601", host="HOST_SENSOR", src_ip=A,
                                                                         dst_ip=STRANGER, signature=APT)],  # lẫn APT chưa allowlist (nền, không giải thích được)
        [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud"), dns("d2", "2022-01-29T11:05:00Z", "a.oath.cloud", sig="ET INFO DNS Query for Suspicious .ga Domain")],
    ],
    ids=["unapproved-domain", "unknown-resolver", "wrong-host", "txt", "second-query-evil", "queries-null", "dns-query-mismatch", "evil-suffix", "domain-in-middle", "long-label",
         "too-many-labels", "seven-names", "twenty-one-alerts", "plus-web-error", "plus-ssh-login", "plus-apt", "plus-ga"],
)
def test_counterexamples_never_close(tmp_path, blockers) -> None:
    v, _ = _v(tmp_path, blockers)
    assert v["label"] == "NEEDS_EVIDENCE" and v["close_suggestion_allowed"] is False and v["matched_row"] == 4, v["fact_slots"]["blockers_summary"]
    assert v["fact_slots"]["blockers_summary"]["value"] != "ALL_EXPLAINED"


def test_no_approved_domain_in_config_never_closes_even_with_an_approved_resolver(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(related, "approved_dns_domains", lambda: ())
    v, _ = _v(tmp_path, [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud")])
    assert v["label"] == "NEEDS_EVIDENCE" and v["fact_slots"]["blockers_summary"]["value"] == "BACKGROUND_ONLY"
    assert v["ne_reason"]["attention"] == "ROUTINE"


def test_a_cluster_that_is_not_clean_is_not_closed_even_if_every_blocker_is_explained(tmp_path) -> None:
    own = [*OWN, make_alert("o2", "2022-01-29T10:01:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature=None)]
    v, _ = _v(tmp_path, [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud")], own=own)
    assert v["label"] == "NEEDS_EVIDENCE" and v["close_suggestion_allowed"] is False
    assert v["fact_slots"]["cluster_unexplained_alerts"]["value"] == "FOUND" and v["ne_reason"]["attention"] == "HIGH"


def test_closing_row_without_blockers_still_uses_the_first_row_and_never_asks_q8(tmp_path) -> None:
    v, out = _v(tmp_path, [])
    assert v["label"] == "BTP" and v["matched_row"] == 2 and out.traces[0].rounds == 1
    assert not any(e["question_id"] == "tls_noise#q8" for e in out.ledger)


def test_verifier_fail_downgrades_the_second_row_closure_with_a_verifier_reason(tmp_path, monkeypatch) -> None:
    from src.agents.triage import pipeline
    from src.agents.triage.verifier import VerifierResult

    other = [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud")]
    assert _v(tmp_path, other)[0]["label"] == "BTP"  # tiền đề
    monkeypatch.setattr(pipeline, "verify", lambda *a, **k: VerifierResult(status="fail", problems=["giả lập"]))
    v, _ = _v(tmp_path / "x", other)
    assert v["label"] == "NEEDS_EVIDENCE" and v["downgraded_from"] == "BTP" and v["close_suggestion_allowed"] is False
    assert v["ne_reason"] == {"code": "VERIFIER_FAIL", "slots": [], "rounds": 2}


def test_graph_matches_plain_pipeline_for_the_second_row(tmp_path) -> None:
    env = _env(tmp_path, [dns("d1", "2022-01-29T11:00:00Z", "a.oath.cloud")])
    plain = run_clusters([CID], env, config="D", run_id="run-b2-test")
    graph = run_clusters_graph([CID], env, config="D", run_id="run-b2-test")
    strip = lambda v: {k: x for k, x in v.items() if k != "latency_ms"}  # noqa: E731
    assert [strip(v) for v in graph.verdicts] == [strip(v) for v in plain.verdicts] and graph.verdicts[0]["label"] == "BTP"


def test_infra_noise_gets_the_slot_value_but_no_closing_row() -> None:
    infra = load_policies()["infra_noise"]
    assert "ALL_EXPLAINED" in infra["fact_slots"]["blockers_summary"]["values"]
    assert not any("blockers_summary" in r.get("when", {}) for r in infra["entailment"])
