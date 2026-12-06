"""PR-B1 (R40): template `related_alerts/blockers_breakdown`, slot `blockers_summary` và `ne_reason.attention`.

Chia NEEDS_EVIDENCE thành tầng HIGH (xem ngay) / ROUTINE (xem theo lô). Không đổi verdict, không đóng và không ẩn cụm nào.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pytest

import src.tools.related_alerts  # noqa: F401 — đăng ký template
from src.agents.triage.contracts import validate
from src.agents.triage.environment import build_environment
from src.agents.triage.facts import DETERMINISTIC_ONLY, EXTRACTORS
from src.agents.triage.graph import run_clusters_graph
from src.agents.triage.ne_reason import attention_of
from src.agents.triage.pipeline import run_clusters
from src.agents.triage.policy import load_policies
from src.tools.base import ToolContext, run
from src.tools.blockers import BACKGROUND, BACKGROUND_BLOCKER_SIGNATURES, OTHER, blocker_class
from tests.test_tools.fakes import InMemoryStore, make_alert
from tests.test_tools.test_privilege_v4 import FakeCmdb

pytestmark = pytest.mark.usefixtures("attested_sensor")  # coverage gate B: dòng đóng cần phê duyệt bao phủ

ROOT = Path(__file__).resolve().parents[2]
CID = "cl-shaw-950"
A, B, C = "NET_INT.1", "NET_INT.2", "NET_INT.9"
TLS = "SURICATA TLS invalid record/traffic"
DNS_CLOUD = "ET INFO Observed DNS Query to .cloud TLD"
DNS_GA = "ET INFO DNS Query for Suspicious .ga Domain"
APT = "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"
HTTP_ANOMALY = "SURICATA HTTP unable to match response to request"
EDGE_LO = make_alert("e0", "2022-01-28T06:00:00Z", "52507", host="HOST_X", src_ip=None)  # dữ liệu bắt đầu trước cửa sổ ±6 giờ
EDGE_HI = make_alert("e1", "2022-01-29T19:00:00Z", "52507", host="HOST_X", src_ip=None)
OWN = [make_alert("o1", "2022-01-29T10:00:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature=TLS)]


def _sig(doc: str, ts: str, sig: str | None, *, src: str = A, dst: str = C) -> dict[str, Any]:
    return make_alert(doc, ts, "86601", host="HOST_SENSOR", src_ip=src, dst_ip=dst, signature=sig)


def _rule(doc: str, ts: str, rule: str, host: str = "HOST_W") -> dict[str, Any]:
    return make_alert(doc, ts, rule, host=host, src_ip=A)


def _ctx(own: list[dict[str, Any]], other: list[dict[str, Any]]) -> ToolContext:
    cluster = {"cluster_id": CID, "scenario": "shaw", "split": "dev", "doc_ids": [a["doc_id"] for a in own]}
    return ToolContext(store=InMemoryStore([*own, *other], {CID: cluster}), scenario="shaw", split="dev")


PARAMS = {"from": "2022-01-29T10:00:00Z", "to": "2022-01-29T10:00:00Z", "margin": "6h", "cluster_id": CID}


def _breakdown(other: list[dict[str, Any]], own: list[dict[str, Any]] = OWN) -> dict[str, Any]:
    res = run("related_alerts", "blockers_breakdown", PARAMS, _ctx(own, [EDGE_LO, EDGE_HI, *other]))
    assert validate(res, "tool_result") == []
    return res


def _q1(other: list[dict[str, Any]], own: list[dict[str, Any]] = OWN) -> dict[str, Any]:
    return run("related_alerts", "suspicious_alerts_around_cluster", PARAMS, _ctx(own, [EDGE_LO, EDGE_HI, *other]))


# --- blocker_class: danh sách nền đã duyệt ---------------------------------------------------------------------------------------


def test_background_list_is_exactly_the_approved_signatures() -> None:
    assert BACKGROUND_BLOCKER_SIGNATURES == {
        "ET INFO Observed DNS Query to .cloud TLD", "ET INFO Observed DNS Query to .biz TLD", "ET DNS Query for .to TLD", APT,
    }


def test_suspicious_and_protocol_anomaly_signatures_are_deliberately_not_background() -> None:
    """`.ga` (tên chữ ký nói là đáng ngờ) và anomaly HTTP (D5: có thể là dấu vết tấn công web thật) phải là OTHER, tức tầng HIGH."""
    for sig in (DNS_GA, "ET INFO Suspicious Domain (*.ga) in TLS SNI", HTTP_ANOMALY, "SURICATA HTTP gzip decompression failed",
                "ET SCAN Possible Nmap User-Agent Observed", "SURICATA SMTP no server welcome message"):
        assert blocker_class("suricata_signature", sig) == OTHER, sig


def test_blocker_class_defaults_to_other_exact_match_only() -> None:
    assert blocker_class("suricata_signature", DNS_CLOUD) == BACKGROUND
    assert blocker_class("suricata_signature", DNS_CLOUD + " MALWARE") == OTHER  # chữ ký dài hơn không lọt
    assert blocker_class("suricata_signature", DNS_CLOUD + " ") == OTHER
    assert blocker_class("suricata_signature", "ET INFO Observed DNS Query to .xyz TLD") == OTHER  # chữ ký mới ngoài dev
    assert blocker_class("rule.id", DNS_CLOUD) == OTHER  # đúng chuỗi nhưng sai field
    assert blocker_class("rule.id", "5715") == OTHER and blocker_class("rule.id", "31101") == OTHER
    assert blocker_class("dns_query", DNS_CLOUD) == OTHER


# --- template ---------------------------------------------------------------------------------------------------------------------


def test_groups_blockers_by_signature_or_rule_one_record_per_kind() -> None:
    other = [
        _sig("d1", "2022-01-29T11:00:00Z", DNS_CLOUD), _sig("d2", "2022-01-29T11:05:00Z", DNS_CLOUD), _sig("d3", "2022-01-29T11:10:00Z", DNS_CLOUD),
        _rule("w1", "2022-01-29T10:30:00Z", "31101", "HOST_W1"), _rule("w2", "2022-01-29T10:40:00Z", "31101", "HOST_W2"),
        _rule("s1", "2022-01-29T12:00:00Z", "5715"),
    ]
    res = _breakdown(other)
    assert res["status"] == "FOUND" and res["total_hits"] == 6
    got = [(r["field"], r["value"], r["doc_id"]) for r in res["records"]]
    assert got == [("rule.id", "31101", "w1"), ("rule.id", "5715", "s1"), ("suricata_signature", DNS_CLOUD, "d1")]  # alert đầu tiên mỗi loại
    assert all(r["untrusted"] is False for r in res["records"])


def test_same_blocker_set_as_q1() -> None:
    """q8 phải nói về CÙNG tập alert chặn với q1 (tổng số alert và host_alert_count_in_window bằng nhau)."""
    other = [_sig("d1", "2022-01-29T11:00:00Z", DNS_CLOUD), _rule("w1", "2022-01-29T10:30:00Z", "31101"),
             _sig("t1", "2022-01-29T12:00:00Z", TLS)]  # nhiễu TLS: không chặn
    q1, q8 = _q1(other), _breakdown(other)
    assert (q8["total_hits"], q8["host_alert_count_in_window"]) == (q1["total_hits"], q1["host_alert_count_in_window"]) == (2, 3)


def test_known_noise_is_not_a_blocker() -> None:
    other = [_sig("t1", "2022-01-29T11:00:00Z", TLS), make_alert("c1", "2022-01-29T11:30:00Z", "52507", host="HOST_X", src_ip=A)]
    res = _breakdown(other)
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 2  # có quan sát (D2) nhưng không có alert chặn


def test_suricata_alert_without_signature_is_grouped_by_rule_and_is_other() -> None:
    res = _breakdown([_sig("n1", "2022-01-29T11:00:00Z", None)])
    assert [(r["field"], r["value"]) for r in res["records"]] == [("rule.id", "86601")]
    assert blocker_class("rule.id", "86601") == OTHER


def test_window_outside_data_and_incomplete_cluster_alert_are_errors_like_q1() -> None:
    res = run("related_alerts", "blockers_breakdown", PARAMS, _ctx(OWN, [_sig("d1", "2022-01-29T11:00:00Z", DNS_CLOUD)]))  # không có EDGE
    assert res["status"] == "ERROR" and "vượt" in res["error"]
    broken = [make_alert("o1", "2022-01-29T10:00:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=None, signature=TLS)]
    res = _breakdown([], broken)
    assert res["status"] == "ERROR" and "thiếu src_ip hoặc dst_ip" in res["error"]


def test_more_than_fifty_kinds_is_an_error_not_a_partial_list() -> None:
    other = [_sig(f"x{i}", f"2022-01-29T11:{i // 60:02d}:{i % 60:02d}Z", f"ET INFO Observed DNS Query to .t{i} TLD") for i in range(51)]
    res = _breakdown(other)
    assert res["status"] == "ERROR" and "quá 50" in res["error"]


def test_no_alert_around_at_all_has_zero_count_so_the_slot_is_unresolved() -> None:
    res = run("related_alerts", "blockers_breakdown", PARAMS, _ctx(OWN, [EDGE_LO, EDGE_HI]))
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 0  # Admissibility D2: UNRESOLVED


# --- bộ trích slot ----------------------------------------------------------------------------------------------------------------


def _entries(*pairs: tuple[str, str], status: str = "FOUND") -> list[dict[str, Any]]:
    return [{"status": status, "evidence_id": f"ev{i}", "value": v, "source": {"index": "alerts-dev-shaw", "doc_id": f"d{i}", "field": f}}
            for i, (f, v) in enumerate(pairs)]


def test_extractor_other_present_wins_and_cites_the_other_records() -> None:
    value, support = EXTRACTORS["blockers_summary"](_entries(("suricata_signature", DNS_CLOUD), ("rule.id", "31101")))
    assert value == "OTHER_PRESENT" and [e["value"] for e in support] == ["31101"]


def test_extractor_background_only_cites_every_record() -> None:
    value, support = EXTRACTORS["blockers_summary"](_entries(("suricata_signature", DNS_CLOUD), ("suricata_signature", APT)))
    assert value == "BACKGROUND_ONLY" and len(support) == 2


def test_extractor_unknown_signature_is_other_present_fail_safe() -> None:
    assert EXTRACTORS["blockers_summary"](_entries(("suricata_signature", "ET NEW 2030 Brand New Thing")))[0] == "OTHER_PRESENT"


def test_extractor_ignores_other_fields_and_non_found_entries_and_is_deterministic_only() -> None:
    assert EXTRACTORS["blockers_summary"](_entries(("user_agent", "x"))) is None
    assert EXTRACTORS["blockers_summary"](_entries(("rule.id", "31101"), status="NONE")) is None
    assert EXTRACTORS["blockers_summary"]([]) is None
    assert "blockers_summary" in DETERMINISTIC_ONLY  # LLM không được chọn giá trị của slot chia tầng


# --- attention_of -----------------------------------------------------------------------------------------------------------------


CLEAN_OWN = {"cluster_unexplained_alerts": "NONE", "cluster_signatures": "TLS_INVALID_ONLY"}  # chính cụm sạch (tls_noise)


def test_attention_defaults_to_high_and_is_routine_only_for_background_only() -> None:
    pol = load_policies()["tls_noise"]
    assert attention_of(pol, {**CLEAN_OWN, "blockers_summary": "BACKGROUND_ONLY"}) == "ROUTINE"
    assert attention_of(pol, {**CLEAN_OWN, "blockers_summary": "ALL_EXPLAINED"}) == "ROUTINE"
    for values in ({**CLEAN_OWN, "blockers_summary": "OTHER_PRESENT"}, {**CLEAN_OWN, "blockers_summary": "UNRESOLVED"}, CLEAN_OWN,
                   {**CLEAN_OWN, "blockers_summary": "GIA_TRI_LA"}, {"blockers_summary": "BACKGROUND_ONLY"}, {}):
        assert attention_of(pol, values) == "HIGH", values  # kể cả khi thiếu slot của chính cụm: không biết thì HIGH
    assert attention_of(load_policies()["web_scan"], {"blockers_summary": "BACKGROUND_ONLY"}) is None  # family không có slot: chưa phân tầng


def test_q8_only_ever_closes_through_the_all_explained_row_and_is_never_decisive() -> None:
    """B1 chỉ chia tầng. Từ B2, DUY NHẤT một dòng đóng của tls_noise nhắc blockers_summary và đòi ALL_EXPLAINED; infra_noise không dòng nào
    nhắc; không family nào đặt nó vào decisive_slots (cụm đóng ở dòng 2 không hỏi q8, nên decisive sẽ route nhầm sang needs_evidence)."""
    infra, tls = load_policies()["infra_noise"], load_policies()["tls_noise"]
    assert "blockers_summary" not in json.dumps(infra["entailment"])
    rows = [r for r in tls["entailment"] if "blockers_summary" in r.get("when", {})]
    assert len(rows) == 1 and rows[0]["when"]["blockers_summary"] == "ALL_EXPLAINED" and rows[0]["verdict"] == "BTP"
    assert all("blockers_summary" not in p["decisive_slots"] for p in (infra, tls))


# --- chạy thật: pipeline + Verifier + graph ----------------------------------------------------------------------------------------


def _env(tmp_path, other: list[dict[str, Any]], own: list[dict[str, Any]] = OWN):
    alerts = [*own, EDGE_LO, EDGE_HI, _sig("t1", "2022-01-29T12:00:00Z", TLS), *other]
    cluster = {
        "schema_version": "1", "cluster_id": CID, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": "86601", "host": "HOST_SENSOR", "src_ip": A}, "first_ts": own[0]["@timestamp"], "last_ts": own[-1]["@timestamp"],
        "alert_count": len(own), "doc_ids": [a["doc_id"] for a in own], "representative_doc_id": "o1", "suricata_signatures": [TLS], "suppression": None, "reopen": False,
    }
    norm = tmp_path / "norm"
    norm.mkdir(parents=True)
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    return build_environment(InMemoryStore(alerts, {CID: cluster}), cmdb=FakeCmdb(), norm_dir=norm)


def _verdict(tmp_path, other):
    out = run_clusters([CID], _env(tmp_path, other), config="D", run_id="run-b1-test")
    return out.verdicts[0], out


@pytest.mark.parametrize(
    ("blockers", "summary", "attention"),
    [
        ([_sig("d1", "2022-01-29T11:00:00Z", DNS_CLOUD), _sig("d2", "2022-01-29T11:05:00Z", APT)], "BACKGROUND_ONLY", "ROUTINE"),
        ([_rule("w1", "2022-01-29T11:00:00Z", "31101")], "OTHER_PRESENT", "HIGH"),
        ([_sig("d1", "2022-01-29T11:00:00Z", DNS_CLOUD), _rule("s1", "2022-01-29T11:05:00Z", "5715")], "OTHER_PRESENT", "HIGH"),
        ([_sig("g1", "2022-01-29T11:00:00Z", DNS_GA)], "OTHER_PRESENT", "HIGH"),
        ([_sig("h1", "2022-01-29T11:00:00Z", HTTP_ANOMALY)], "OTHER_PRESENT", "HIGH"),
        ([_sig("n1", "2022-01-29T11:00:00Z", "ET SCAN Possible Nmap User-Agent Observed")], "OTHER_PRESENT", "HIGH"),
    ],
    ids=["dns-and-apt-background", "web-error", "dns-plus-ssh-login", "dns-ga-suspicious", "http-anomaly", "nmap"],
)
def test_real_pipeline_tiers_needs_evidence_without_changing_the_verdict(tmp_path, blockers, summary, attention) -> None:
    v, out = _verdict(tmp_path, blockers)
    assert v["label"] == "NEEDS_EVIDENCE" and v["close_suggestion_allowed"] is False and v["matched_row"] == 4  # dòng otherwise (B2 chèn thêm một dòng đóng trước nó)
    assert out.traces[0].rounds == 2 and v["verifier"] == "pass"
    assert v["fact_slots"]["blockers_summary"]["value"] == summary
    assert v["ne_reason"] == {"code": "BLOCKING_EVIDENCE", "slots": ["related_ip_activity"], "rounds": 2, "attention": attention}
    cited = set(v["fact_slots"]["blockers_summary"]["evidence"])
    assert cited and cited <= {e["evidence_id"] for e in out.ledger if e["question_id"] == "tls_noise#q8"}  # trích dẫn bằng chứng của q8
    assert validate(v, "verdict") == []


def test_real_pipeline_no_blocker_still_closes_and_never_asks_q8(tmp_path) -> None:
    v, out = _verdict(tmp_path, [])
    assert v["label"] == "BTP" and v["close_suggestion_allowed"] is True and out.traces[0].rounds == 1
    assert "ne_reason" not in v and not any(e["question_id"] == "tls_noise#q8" for e in out.ledger)


def test_real_pipeline_q1_unresolved_means_q8_not_asked_and_attention_high(tmp_path) -> None:
    """Cửa sổ ±6 giờ vượt dữ liệu → q1 UNRESOLVED → không hỏi q8 → không biết loại → HIGH (mặc định an toàn)."""
    env = _env(tmp_path, [])
    cluster = dict(env.clusters[CID])
    cluster["first_ts"] = cluster["last_ts"] = "2022-01-28T07:00:00Z"  # lùi sát đầu dữ liệu
    env.clusters = {CID: cluster}
    v = run_clusters([CID], env, config="D", run_id="run-b1-test").verdicts[0]
    assert v["label"] == "NEEDS_EVIDENCE" and "blockers_summary" not in v["fact_slots"]
    # R43: q1 UNRESOLVED mở câu bước 2 q9 (chỉ đọc), nên là hai lượt; attention vẫn HIGH (q9 không bao giờ hạ tầng ưu tiên).
    assert v["ne_reason"]["code"] == "MISSING_EVIDENCE" and v["ne_reason"]["attention"] == "HIGH" and v["ne_reason"]["rounds"] == 2


def test_graph_matches_plain_pipeline_for_tiering(tmp_path) -> None:
    env = _env(tmp_path, [_sig("d1", "2022-01-29T11:00:00Z", DNS_CLOUD)])
    plain = run_clusters([CID], env, config="D", run_id="run-b1-test")
    graph = run_clusters_graph([CID], env, config="D", run_id="run-b1-test")
    strip = lambda v: {k: x for k, x in v.items() if k != "latency_ms"}  # noqa: E731
    assert [strip(v) for v in graph.verdicts] == [strip(v) for v in plain.verdicts]
    assert graph.verdicts[0]["ne_reason"]["attention"] == "ROUTINE"


def test_verdict_contract_attention_enum() -> None:
    doc = json.loads((ROOT / "contracts" / "examples" / "verdict.family.valid.json").read_text(encoding="utf-8"))
    ne = {**doc, "label": "NEEDS_EVIDENCE", "priority": None, "close_suggestion_allowed": False, "downgraded_from": None,
          "recommended_action": {"type": "escalate", "requires_approval": "tier2"}}
    reason = {"code": "BLOCKING_EVIDENCE", "slots": ["related_ip_activity"], "rounds": 2}
    assert validate({**ne, "ne_reason": reason}, "verdict") == []  # attention tuỳ chọn
    assert validate({**ne, "ne_reason": {**reason, "attention": "HIGH"}}, "verdict") == []
    assert validate({**ne, "ne_reason": {**reason, "attention": "ROUTINE"}}, "verdict") == []
    assert validate({**ne, "ne_reason": {**reason, "attention": "LOW"}}, "verdict") != []


# --- sửa sau Codex review PR-B1 ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("policy", "slot", "bad"),
    [("tls_noise", "cluster_unexplained_alerts", "FOUND"), ("tls_noise", "cluster_unexplained_alerts", "UNRESOLVED"),
     ("tls_noise", "cluster_signatures", "OTHER"), ("tls_noise", "cluster_signatures", "UNRESOLVED"),
     ("infra_noise", "cluster_unverified_noise", "FOUND"), ("infra_noise", "cluster_unverified_noise", "UNRESOLVED"),
     ("infra_noise", "cluster_unexplained_alerts", "FOUND")],
)
def test_attention_is_high_when_the_cluster_itself_is_not_clean_even_if_blockers_are_background(policy, slot, bad) -> None:
    clean = {"cluster_unexplained_alerts": "NONE", "cluster_signatures": "TLS_INVALID_ONLY", "cluster_unverified_noise": "NONE",
             "blockers_summary": "BACKGROUND_ONLY"}
    pol = load_policies()[policy]
    assert attention_of(pol, clean) == "ROUTINE"  # tiền đề: cụm sạch + nền thì ROUTINE
    assert attention_of(pol, {**clean, slot: bad}) == "HIGH"


def test_real_pipeline_cluster_with_an_unsigned_alert_is_high_even_when_outside_blockers_are_background(tmp_path) -> None:
    """Cụm có alert thiếu chữ ký (q3 FOUND, q4 lỗi) nhưng bên ngoài chỉ có DNS nền: q8 loại alert của cụm nên chỉ thấy nền; vẫn phải HIGH."""
    own = [*OWN, make_alert("o2", "2022-01-29T10:01:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature=None)]
    v, _ = _verdict_own(tmp_path, [_sig("d1", "2022-01-29T11:00:00Z", DNS_CLOUD)], own)
    assert v["label"] == "NEEDS_EVIDENCE" and v["fact_slots"]["blockers_summary"]["value"] == "BACKGROUND_ONLY"
    assert v["fact_slots"]["cluster_unexplained_alerts"]["value"] == "FOUND"
    assert v["ne_reason"]["attention"] == "HIGH"


def _verdict_own(tmp_path, other, own):
    out = run_clusters([CID], _env(tmp_path, other, own), config="D", run_id="run-b1-test")
    return out.verdicts[0], out


@pytest.mark.parametrize("config", ["D", "C"])
def test_verifier_fail_on_a_needs_evidence_verdict_raises_attention_back_to_high(tmp_path, monkeypatch, config) -> None:
    """Verdict đã là NEEDS_EVIDENCE thì Verifier fail không hạ nhãn (apply_verifier không đụng), nhưng bằng chứng phân tầng không kiểm được
    thì không được để cụm ở ROUTINE."""
    from src.agents.triage import pipeline
    from src.agents.triage.verifier import VerifierResult

    env = _env(tmp_path, [_sig("d1", "2022-01-29T11:00:00Z", DNS_CLOUD)])
    ok = run_clusters([CID], env, config=config, run_id="run-b1-test").verdicts[0]
    assert ok["ne_reason"]["attention"] == "ROUTINE"  # tiền đề
    monkeypatch.setattr(pipeline, "verify", lambda *a, **k: VerifierResult(status="fail", problems=["giả lập"]))
    v = run_clusters([CID], env, config=config, run_id="run-b1-test").verdicts[0]
    assert v["label"] == "NEEDS_EVIDENCE" and v["verifier"] == "fail"
    assert v["ne_reason"]["code"] == "BLOCKING_EVIDENCE" and v["ne_reason"]["attention"] == "HIGH"
