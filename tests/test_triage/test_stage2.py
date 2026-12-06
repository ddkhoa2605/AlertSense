"""PR-A (R36): vòng điều tra bước 2 (stage / ask_when), ngân sách dùng chung hai lượt, ne_reason và error_code.

Câu stage 2 hiện hành chỉ là q8 chia tầng của tls_noise / infra_noise (PR-B1, không dòng entailment nào dùng), nên các ca dưới đây dựng policy giả
từ `tls_noise` đã bỏ câu đó (thêm một câu stage 2 và một dòng đóng thứ hai) để kiểm cơ chế. Ghim số trên dev nằm ở test_policy_v2.py.
"""

from __future__ import annotations

import copy
import gzip
import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from src.agents.triage.budget import Budget
from src.agents.triage.contracts import check_policy, validate
from src.agents.triage.entailment import UNRESOLVED, Decision, evaluate
from src.agents.triage.environment import build_environment
from src.agents.triage.facts import fill_slots
from src.agents.triage.graph import run_clusters_graph
from src.agents.triage.investigate import EvidenceIds, Investigation, budget_allows, classify_error, investigate
from src.agents.triage.ne_reason import family_ne_reason, make_reason
from src.agents.triage.pipeline import follow_up_round, run_clusters
from src.agents.triage.planner import plan, plan_follow_up
from src.agents.triage.policy import load_policies
from tests.test_tools.fakes import InMemoryStore, make_alert
from tests.test_tools.test_privilege_v4 import FakeCmdb
from tests.test_triage.fakes import FakeToolbox, rec, tool_result

pytestmark = pytest.mark.usefixtures("attested_sensor")  # coverage gate B: dòng đóng cần phê duyệt bao phủ

ROOT = Path(__file__).resolve().parents[2]
RUN_ID = "run-stage2-test"
TLS = "SURICATA TLS invalid record/traffic"
A, B = "NET_INT.1", "NET_INT.2"


def _tls_without_stage2() -> dict[str, Any]:
    """`tls_noise` hiện hành bỏ câu stage 2 thật (q8 blockers_breakdown, PR-B1) và slot của nó, để test cơ chế dùng câu stage 2 giả riêng."""
    pol = copy.deepcopy(load_policies()["tls_noise"])
    pol["questions"] = [q for q in pol["questions"] if q.get("stage", 1) == 1]
    pol["fact_slots"].pop("blockers_summary", None)
    pol["fact_slots"].pop("observed_blockers", None)  # R43: slot của câu bước 2 q9 cũng bỏ theo
    pol["entailment"] = [r for r in pol["entailment"] if "blockers_summary" not in r.get("when", {})]  # dòng đóng thứ hai của B2
    return pol


def stage2_policy(ask_when: dict[str, list[str]] | None = None, *, closing_row: bool = True) -> dict[str, Any]:
    """`tls_noise` + một câu stage 2 (q8, đọc lại chữ ký của cụm) + dòng đóng thứ hai cần q8 = PRESENT."""
    pol = _tls_without_stage2()
    pol["fact_slots"]["stage2_probe"] = {
        "description": "Câu bước 2 giả: cụm có chữ ký nào không.", "values": ["PRESENT", "ABSENT"], "absence_values": ["ABSENT"],
    }
    pol["questions"].append({
        "id": "q8", "text": "Cụm có chữ ký Suricata nào không?", "required": False, "slot": "stage2_probe", "tool": "log_search",
        "query_template": "signatures_in_cluster", "params": {"cluster_id": "$cluster.cluster_id"},
        "value_map": {"FOUND": "PRESENT", "NONE": "ABSENT"}, "approved_for_rules": ["86601"], "provenance": "llm_draft",
        "approved_by": "khoa", "stage": 2, "ask_when": ask_when or {"related_ip_activity": ["FOUND"]},
    })
    if closing_row:
        rows = pol["entailment"]
        rows.insert(len(rows) - 1, {
            "when": {"related_ip_activity": "FOUND", "cluster_unexplained_alerts": "NONE", "cluster_signatures": "TLS_INVALID_ONLY",
                     "stage2_probe": "PRESENT", "source_peer_breadth": "NARROW"},
            "verdict": "BTP", "close_suggestion": True, "note": "dòng đóng thứ hai (test)",
        })
    return pol


# --- hợp đồng + check_policy ----------------------------------------------------------------------------------------------------


def test_stage2_policy_is_valid_by_schema_and_check_policy() -> None:
    pol = stage2_policy()
    assert validate(pol, "family_policy") == []
    assert check_policy(pol) == []


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (lambda p: p["questions"][-1].pop("ask_when"), "ask_when"),
        (lambda p: p["questions"][0].update(ask_when={"related_ip_activity": ["FOUND"]}), "ask_when"),
        (lambda p: p["questions"][-1].update(required=True), "required"),
        (lambda p: p["questions"][-1].update(stage=3), "stage"),
        (lambda p: p["questions"][-1].update(ask_when={}), "ask_when"),
        (lambda p: p["questions"][-1].update(ask_when={"related_ip_activity": []}), "ask_when"),
    ],
    ids=["stage2-without-ask_when", "stage1-with-ask_when", "stage2-required", "stage-3", "empty-ask_when", "empty-values"],
)
def test_schema_rejects_malformed_stage2_questions(mutate, expected) -> None:
    pol = stage2_policy()
    mutate(pol)
    assert validate(pol, "family_policy") != [], expected


@pytest.mark.parametrize(
    ("ask_when", "expected"),
    [
        ({"stage2_probe": ["PRESENT"]}, "slot do câu stage 1"),  # ask_when theo slot của chính câu stage 2
        ({"khong_co": ["FOUND"]}, "slot do câu stage 1"),
        ({"related_ip_activity": ["KHONG_CO"]}, "không thuộc values"),
    ],
)
def test_check_policy_rejects_bad_ask_when(ask_when, expected) -> None:
    errors = check_policy(stage2_policy(ask_when))
    assert any(expected in e for e in errors), errors


def test_check_policy_allows_unresolved_in_ask_when_but_entailment_does_not() -> None:
    pol = stage2_policy({"related_ip_activity": ["UNRESOLVED", "FOUND"]})
    assert check_policy(pol) == []
    pol["entailment"][0]["when"]["source_peer_breadth"] = "UNRESOLVED"
    assert any("không thuộc values" in e for e in check_policy(pol))  # UNRESOLVED chỉ hợp lệ trong ask_when


def test_every_current_policy_is_valid_and_the_only_stage2_questions_are_the_approved_q8() -> None:
    """Câu stage 2 hiện hành: chỉ `blockers_breakdown` của tls_noise và infra_noise (q8, PR-B1) và suricata_mixed (q4, R42), hỏi khi alert chặn = FOUND, để chia tầng ưu tiên."""
    for name, pol in load_policies().items():
        assert validate(pol, "family_policy") == [] and check_policy(pol) == [], name
        stage2 = [q for q in pol["questions"] if q.get("stage", 1) == 2]
        if name in ("tls_noise", "infra_noise", "suricata_mixed"):
            expected = ["q4"] if name == "suricata_mixed" else ["q8", "q9"]  # R42: suricata_mixed đánh số q1-q6; R43: q9 chỉ đọc cho tls_noise / infra_noise
            assert [q["id"] for q in stage2] == expected, name
            q = stage2[0]
            assert (q["slot"], q["query_template"], q["required"], q["ask_when"]) == (
                "blockers_summary", "blockers_breakdown", False, {"related_ip_activity": ["FOUND"]}), name
            if name != "suricata_mixed":
                q9 = stage2[1]
                assert (q9["slot"], q9["query_template"], q9["required"], q9["ask_when"]) == (
                    "observed_blockers", "blockers_in_observed_window", False, q9["ask_when"]), name
                assert q9["ask_when"]["related_ip_activity"] == ["UNRESOLVED"] and q9["ask_when"]["source_peer_breadth"] == ["NARROW", "UNRESOLVED"], name
        else:
            assert stage2 == [], name


# --- planner --------------------------------------------------------------------------------------------------------------------

CLUSTER = {
    "cluster_id": "cl-shaw-901", "scenario": "shaw", "split": "dev", "key": {"rule_id": "86601", "host": "HOST_SENSOR", "src_ip": A},
    "first_ts": "2022-01-29T10:00:00Z", "last_ts": "2022-01-29T10:00:00Z", "suricata_signatures": [TLS],
}
ALERT = {"doc_id": "o1"}


def test_plan_asks_only_stage1_and_follow_up_only_matching_stage2() -> None:
    pol = stage2_policy()
    assert "tls_noise#q8" not in [q.question_id for q in plan(CLUSTER, ALERT, pol)]
    assert [q.question_id for q in plan_follow_up(CLUSTER, ALERT, pol, {"related_ip_activity": "FOUND"})] == ["tls_noise#q8"]
    assert plan_follow_up(CLUSTER, ALERT, pol, {"related_ip_activity": "NONE"}) == []
    assert plan_follow_up(CLUSTER, ALERT, pol, {}) == []  # slot vắng mặt coi là UNRESOLVED, không khớp FOUND


def test_follow_up_matches_unresolved_and_requires_every_key() -> None:
    pol = stage2_policy({"related_ip_activity": ["UNRESOLVED"], "cluster_unexplained_alerts": ["NONE"]})
    both = {"related_ip_activity": UNRESOLVED, "cluster_unexplained_alerts": "NONE"}
    assert len(plan_follow_up(CLUSTER, ALERT, pol, both)) == 1
    assert plan_follow_up(CLUSTER, ALERT, pol, {**both, "cluster_unexplained_alerts": "FOUND"}) == []  # AND
    assert len(plan_follow_up(CLUSTER, ALERT, pol, {"cluster_unexplained_alerts": "NONE"})) == 1  # vắng = UNRESOLVED


def test_follow_up_respects_applies_to_rule_ids() -> None:
    pol = stage2_policy()
    pol["questions"][-1]["applies_to_rule_ids"] = ["86602"]
    assert plan_follow_up(CLUSTER, ALERT, pol, {"related_ip_activity": "FOUND"}) == []


# --- ngân sách dùng chung hai lượt ------------------------------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def _toolbox(*, q1: str = "FOUND") -> FakeToolbox:
    q1_records = [rec("rule.id", "31101", "susp")] if q1 == "FOUND" else []
    return FakeToolbox({
        ("related_alerts", "suspicious_alerts_around_cluster"): lambda p: tool_result(
            "related_alerts", "suspicious_alerts_around_cluster", p, q1, q1_records, count=5),
        ("related_alerts", "peer_breadth_by_source"): lambda p: tool_result(
            "related_alerts", "peer_breadth_by_source", p, "FOUND", [rec("dst_ip", "NET_B.1", "s1")], count=1),
        ("log_search", "alerts_without_signature_in_cluster"): lambda p: tool_result(
            "log_search", "alerts_without_signature_in_cluster", p, "NONE", count=1),
        ("log_search", "signatures_in_cluster"): lambda p: tool_result(
            "log_search", "signatures_in_cluster", p, "FOUND", [rec("suricata_signature", TLS, "s1")], count=1),
        ("related_alerts", "same_signature_pair_before"): lambda p: tool_result(
            "related_alerts", "same_signature_pair_before", p, "NONE", count=3),
    })


def _stage1(pol, toolbox, budget=Budget()):
    planned = plan(CLUSTER, ALERT, pol)
    inv = investigate(planned, toolbox, run_id=RUN_ID, cluster_id=CLUSTER["cluster_id"], ids=EvidenceIds(), budget=budget)
    fills = fill_slots(planned, inv.ledger, pol)
    return planned, inv, fills, evaluate(pol, "86601", {n: f.value for n, f in fills.items()})


def test_resume_continues_the_counters_instead_of_resetting_them() -> None:
    pol = stage2_policy()
    planned, inv, _, _ = _stage1(pol, _toolbox())
    assert (inv.asked, inv.calls) == (6, 6)  # q1 q2 q3 q4 q7 q10
    follow = plan_follow_up(CLUSTER, ALERT, pol, {"related_ip_activity": "FOUND"})
    again = investigate(follow, _toolbox(), run_id=RUN_ID, cluster_id=CLUSTER["cluster_id"], ids=EvidenceIds(100), resume=inv)
    assert (again.asked, again.calls) == (7, 7)
    assert len(again.ledger) == len(inv.ledger) + 1 and again.statuses["tls_noise#q8"] == "FOUND"
    assert (inv.asked, len(inv.ledger)) == (6, len(inv.ledger))  # lượt 1 không bị sửa tại chỗ


def test_second_round_over_budget_is_skipped_and_budget_allows_says_so_before_starting() -> None:
    pol = stage2_policy()
    _, inv, _, _ = _stage1(pol, _toolbox())
    follow = plan_follow_up(CLUSTER, ALERT, pol, {"related_ip_activity": "FOUND"})
    assert budget_allows(inv, Budget(), 1) and not budget_allows(inv, Budget(max_questions=6), 1)
    assert not budget_allows(inv, Budget(max_tool_calls=6), 1) and budget_allows(inv, Budget(max_tool_calls=7), 1)
    tight = investigate(follow, _toolbox(), run_id=RUN_ID, cluster_id=CLUSTER["cluster_id"], ids=EvidenceIds(100),
                        budget=Budget(max_questions=6), resume=inv)
    assert tight.statuses["tls_noise#q8"] == "SKIPPED_BUDGET"  # nếu cứ chạy thì bị bỏ, không gọi tool


def test_elapsed_time_carries_over_between_rounds() -> None:
    pol = stage2_policy()
    clock = Clock()
    planned = plan(CLUSTER, ALERT, pol)
    tb = _toolbox()

    class Slow:
        def run(self, tool, template, params):
            clock.now += 8.0
            return tb.run(tool, template, params)

    inv = investigate(planned[:2], Slow(), run_id=RUN_ID, cluster_id=CLUSTER["cluster_id"], ids=EvidenceIds(), clock=clock)
    assert inv.elapsed_s == pytest.approx(16.0)
    assert budget_allows(inv, Budget(max_seconds=20), 1)
    inv3 = investigate(planned[2:3], Slow(), run_id=RUN_ID, cluster_id=CLUSTER["cluster_id"], ids=EvidenceIds(50), clock=clock,
                       resume=inv)
    assert inv3.elapsed_s == pytest.approx(24.0) and not budget_allows(inv3, Budget(max_seconds=20), 1)


# --- follow_up_round --------------------------------------------------------------------------------------------------------------


def _env(toolbox, budget=Budget()):
    return SimpleNamespace(budget=budget, toolbox_for=lambda _c: toolbox)


def _round(pol, toolbox, budget=Budget()):
    planned, inv, fills, decision = _stage1(pol, toolbox, budget)
    more = follow_up_round(CLUSTER, ALERT, pol, _env(toolbox, budget), run_id=RUN_ID, ids=EvidenceIds(100), extractor=None,
                           planned=planned, investigation=inv, fills=fills, decision=decision)
    return (planned, inv, fills, decision), more


def test_follow_up_runs_once_when_stage1_is_needs_evidence_and_ask_when_matches() -> None:
    (planned, inv, _, before), more = _round(stage2_policy(), _toolbox())
    assert before.label == "NEEDS_EVIDENCE" and more.rounds == 2 and not more.budget_blocked
    assert more.decision.label == "BTP" and more.decision.close_suggestion_allowed  # dòng đóng thứ hai khớp
    assert more.fills["stage2_probe"].value == "PRESENT" and more.fills["related_ip_activity"].value == "FOUND"
    ids = [q.question_id for q in more.planned]
    assert ids == [*[q.question_id for q in planned], "tls_noise#q8"] and len(set(ids)) == len(ids)  # mỗi câu một lần


def test_no_second_round_when_stage1_already_concluded() -> None:
    (_, inv, _, before), more = _round(stage2_policy(), _toolbox(q1="NONE"))
    assert before.label == "BTP" and more.rounds == 1
    assert more.investigation is inv and "tls_noise#q8" not in more.investigation.statuses


def test_no_second_round_when_ask_when_does_not_match() -> None:
    (_, inv, _, before), more = _round(stage2_policy({"related_ip_activity": ["UNRESOLVED"]}), _toolbox())
    assert before.label == "NEEDS_EVIDENCE" and more.rounds == 1 and more.investigation is inv and not more.budget_blocked


def test_second_round_not_started_without_budget_and_no_skipped_budget_entry_is_written() -> None:
    (_, inv, _, before), more = _round(stage2_policy(), _toolbox(), Budget(max_questions=6))
    assert before.label == "NEEDS_EVIDENCE" and more.rounds == 1 and more.budget_blocked
    assert more.decision is before or more.decision.label == "NEEDS_EVIDENCE"
    assert not any(e["status"] == "SKIPPED_BUDGET" for e in more.investigation.ledger)  # chưa hỏi thì không ghi "bị bỏ"


def test_stage1_llm_extractor_is_not_called_again_in_round_two() -> None:
    calls: list[str] = []

    class Extractor:
        def extract(self, q, entries, slot, fallback):
            calls.append(q.question_id)
            return fallback(entries) if fallback else None

    pol = stage2_policy()
    planned, inv, fills, decision = _stage1(pol, _toolbox())
    follow_up_round(CLUSTER, ALERT, pol, _env(_toolbox()), run_id=RUN_ID, ids=EvidenceIds(100), extractor=Extractor(), planned=planned,
                    investigation=inv, fills=fills, decision=decision)
    assert calls == []  # q8 có value_map nên không qua LLM; các slot lượt 1 không được điền lại


# --- ne_reason ---------------------------------------------------------------------------------------------------------------------


def _decision(pol, slots):
    return evaluate(pol, "86601", slots)


def test_ne_reason_blocking_when_a_closing_condition_has_a_value_that_fails() -> None:
    pol = _tls_without_stage2()
    slots = {"related_ip_activity": "FOUND", "cluster_unexplained_alerts": "NONE", "cluster_signatures": "TLS_INVALID_ONLY"}
    reason = family_ne_reason(pol, "86601", _decision(pol, slots), slots, rounds=1)
    assert reason == {"code": "BLOCKING_EVIDENCE", "slots": ["related_ip_activity"], "rounds": 1}


def test_ne_reason_missing_when_every_unmet_condition_is_unresolved() -> None:
    pol = _tls_without_stage2()
    slots = {"related_ip_activity": UNRESOLVED, "cluster_unexplained_alerts": "NONE", "cluster_signatures": "TLS_INVALID_ONLY",
             "source_peer_breadth": "NARROW", "observation_coverage": "VERIFIED"}
    reason = family_ne_reason(pol, "86601", _decision(pol, slots), slots, rounds=1)
    assert reason == {"code": "MISSING_EVIDENCE", "slots": ["related_ip_activity"], "rounds": 1}


def test_ne_reason_a_found_blocker_wins_over_a_missing_slot() -> None:
    """Có bằng chứng chặn thật thì thêm tool để lấp slot khác không giúp kết luận: phải là BLOCKING."""
    pol = _tls_without_stage2()
    slots = {"related_ip_activity": "FOUND", "cluster_unexplained_alerts": UNRESOLVED, "cluster_signatures": "TLS_INVALID_ONLY"}
    reason = family_ne_reason(pol, "86601", _decision(pol, slots), slots)
    assert reason["code"] == "BLOCKING_EVIDENCE" and reason["slots"] == ["related_ip_activity"]


def test_ne_reason_explicit_needs_evidence_row_is_blocking_with_its_own_slots() -> None:
    pol = _tls_without_stage2()
    row_no, row = next((i, r) for i, r in enumerate(pol["entailment"], 1) if "when" in r and r["verdict"] == "NEEDS_EVIDENCE")
    reason = family_ne_reason(pol, "86601", Decision("NEEDS_EVIDENCE", None, row_no, False), {}, rounds=2)
    assert reason == {"code": "BLOCKING_EVIDENCE", "slots": sorted(k for k in row["when"] if k != "rule_id"), "rounds": 2}


def test_ne_reason_no_closing_row_for_a_policy_that_cannot_close() -> None:
    pol = load_policies()["privilege_escalation"]
    assert not any(r.get("close_suggestion") for r in pol["entailment"] if "when" in r)  # tiền đề: policy này không đóng cụm
    rule = pol["selectors"]["rule_ids"][0]
    reason = family_ne_reason(pol, rule, evaluate(pol, rule, {}), {})
    assert reason["code"] == "NO_CLOSING_ROW" and reason["slots"] == []


def test_make_reason_rejects_an_unknown_code() -> None:
    with pytest.raises(ValueError):
        make_reason("DOES_NOT_EXIST")


# --- error_code --------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("message", "code"),
    [
        ("cửa sổ [2022-01-29T04:00:00, 2022-01-29T16:00:00) vượt khoảng dữ liệu đã thu thập [..]: không kết luận được", "WINDOW_OUTSIDE_DATA"),
        ("cửa sổ bắt đầu 2022-01-28 trước dữ liệu đã thu thập (2022-01-28T06:00:00): không biết trước đó có gì", "WINDOW_OUTSIDE_DATA"),
        ("quá 50 chữ ký phân biệt, không trả một phần", "TOO_MANY_RESULTS"),
        ("3 / 4 alert của cụm thiếu src_ip hoặc dst_ip (ví dụ 1.2)", "MISSING_FIELD"),
        ("không có phiên PAM nào", "OTHER"),
        ("", "OTHER"),
        (None, "OTHER"),
    ],
)
def test_classify_error_returns_a_code_never_the_message(message, code) -> None:
    assert classify_error(message) == code


def test_error_entries_carry_error_code_and_other_statuses_do_not() -> None:
    pol = stage2_policy()
    planned = plan(CLUSTER, ALERT, pol)
    tb = _toolbox()
    tb.responses[("related_alerts", "suspicious_alerts_around_cluster")] = lambda p: tool_result(
        "related_alerts", "suspicious_alerts_around_cluster", p, "ERROR", count=None,
        error="cửa sổ vượt khoảng dữ liệu đã thu thập (id nội bộ doc-123)")
    inv = investigate(planned, tb, run_id=RUN_ID, cluster_id=CLUSTER["cluster_id"], ids=EvidenceIds())
    errors = [e for e in inv.ledger if e["status"] == "ERROR"]
    assert len(errors) == 1 and errors[0]["error_code"] == "WINDOW_OUTSIDE_DATA"
    assert "doc-123" not in json.dumps(errors[0])
    assert all("error_code" not in e for e in inv.ledger if e["status"] != "ERROR")
    assert all(validate(e, "evidence") == [] for e in inv.ledger)


# --- hợp đồng verdict / evidence / migration ----------------------------------------------------------------------------------------


def _ne_verdict() -> dict[str, Any]:
    doc = json.loads((ROOT / "contracts" / "examples" / "verdict.family.valid.json").read_text(encoding="utf-8"))
    return {**doc, "label": "NEEDS_EVIDENCE", "priority": None, "close_suggestion_allowed": False, "downgraded_from": None,
            "recommended_action": {"type": "escalate", "requires_approval": "tier2"}}


def test_verdict_contract_ne_reason_example_and_negative_cases() -> None:
    ne = _ne_verdict()
    assert validate(ne, "verdict") == []  # không có ne_reason: verdict cũ vẫn hợp lệ
    good = {**ne, "ne_reason": make_reason("BLOCKING_EVIDENCE", ["related_ip_activity"], 2)}
    assert validate(good, "verdict") == []
    assert validate({**ne, "ne_reason": None}, "verdict") == []
    assert validate({**good, "ne_reason": {**good["ne_reason"], "code": "KHONG_CO"}}, "verdict") != []
    assert validate({**good, "ne_reason": {**good["ne_reason"], "rounds": 3}}, "verdict") != []
    assert validate({**good, "ne_reason": {"code": "NO_TEMPLATE", "slots": []}}, "verdict") != []  # thiếu rounds
    assert validate({**good, "ne_reason": {**good["ne_reason"], "extra": 1}}, "verdict") != []
    resolved = {**json.loads((ROOT / "contracts" / "examples" / "verdict.family.valid.json").read_text(encoding="utf-8")),
                "ne_reason": make_reason("BLOCKING_EVIDENCE", [], 1)}
    if resolved["label"] != "NEEDS_EVIDENCE":
        assert validate(resolved, "verdict") != []  # ne_reason (object) chỉ đi cùng NEEDS_EVIDENCE


def test_evidence_contract_error_code_enum() -> None:
    doc = json.loads((ROOT / "contracts" / "examples" / "evidence.valid.json").read_text(encoding="utf-8"))
    entry = doc[0] if isinstance(doc, list) else doc
    errored = {**entry, "status": "ERROR", "source": None, "value": None, "untrusted": False}
    assert validate({**errored, "error_code": "WINDOW_OUTSIDE_DATA"}, "evidence") == []
    assert validate({**errored, "error_code": "BAT_KY"}, "evidence") != []
    assert validate(errored, "evidence") == []  # ledger cũ không có error_code vẫn hợp lệ


def test_postgres_migration_allows_exactly_the_verdict_contract_keys() -> None:
    """Ràng buộc ck_verdicts_payload_keys cấm khoá lạ: danh sách trong migration phải bằng khoá của verdict.json, không thì API không
    lưu được verdict (chỉ test này bắt được khi không có Postgres)."""
    sql = (ROOT / "db" / "migrations" / "0011_verdict_ne_reason.sql").read_text(encoding="utf-8")
    block = re.search(r"jsonb_keys_within\(payload, ARRAY\[(.*?)\]\)", sql, re.S).group(1)
    allowed = set(re.findall(r"'([a-z_]+)'", block))
    contract = json.loads((ROOT / "contracts" / "verdict.json").read_text(encoding="utf-8"))
    assert allowed == set(contract["properties"])
    assert "\r" not in sql


# --- chạy thật: pipeline + Verifier + graph ---------------------------------------------------------------------------------------


def _s(doc: str, ts: str, *, rule: str = "86601", sig: str | None = TLS, src: str = A, dst: str = B, host: str = "HOST_SENSOR"):
    return make_alert(doc, ts, rule, host=host, src_ip=src, dst_ip=dst, signature=sig)


def _env_real(tmp_path, *, with_suspicious: bool, policy: dict[str, Any], budget: Budget | None = None):
    own = [_s("o1", "2022-01-29T10:00:00Z")]
    around = [_s("t1", "2022-01-29T12:00:00Z"),  # nhiễu TLS cùng IP: cửa sổ có quan sát (D2), không đáng ngờ
              make_alert("e0", "2022-01-28T06:00:00Z", "52507", host="HOST_X", src_ip=None),
              make_alert("e1", "2022-01-29T19:00:00Z", "52507", host="HOST_X", src_ip=None)]
    if with_suspicious:  # alert 31101 của cùng nguồn ngay trong cửa sổ ±6 giờ: chặn dòng đóng của lượt 1 (q1 FOUND)
        around.append(make_alert("susp", "2022-01-29T11:00:00Z", "31101", host="HOST_W", src_ip=A))
    cluster = {
        "schema_version": "1", "cluster_id": "cl-shaw-902", "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": "86601", "host": "HOST_SENSOR", "src_ip": A}, "first_ts": own[0]["@timestamp"],
        "last_ts": own[-1]["@timestamp"], "alert_count": 1, "doc_ids": ["o1"], "representative_doc_id": "o1",
        "suricata_signatures": [TLS], "suppression": None, "reopen": False,
    }
    alerts = [*own, *around]
    norm = tmp_path / "norm"
    norm.mkdir(parents=True)
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    env = build_environment(InMemoryStore(alerts, {cluster["cluster_id"]: cluster}), cmdb=FakeCmdb(), norm_dir=norm)
    env.policies = {**env.policies, "tls_noise": policy}
    if budget is not None:
        env.budget = budget
    return env, cluster["cluster_id"]


def _strip(v: dict[str, Any]) -> dict[str, Any]:
    return {k: x for k, x in v.items() if k != "latency_ms"}


def test_real_pipeline_second_round_closes_with_cited_stage2_evidence(tmp_path) -> None:
    env, cid = _env_real(tmp_path, with_suspicious=True, policy=stage2_policy())
    out = run_clusters([cid], env, config="D", run_id=RUN_ID)
    v, trace = out.verdicts[0], out.traces[0]
    assert trace.rounds == 2 and v["label"] == "BTP" and v["matched_row"] == 3 and v["close_suggestion_allowed"] is True
    assert v["verifier"] == "pass" and "ne_reason" not in v  # verdict không phải NEEDS_EVIDENCE thì không có lý do NE
    assert v["fact_slots"]["related_ip_activity"]["value"] == "FOUND" and v["fact_slots"]["stage2_probe"]["value"] == "PRESENT"
    q8 = [e for e in out.ledger if e["question_id"] == "tls_noise#q8"]
    assert q8 and set(v["fact_slots"]["stage2_probe"]["evidence"]) <= {e["evidence_id"] for e in q8}  # trích dẫn bằng chứng lượt 2
    assert validate(v, "verdict") == []


def test_real_pipeline_stage1_close_never_asks_stage2(tmp_path) -> None:
    env, cid = _env_real(tmp_path, with_suspicious=False, policy=stage2_policy())
    out = run_clusters([cid], env, config="D", run_id=RUN_ID)
    assert out.traces[0].rounds == 1 and out.verdicts[0]["label"] == "BTP" and out.verdicts[0]["matched_row"] == 2
    assert not any(e["question_id"] == "tls_noise#q8" for e in out.ledger)


def test_real_pipeline_without_budget_keeps_needs_evidence_with_budget_reason_and_no_skipped_entry(tmp_path) -> None:
    env, cid = _env_real(tmp_path, with_suspicious=True, policy=stage2_policy(), budget=Budget(max_questions=6))
    out = run_clusters([cid], env, config="D", run_id=RUN_ID)
    v = out.verdicts[0]
    assert v["label"] == "NEEDS_EVIDENCE" and out.traces[0].rounds == 1
    assert v["ne_reason"] == {"code": "BUDGET_EXHAUSTED", "slots": [], "rounds": 1}
    assert not any(e["status"] == "SKIPPED_BUDGET" for e in out.ledger)


def test_real_pipeline_ask_when_mismatch_leaves_needs_evidence_and_names_the_slot_that_was_never_asked(tmp_path) -> None:
    """Câu stage 2 không được hỏi (ask_when không khớp), nên dòng đóng thứ hai chỉ còn thiếu slot đó: lý do là THIẾU bằng chứng."""
    env, cid = _env_real(tmp_path, with_suspicious=True, policy=stage2_policy({"related_ip_activity": ["UNRESOLVED"]}))
    v = run_clusters([cid], env, config="D", run_id=RUN_ID).verdicts[0]
    assert v["label"] == "NEEDS_EVIDENCE" and v["ne_reason"] == {"code": "MISSING_EVIDENCE", "slots": ["stage2_probe"], "rounds": 1}
    assert validate(v, "verdict") == []


def test_real_pipeline_policy_without_stage2_still_gives_a_blocking_reason(tmp_path) -> None:
    """Policy hiện hành (không câu stage 2): cụm bị q1 chặn ra NEEDS_EVIDENCE kèm ne_reason, một lượt."""
    env, cid = _env_real(tmp_path, with_suspicious=True, policy=_tls_without_stage2())
    out = run_clusters([cid], env, config="D", run_id=RUN_ID)
    assert out.traces[0].rounds == 1
    assert out.verdicts[0]["ne_reason"] == {"code": "BLOCKING_EVIDENCE", "slots": ["related_ip_activity"], "rounds": 1}  # không có blockers_summary: không có attention


@pytest.mark.parametrize("variant", ["second-round", "stage1-close", "no-budget"])
def test_graph_matches_plain_pipeline_including_the_second_round(tmp_path, variant) -> None:
    kwargs = {"second-round": {}, "stage1-close": {"with_suspicious": False}, "no-budget": {"budget": Budget(max_questions=5)}}[variant]
    env, cid = _env_real(tmp_path, **{"with_suspicious": True, "policy": stage2_policy(), **kwargs})
    plain = run_clusters([cid], env, config="D", run_id=RUN_ID)
    graph = run_clusters_graph([cid], env, config="D", run_id=RUN_ID)
    assert [_strip(v) for v in graph.verdicts] == [_strip(v) for v in plain.verdicts]
    assert [{k: x for k, x in e.items() if k != "retrieved_at"} for e in graph.ledger] == [
        {k: x for k, x in e.items() if k != "retrieved_at"} for e in plain.ledger]
    assert graph.traces[0].rounds == plain.traces[0].rounds


def test_verifier_fail_downgrade_records_a_verifier_fail_reason_with_the_round_count(tmp_path, monkeypatch) -> None:
    from src.agents.triage import pipeline
    from src.agents.triage.verifier import VerifierResult

    env, cid = _env_real(tmp_path, with_suspicious=True, policy=stage2_policy())
    monkeypatch.setattr(pipeline, "verify", lambda *a, **k: VerifierResult(status="fail", problems=["giả lập lỗi trích dẫn"]))
    v = run_clusters([cid], env, config="D", run_id=RUN_ID).verdicts[0]
    assert v["label"] == "NEEDS_EVIDENCE" and v["downgraded_from"] == "BTP"
    assert v["ne_reason"] == {"code": "VERIFIER_FAIL", "slots": [], "rounds": 2}  # số lượt thật, không phải mặc định 1


def test_no_template_and_out_of_scope_verdicts_carry_a_reason() -> None:
    from src.agents.triage.classifier import no_template_verdict

    v = no_template_verdict({"cluster_id": "cl-shaw-1", "key": {"rule_id": "99999"}, "scenario": "shaw", "split": "dev"}, run_id=RUN_ID)
    assert v["ne_reason"] == {"code": "NO_TEMPLATE", "slots": [], "rounds": 0}
    assert isinstance(Investigation().ledger, list)


# --- sửa sau Codex review (R36) ----------------------------------------------------------------------------------------------------


def test_check_policy_rejects_stage2_that_overwrites_a_stage1_slot() -> None:
    pol = stage2_policy({"related_ip_activity": ["FOUND"]})
    pol["questions"][-1]["slot"] = "related_ip_activity"  # cùng slot với q1 (stage 1)
    assert any("ghi đè slot của lượt 1" in e for e in check_policy(pol)), check_policy(pol)


def test_follow_up_round_refuses_a_slot_clash_at_runtime_even_if_check_policy_was_bypassed() -> None:
    pol = stage2_policy()
    planned, inv, fills, decision = _stage1(pol, _toolbox())
    pol["questions"][-1]["slot"] = "related_ip_activity"
    with pytest.raises(ValueError, match="ghi đè slot"):
        follow_up_round(CLUSTER, ALERT, pol, _env(_toolbox()), run_id=RUN_ID, ids=EvidenceIds(100), extractor=None, planned=planned,
                        investigation=inv, fills=fills, decision=decision)


def test_check_policy_rejects_ask_when_on_a_slot_no_stage1_question_feeds_for_the_rule() -> None:
    """Câu stage 2 áp cho rule 86602 mà slot trong ask_when chỉ do câu stage 1 áp cho 86601 điền: không bao giờ kích hoạt đúng."""
    pol = stage2_policy()
    pol["selectors"]["rule_ids"] = ["86602"]
    next(q for q in pol["questions"] if q["id"] == "q1")["applies_to_rule_ids"] = ["86601"]
    errors = check_policy(pol)
    assert any("rule 86602" in e and "related_ip_activity" in e for e in errors), errors


def test_check_policy_does_not_crash_on_an_undeclared_slot_referenced_by_ask_when() -> None:
    pol = stage2_policy({"related_ip_activity": ["FOUND"]})
    pol["questions"][0]["slot"] = "khong_khai_bao"
    pol["questions"][-1]["ask_when"] = {"khong_khai_bao": ["FOUND"]}
    errors = check_policy(pol)  # không ném KeyError
    assert any("khong_khai_bao" in e for e in errors)


def test_evidence_error_code_is_only_allowed_with_status_error() -> None:
    doc = json.loads((ROOT / "contracts" / "examples" / "evidence.valid.json").read_text(encoding="utf-8"))
    entry = doc[0] if isinstance(doc, list) else doc
    blank = {"source": None, "value": None, "untrusted": False}
    assert validate({**entry, **blank, "status": "NONE", "error_code": "MISSING_FIELD"}, "evidence") != []
    assert validate({**entry, **blank, "status": "TIMEOUT", "error_code": "OTHER"}, "evidence") != []
    assert validate({**entry, **blank, "status": "ERROR", "error_code": "OTHER"}, "evidence") == []
    assert validate({**entry, "error_code": "OTHER"}, "evidence") != []  # entry FOUND (hoặc bất kỳ không phải ERROR) mang error_code


def test_ne_reason_prefers_a_closing_row_that_missing_evidence_could_still_satisfy() -> None:
    """Dòng đóng A bị một giá trị sai chặn, nhưng dòng đóng B chỉ thiếu slot UNRESOLVED: lý do thật là THIẾU bằng chứng (đóng được qua B)."""
    pol = _tls_without_stage2()
    rows = pol["entailment"]
    rows.insert(len(rows) - 1, {"when": {"related_ip_activity": "FOUND", "source_peer_breadth": "NARROW"}, "verdict": "BTP",
                                "close_suggestion": True})
    slots = {"related_ip_activity": "FOUND", "cluster_unexplained_alerts": "NONE", "cluster_signatures": "TLS_INVALID_ONLY",
             "source_peer_breadth": UNRESOLVED}
    decision = evaluate(pol, "86601", slots)
    assert decision.label == "NEEDS_EVIDENCE" and "otherwise" in pol["entailment"][decision.matched_row - 1]
    assert family_ne_reason(pol, "86601", decision, slots) == {"code": "MISSING_EVIDENCE", "slots": ["source_peer_breadth"], "rounds": 1}
    # nếu slot đó đã có giá trị sai thì không còn đường nào: BLOCKING (dòng gần nhất)
    slots["source_peer_breadth"] = "BROAD"
    decision = evaluate(pol, "86601", slots)
    assert family_ne_reason(pol, "86601", decision, slots)["code"] == "BLOCKING_EVIDENCE"


def test_check_policy_scope_check_only_covers_rules_the_stage2_slot_applies_to() -> None:
    """Slot đầu vào và slot stage 2 đều chỉ áp cho 86601; selector có thêm 86602 và câu stage 2 không giới hạn rule. plan_follow_up chỉ
    chọn câu này cho 86601, nên không có lý do bắt phải có câu stage 1 cho 86602 (trước đây check_policy báo lỗi nhầm)."""
    pol = stage2_policy()
    pol["selectors"]["rule_ids"] = ["86602"]
    pol["fact_slots"]["related_ip_activity"]["rule_ids"] = ["86601"]
    pol["fact_slots"]["stage2_probe"]["rule_ids"] = ["86601"]
    assert not any("rule 86602" in e for e in check_policy(pol)), check_policy(pol)
    other = {**CLUSTER, "key": {**CLUSTER["key"], "rule_id": "86602"}}
    assert plan_follow_up(other, ALERT, pol, {"related_ip_activity": "FOUND"}) == []  # đúng như check_policy giả định
