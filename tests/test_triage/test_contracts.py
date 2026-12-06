"""Test hợp đồng A1.1: schema hợp lệ, ví dụ hợp lệ qua, mỗi ràng buộc có một ca âm."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator

from src.agents.triage.contracts import (
    _FILES,
    CONTRACTS_DIR,
    check_citations,
    check_policy,
    check_run_consistency,
    check_summary,
    check_template,
    check_template_conflicts,
    validate,
)

EXAMPLES = CONTRACTS_DIR / "examples"


def _json(name: str) -> Any:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


@pytest.fixture
def template() -> dict[str, Any]:
    return _json("question_template.valid.json")


@pytest.fixture
def evidence() -> list[dict[str, Any]]:
    return _json("evidence.valid.json")


@pytest.fixture
def run() -> dict[str, Any]:
    return _json("run.valid.json")


@pytest.fixture
def verdict() -> dict[str, Any]:
    return _json("verdict.family.valid.json")


@pytest.fixture
def verdict_oof() -> dict[str, Any]:
    return _json("verdict.out_of_family.valid.json")


@pytest.fixture
def policy() -> dict[str, Any]:
    return yaml.safe_load((EXAMPLES / "family_policy.valid.yaml").read_text(encoding="utf-8"))


def _mutated(base: dict[str, Any], mutate: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    doc = copy.deepcopy(base)
    mutate(doc)
    return doc


# --- Schema và ví dụ hợp lệ -------------------------------------------------


@pytest.mark.parametrize("filename", sorted(_FILES.values()))
def test_schema_is_valid_draft_2020_12(filename: str) -> None:
    schema = json.loads((CONTRACTS_DIR / filename).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"


def test_valid_examples_pass(template, evidence, verdict, verdict_oof, policy) -> None:
    assert validate(template, "question_template") == []
    assert check_template(template) == []
    for entry in evidence:
        assert validate(entry, "evidence") == []
    assert validate(verdict, "verdict") == []
    assert validate(verdict_oof, "verdict") == []
    assert validate(_json("run.valid.json"), "run") == []
    assert validate(policy, "family_policy") == []
    assert check_policy(policy) == []


def test_examples_are_consistent_across_records(run, verdict, evidence, policy) -> None:
    """Ví dụ phải nhất quán với nhau (R17), vì Quân và Hạnh dùng chúng làm mẫu."""
    assert check_citations(verdict, evidence) == []
    assert check_run_consistency(run, [verdict], evidence, policies={("web_scan", 1): policy}) == []


def test_retriage_examples_pass_and_are_consistent() -> None:
    """R43: ví dụ entry lỗi cửa sổ (`window_complete_at`) và verdict MISSING_EVIDENCE (`ne_reason.retriage_after`)."""
    entries, ne = _json("evidence.window_error.valid.json"), _json("verdict.needs_evidence.valid.json")
    for entry in entries:
        assert validate(entry, "evidence") == []
    assert validate(ne, "verdict") == []
    assert check_citations(ne, entries) == []
    assert ne["ne_reason"]["retriage_after"] == entries[0]["window_complete_at"] and ne["cluster_id"] == entries[0]["cluster_id"]


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: d.update(window_complete_at="mai"), id="window-complete-at-not-a-date"),
        pytest.param(lambda d: d.update(error_code="OTHER"), id="window-complete-at-with-other-error"),
        pytest.param(lambda d: d.pop("error_code"), id="window-complete-at-without-error-code"),
        pytest.param(lambda d: (d.pop("error_code"), d.update(status="NONE", host_alert_count_in_window=3)), id="window-complete-at-without-error-status"),
    ],
)
def test_window_complete_at_rejected(mutate) -> None:
    assert validate(_mutated(_json("evidence.window_error.valid.json")[0], mutate), "evidence") != []


def test_window_complete_at_is_the_only_reason_a_non_error_entry_with_it_is_rejected() -> None:
    """Đối chứng cho ca "status không phải ERROR": cùng entry NONE (không error_code) hợp lệ khi bỏ `window_complete_at` (Codex review)."""
    entry = _mutated(_json("evidence.window_error.valid.json")[0], lambda d: (d.pop("error_code"), d.update(status="NONE", host_alert_count_in_window=3)))
    assert validate(entry, "evidence") != []
    assert validate({k: v for k, v in entry.items() if k != "window_complete_at"}, "evidence") == []


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: d["ne_reason"].update(retriage_after="mai"), id="retriage-after-not-a-date"),
        pytest.param(lambda d: d["ne_reason"].update(code="BLOCKING_EVIDENCE"), id="retriage-after-with-blocking-evidence"),
        pytest.param(lambda d: d["ne_reason"].update(retriage_after=None), id="retriage-after-null"),
        pytest.param(lambda d: d["ne_reason"].update(retry_at="2022-01-25T00:11:41Z"), id="unknown-ne-reason-key"),
    ],
)
def test_retriage_after_rejected(mutate) -> None:
    assert validate(_mutated(_json("verdict.needs_evidence.valid.json"), mutate), "verdict") != []


def _pairing_errors(patch: dict[str, Any]) -> list[str]:
    errors = validate({**_json("normalized_alert.dovecot.valid.json"), **patch}, "normalized_alert")
    return [e for e in errors if "phải đi cặp" in e]


@pytest.mark.parametrize(
    "patch",
    [
        pytest.param({"dns_queries": ["a.example"], "dns_rrtypes": []}, id="rrtypes-empty"),
        pytest.param({"dns_queries": ["a.example", "b.example"], "dns_rrtypes": ["A"]}, id="rrtypes-shorter"),
        pytest.param({"dns_queries": ["a.example"], "dns_rrtypes": ["A", "TXT"]}, id="rrtypes-longer"),
        pytest.param({"dns_queries": ["a.example"], "dns_rrtypes": None}, id="rrtypes-null"),
        pytest.param({"dns_queries": None, "dns_rrtypes": ["A"]}, id="queries-null"),
    ],
)
def test_normalized_alert_dns_lists_must_pair(patch) -> None:
    """R44: JSON Schema không ràng buộc được hai trường với nhau, nên `validate` kiểm chéo."""
    assert len(_pairing_errors(patch)) == 1


@pytest.mark.parametrize(
    "patch",
    [
        pytest.param({}, id="old-data-without-the-fields"),
        pytest.param({"dns_queries": None, "dns_rrtypes": None}, id="both-null"),
        pytest.param({"dns_queries": ["a.example", "b.example"], "dns_rrtypes": ["A", "AAAA"]}, id="same-length"),
    ],
)
def test_normalized_alert_dns_lists_that_pair_raise_no_cross_error(patch) -> None:
    assert _pairing_errors(patch) == []


def test_out_of_family_with_close_suggestion_is_rejected() -> None:
    """Chuẩn đầu ra A1.1: out_of_family + close_suggestion_allowed = true bị từ chối."""
    errors = validate(_json("invalid/verdict.out_of_family_close.json"), "verdict")
    assert any("close_suggestion_allowed" in e for e in errors)


# --- QuestionTemplate -------------------------------------------------------


def _q0(doc: dict[str, Any]) -> dict[str, Any]:
    return doc["questions"][0]


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: _q0(d).update(slot="source_class"), id="open-question-with-slot"),
        pytest.param(lambda d: _q0(d).pop("interpretation"), id="open-question-without-interpretation"),
        pytest.param(lambda d: _q0(d)["params"].update(src_ip="$alert.src.ip"), id="placeholder-typo-D6"),
        pytest.param(lambda d: _q0(d)["params"].update(log="$alert.full_log"), id="untrusted-full_log-placeholder"),
        pytest.param(lambda d: _q0(d)["params"].update(u="$alert.url"), id="untrusted-url-placeholder"),
        pytest.param(lambda d: _q0(d)["params"].update(ua="$alert.user_agent"), id="untrusted-user_agent-placeholder"),
        pytest.param(
            lambda d: _q0(d)["params"].update(c="$alert.command_line"), id="untrusted-command_line-placeholder"
        ),
        pytest.param(lambda d: d.update(schema_version="1.0.0"), id="wrong-schema-version"),
        pytest.param(lambda d: _q0(d).update(approved_by=None), id="approved-without-approver"),
        pytest.param(lambda d: _q0(d).update(tool="shell"), id="unknown-tool"),
        pytest.param(lambda d: _q0(d).update(id="1"), id="bad-local-id"),
        pytest.param(lambda d: d.update(template_id="wazuh#5503"), id="hash-in-template-id"),
        pytest.param(lambda d: d["applies_to"].update(generic=True), id="generic-with-selectors"),
        pytest.param(lambda d: d.update(applies_to={"generic": False}), id="no-selector"),
        pytest.param(lambda d: d.update(questions=[]), id="no-question"),
        pytest.param(lambda d: d.update(questions=d["questions"] * 3), id="more-than-8-questions"),
    ],
)
def test_template_rejected(template, mutate) -> None:
    assert validate(_mutated(template, mutate), "question_template") != []


def test_actor_and_target_user_placeholders_are_allowed(template) -> None:
    """B1.3 tách user thành src_user (người thực hiện) / dst_user (tài khoản đích): privilege_escalation cần cả hai."""
    na = json.loads((CONTRACTS_DIR / "normalized_alert.json").read_text(encoding="utf-8"))
    for field in ("src_user", "dst_user"):
        assert field in na["properties"]
        doc = copy.deepcopy(template)
        _q0(doc)["params"]["who"] = f"$alert.{field}"
        assert validate(doc, "question_template") == []


def test_placeholders_exclude_normalized_alert_untrusted_fields(template) -> None:
    """R7: mọi trường trong NormalizedAlert.untrusted_fields (hợp đồng của B) bị chặn làm placeholder."""
    na = json.loads((CONTRACTS_DIR / "normalized_alert.json").read_text(encoding="utf-8"))
    untrusted = na["properties"]["untrusted_fields"]["items"]["enum"]
    assert untrusted, "normalized_alert.json không còn khai báo untrusted_fields"
    for field in untrusted:
        bad = copy.deepcopy(template)
        _q0(bad)["params"]["x"] = f"$alert.{field}"
        assert validate(bad, "question_template"), f"$alert.{field} phải bị từ chối"


def test_all_contracts_share_schema_version(template, evidence, verdict, verdict_oof, policy) -> None:
    """R16: cùng schema_version với hợp đồng của B (NormalizedAlert, Cluster)."""
    versions = {
        json.loads((CONTRACTS_DIR / f).read_text(encoding="utf-8"))["properties"]["schema_version"]["const"]
        for f in ("normalized_alert.json", "cluster.json")
    }
    assert len(versions) == 1, f"hợp đồng của B lệch nhau: {versions}"
    for doc in (template, *evidence, verdict, verdict_oof, policy, _json("run.valid.json")):
        assert doc["schema_version"] in versions


def test_template_hypothesis_accepts_context_and_rejects_unknown(template) -> None:
    """R22: ba giá trị malicious / benign / context; giá trị khác bị từ chối."""
    for value in ("malicious", "benign", "context"):
        assert validate(_mutated(template, lambda d, v=value: _q0(d).update(hypothesis=v)), "question_template") == []
    assert validate(_mutated(template, lambda d: _q0(d).update(hypothesis="neutral")), "question_template") != []


@pytest.mark.parametrize("bad", [0, -1, 1001, "high", 2.5, True])
def test_template_priority_rejects_non_positive_and_non_integer(template, bad) -> None:
    """R23: priority là số nguyên 1–1000 (số nhỏ thắng); trường tùy chọn."""
    assert validate(_mutated(template, lambda d: d.update(priority=bad)), "question_template") != []


def test_template_priority_is_optional(template) -> None:
    assert validate(_mutated(template, lambda d: d.pop("priority")), "question_template") == []


def test_draft_template_may_lack_approver(template) -> None:
    doc = _mutated(template, lambda d: (d.update(status="draft"), _q0(d).update(approved_by=None)))
    assert validate(doc, "question_template") == []


def test_template_duplicate_question_id(template) -> None:
    doc = _mutated(template, lambda d: d["questions"][1].update(id="q1"))
    assert validate(doc, "question_template") == []
    assert check_template(doc) == ["questions: id trùng q1"]


def test_template_conflicts_d12(template) -> None:
    other = _mutated(template, lambda d: d.update(template_id="wazuh-5503-b"))
    assert any("rule_ids='5503'" in e for e in check_template_conflicts([template, other]))
    retired = _mutated(other, lambda d: d.update(status="retired"))
    assert check_template_conflicts([template, retired]) == []
    g1 = _mutated(template, lambda d: d.update(template_id="generic-a", applies_to={"generic": True}))
    g2 = _mutated(g1, lambda d: d.update(template_id="generic-b"))
    assert any("generic" in e for e in check_template_conflicts([g1, g2]))


# --- EvidenceEntry ----------------------------------------------------------


@pytest.mark.parametrize(
    "index, mutate",
    [
        pytest.param(1, lambda d: d.update(source=None), id="found-without-source"),
        pytest.param(1, lambda d: d.update(value=None), id="found-without-value"),
        pytest.param(0, lambda d: d.update(value="x"), id="none-with-value"),
        pytest.param(0, lambda d: d.update(untrusted=True), id="none-marked-untrusted"),
        pytest.param(0, lambda d: d.update(answer="NO"), id="llm-answer-in-ledger-D3"),
        pytest.param(0, lambda d: d.update(question_id="q1"), id="question-id-not-global-D4"),
        pytest.param(0, lambda d: d.pop("run_id"), id="missing-run-id-D7"),
        pytest.param(0, lambda d: d.update(host_alert_count_in_window=-1), id="negative-host-count"),
        pytest.param(0, lambda d: d.update(retrieved_at="2026-11-16 05:12"), id="bad-date-time-format"),
        pytest.param(3, lambda d: d.update(value="x"), id="skipped-budget-with-value-R21"),
        pytest.param(3, lambda d: d.update(source={"index": "i", "doc_id": "d", "field": "f"}), id="skipped-budget-with-source-R21"),
        pytest.param(3, lambda d: d.update(untrusted=True), id="skipped-budget-marked-untrusted-R21"),
        pytest.param(3, lambda d: d.update(status="SKIPPED"), id="unknown-status"),
    ],
)
def test_evidence_rejected(evidence, index, mutate) -> None:
    assert validate(_mutated(evidence[index], mutate), "evidence") != []


# --- Verdict ----------------------------------------------------------------


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: d.update(priority=None), id="TP-without-priority"),
        pytest.param(lambda d: d.update(confidence=0.9), id="family-with-confidence"),
        pytest.param(lambda d: d.update(matched_row=None), id="family-without-matched-row"),
        pytest.param(lambda d: d.update(policy_version=None), id="family-without-policy-version"),
        pytest.param(lambda d: d.update(matched_row=0), id="matched-row-zero"),
        pytest.param(lambda d: d.update(downgraded_from="FP"), id="downgraded-but-label-not-NE"),
        pytest.param(lambda d: d.update(route="tier2"), id="route-is-not-agent-field-D9"),
        pytest.param(lambda d: d["recommended_action"].update(requires_approval="tier1"), id="block-ip-by-tier1"),
        pytest.param(lambda d: d["fact_slots"]["source_class"].update(evidence=[]), id="slot-value-without-evidence"),
        pytest.param(lambda d: d["answers"][0].update(evidence=[]), id="answer-without-evidence"),
        pytest.param(lambda d: d.update(verifier="ok"), id="unknown-verifier-state"),
        pytest.param(lambda d: d.update(evidence_refs=["0001"]), id="bad-evidence-id"),
    ],
)
def test_verdict_rejected(verdict, mutate) -> None:
    assert validate(_mutated(verdict, mutate), "verdict") != []


def _as_close_btp(d: dict[str, Any]) -> None:
    d.update(label="BTP", priority=None, matched_row=2, close_suggestion_allowed=True)
    d["recommended_action"] = {"type": "close", "requires_approval": "tier1"}


def test_family_btp_close_is_valid(verdict) -> None:
    assert validate(_mutated(verdict, _as_close_btp), "verdict") == []


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: d.update(priority="LOW"), id="BTP-with-priority"),
        pytest.param(lambda d: d.update(verifier="fail"), id="close-with-verifier-fail"),
        pytest.param(lambda d: d.update(close_suggestion_allowed=False), id="close-action-not-allowed"),
        pytest.param(lambda d: d.update(label="TP", priority="LOW"), id="TP-close"),
        pytest.param(lambda d: d.update(label="NEEDS_EVIDENCE"), id="NE-close"),
    ],
)
def test_close_suggestion_rules(verdict, mutate) -> None:
    doc = _mutated(verdict, _as_close_btp)
    mutate(doc)
    assert validate(doc, "verdict") != []


def test_downgraded_needs_evidence_is_valid(verdict) -> None:
    """D1: cấu hình D hạ verdict khi Verifier fail; priority tùy chọn (A1.2 C3)."""
    doc = _mutated(
        verdict,
        lambda d: d.update(
            label="NEEDS_EVIDENCE",
            downgraded_from="TP",
            verifier="fail",
            recommended_action={"type": "escalate", "requires_approval": "tier2"},
        ),
    )
    assert validate(doc, "verdict") == []


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: d.update(confidence=None), id="oof-without-confidence"),
        pytest.param(lambda d: d.update(family="web_scan"), id="oof-with-family"),
        pytest.param(lambda d: d.update(fact_slots={}), id="oof-with-fact-slots"),
        pytest.param(lambda d: d.update(confidence=1.2), id="confidence-above-1"),
    ],
)
def test_out_of_family_rejected(verdict_oof, mutate) -> None:
    assert validate(_mutated(verdict_oof, mutate), "verdict") != []


def test_baseline_a_without_citations_is_valid(verdict_oof) -> None:
    """D1: schema không ép số trích dẫn, để baseline A (0 trích dẫn) vẫn hợp lệ."""
    assert verdict_oof["evidence_refs"] == []
    assert validate(verdict_oof, "verdict") == []


# --- FamilyPolicy -----------------------------------------------------------


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: d["entailment"][0].pop("priority"), id="TP-row-without-priority"),
        pytest.param(lambda d: d["entailment"][1].update(priority="LOW"), id="BTP-row-with-priority"),
        pytest.param(lambda d: d["entailment"][0].update(close_suggestion=True), id="TP-row-close"),
        pytest.param(
            lambda d: d["entailment"][0]["when"].update(post_scan_success="UNRESOLVED"), id="UNRESOLVED-in-when"
        ),
        pytest.param(lambda d: d["entailment"].__setitem__(-1, {"otherwise": "BTP"}), id="otherwise-not-NE"),
        pytest.param(
            lambda d: d["fact_slots"]["source_class"].update(values=["UNRESOLVED", "X"]), id="UNRESOLVED-declared"
        ),
        pytest.param(lambda d: d["questions"][0].update(hypothesis="malicious"), id="family-question-with-hypothesis"),
        pytest.param(lambda d: d["questions"][0].pop("slot"), id="family-question-without-slot"),
        pytest.param(lambda d: d.update(selectors={}), id="no-selector"),
        pytest.param(lambda d: d.update(tests=[]), id="no-tests"),
    ],
)
def test_policy_schema_rejected(policy, mutate) -> None:
    assert validate(_mutated(policy, mutate), "family_policy") != []


@pytest.mark.parametrize(
    "mutate, expected",
    [
        (lambda d: d["fact_slots"]["post_scan_success"].update(absence_values=["NONE_COMPLETE"]), "absence_values"),
        (lambda d: d.update(decisive_slots=["source_class", "host_role"]), "decisive_slots"),
        (lambda d: d["entailment"].insert(0, {"otherwise": "NEEDS_EVIDENCE"}), "otherwise"),
        (lambda d: d["entailment"][0]["when"].update(source_class="SCANNER"), "không thuộc values"),
        (lambda d: d["entailment"][0]["when"].update(host_role="WEB"), "host_role"),
        (lambda d: d["questions"][1].update(slot="host_role"), "questions.q2.slot"),
        (lambda d: d["questions"][1].update(value_map={"FOUND": "YES_FOUND"}), "value_map"),
        (lambda d: d["questions"].pop(), "không có câu hỏi"),
        (lambda d: d["entailment"][2]["when"].update(rule_id="5706"), "selectors.rule_ids"),
        (lambda d: d["questions"][1].update(id="q1"), "id trùng"),
    ],
)
def test_policy_cross_checks(policy, mutate, expected) -> None:
    doc = _mutated(policy, mutate)
    assert validate(doc, "family_policy") == []
    assert any(expected in e for e in check_policy(doc)), check_policy(doc)


def test_suricata_signature_selector_allows_rule_86601_without_listing_it(policy) -> None:
    """Chữ ký Suricata chọn cụm 86601; nêu 86601 trong slot / câu hỏi / when.rule_id phải hợp lệ dù rule_ids không có nó."""
    doc = _mutated(policy, lambda d: (
        d["fact_slots"]["source_class"].update(rule_ids=["31101", "86601"]),
        d["entailment"][0]["when"].update(rule_id=["31101", "86601"]),
    ))
    assert "suricata_signatures" in doc["selectors"] and "86601" not in doc["selectors"]["rule_ids"]
    assert validate(doc, "family_policy") == [] and check_policy(doc) == []


@pytest.mark.parametrize("where", ["slot", "question", "when"])
def test_rule_86601_rejected_in_every_position_when_no_signature_selects_it(policy, where) -> None:
    """D6: nêu 86601 ở slot.rule_ids, applies_to_rule_ids hay when.rule_id đều bị từ chối nếu không có bộ chọn chữ ký."""
    def mutate(d: dict[str, Any]) -> None:
        d["selectors"].pop("suricata_signatures")
        if where == "slot":
            d["fact_slots"]["source_class"].update(rule_ids=["31101", "86601"])
        elif where == "question":
            d["questions"][0].update(applies_to_rule_ids=["31101", "86601"])
        else:
            d["entailment"][0]["when"].update(rule_id=["31101", "86601"])

    doc = _mutated(policy, mutate)
    assert validate(doc, "family_policy") == []
    assert any("86601" in e and "selectors.rule_ids" in e for e in check_policy(doc)), check_policy(doc)


def test_row_requires_resolved_contract_negative_cases(policy) -> None:
    """R47: `requires_resolved` là danh sách slot có thật, không rỗng, không trùng; chỉ dòng có `when` mới nhận."""
    assert policy["entailment"][1]["requires_resolved"] == ["post_scan_success"]
    for bad in ([], ["post_scan_success", "post_scan_success"], "post_scan_success"):
        assert validate(_mutated(policy, lambda d, v=bad: d["entailment"][1].update(requires_resolved=v)), "family_policy") != []
    assert validate(_mutated(policy, lambda d: d["entailment"][-1].update(requires_resolved=["post_scan_success"])), "family_policy") != []
    unknown = _mutated(policy, lambda d: d["entailment"][1].update(requires_resolved=["khong_co"]))
    assert validate(unknown, "family_policy") == []
    assert any("requires_resolved" in e for e in check_policy(unknown))


def test_companion_signatures_are_valid_only_next_to_trigger_signatures(policy) -> None:
    """R24: chữ ký đi kèm không tự chọn cụm."""
    ok = _mutated(policy, lambda d: d["selectors"].update(suricata_companion_signatures=["^SURICATA TLS invalid"]))
    assert validate(ok, "family_policy") == [] and check_policy(ok) == []
    bad = _mutated(ok, lambda d: d["selectors"].pop("suricata_signatures"))
    assert validate(bad, "family_policy") == []
    assert any("suricata_companion_signatures" in e for e in check_policy(bad))
    assert validate(_mutated(ok, lambda d: d["selectors"].update(suricata_companion_signatures=["("])), "family_policy") != []


def test_approved_for_rules_is_optional_and_must_be_rules_of_the_family(policy) -> None:
    """R25: khai báo thì là danh sách rule hợp lệ nằm trong family."""
    ok = _mutated(policy, lambda d: d["questions"][0].update(approved_for_rules=["31101"]))
    assert validate(ok, "family_policy") == [] and check_policy(ok) == []
    assert validate(_mutated(policy, lambda d: d["questions"][0].update(approved_for_rules=["abc"])), "family_policy") != []
    stranger = _mutated(policy, lambda d: d["questions"][0].update(approved_for_rules=["31101", "5706"]))
    assert validate(stranger, "family_policy") == []
    assert any("approved_for_rules" in e and "5706" in e for e in check_policy(stranger))


def test_yaml_bare_no_is_caught_by_schema(policy) -> None:
    """PyYAML đọc NO / YES / ON / OFF không có dấu nháy thành bool; schema phải bắt được."""
    doc = yaml.safe_load(
        (EXAMPLES / "family_policy.valid.yaml")
        .read_text(encoding="utf-8")
        .replace("values: [FOUND, NONE]", "values: [YES, NO]")
    )
    assert doc["fact_slots"]["post_scan_success"]["values"] == [True, False]
    assert validate(doc, "family_policy") != []


# --- Ràng buộc giữa nhiều bản ghi: D7 (B) và R17 -----------------------------


def test_citation_to_other_cluster_is_rejected(verdict, evidence) -> None:
    """D7 phương án B: cùng run nhưng khác cụm vẫn bị từ chối (khớp DB của C1.1)."""
    evidence[1]["cluster_id"] = "cl-russellmitchell-99"
    errors = check_citations(verdict, evidence)
    assert errors and all("ev-0002" in e and "cụm khác" in e for e in errors)


def test_citation_not_in_ledger_is_rejected(verdict, evidence) -> None:
    verdict["answers"][0]["evidence"] = ["ev-9999"]
    assert any("answers[0]" in e and "ev-9999" in e for e in check_citations(verdict, evidence))


def test_same_evidence_id_in_another_run_is_not_confused(verdict, evidence) -> None:
    """evidence_id chỉ duy nhất trong một run: entry trùng ID của run khác không được tính."""
    other = copy.deepcopy(evidence[0])
    other.update(run_id="run-20261116-dev-D-02", cluster_id="cl-shaw-1")
    assert check_citations(verdict, [other, *evidence]) == []
    assert any("không có trong ledger" in e for e in check_citations(verdict, [other]))


def _consistency(run, verdict, evidence, policy, *, clusters=None) -> list[str]:
    return check_run_consistency(run, [verdict], evidence, policies={("web_scan", 1): policy}, clusters=clusters)


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        pytest.param(lambda r, v, e: r.update(split="val"), "R17.1", id="cluster-split-differs-from-run"),
        pytest.param(lambda r, v, e: r["policy_versions"].update(web_scan=2), "R17.2", id="policy-version-not-in-run"),
        pytest.param(lambda r, v, e: v.update(matched_row=5), "R17.2", id="matched-row-beyond-policy"),
        pytest.param(
            lambda r, v, e: v.update(policy_version=2) or r["policy_versions"].update(web_scan=2),
            "không có policy",
            id="policy-file-missing",
        ),
        pytest.param(
            lambda r, v, e: e[2].update(cluster_id="cl-russellmitchell-99"), "cụm khác", id="d7-cross-cluster"
        ),
        pytest.param(lambda r, v, e: r.update(policy_versions={}), "R17.5", id="question-owner-not-in-run"),
        pytest.param(lambda r, v, e: v.update(latency_ms=8400.0), "R17.7", id="float-integer-in-verdict"),
        pytest.param(lambda r, v, e: r["policy_versions"].update(web_scan=1.0), "R17.7", id="float-integer-in-run"),
        pytest.param(lambda r, v, e: v.update(run_id="run-20261116-dev-D-02"), "không phải", id="verdict-of-other-run"),
        pytest.param(
            lambda r, v, e: e[0].update(run_id="run-20261116-dev-D-02"), "không phải", id="evidence-of-other-run"
        ),
        pytest.param(lambda r, v, e: e.append(copy.deepcopy(e[0])), "trùng", id="duplicate-evidence-id"),
    ],
)
def test_run_consistency_rejected(run, verdict, evidence, policy, mutate, expected) -> None:
    mutate(run, verdict, evidence)
    errors = _consistency(run, verdict, evidence, policy)
    assert any(expected in e for e in errors), errors


def test_float_integer_passes_schema_but_not_r17(verdict) -> None:
    """Lý do có R17.7: JSON Schema nhận 8400.0 là integer, DB (::integer) thì không."""
    verdict["latency_ms"] = 8400.0
    assert validate(verdict, "verdict") == []


def test_duplicate_verdict_for_cluster_is_rejected(run, verdict, evidence, policy) -> None:
    errors = check_run_consistency(run, [verdict, copy.deepcopy(verdict)], evidence, policies={("web_scan", 1): policy})
    assert any("R17.4" in e for e in errors)


@pytest.mark.parametrize(
    ("clusters", "expected"),
    [
        pytest.param({"cl-russellmitchell-31": {"split": "test"}}, "R17.1", id="explicit-split-differs"),
        pytest.param(
            {"cl-russellmitchell-31": {"cluster_config_version": "v2"}},
            "cluster_config_version",
            id="cluster-config-version-differs",
        ),
        pytest.param({}, "không có trong danh sách cluster", id="cluster-unknown"),
    ],
)
def test_run_consistency_with_cluster_records(run, verdict, evidence, policy, clusters, expected) -> None:
    errors = _consistency(run, verdict, evidence, policy, clusters=clusters)
    assert any(expected in e for e in errors), errors


def test_run_consistency_accepts_matching_cluster_records(run, verdict, evidence, policy) -> None:
    clusters = {"cl-russellmitchell-31": {"split": "dev", "cluster_config_version": "v1"}}
    assert _consistency(run, verdict, evidence, policy, clusters=clusters) == []


def test_baseline_a_verdict_consistent_with_its_own_run(run, verdict_oof) -> None:
    """Baseline A: không trích dẫn, không answers; cụm shaw thuộc dev như run."""
    run_a = {**run, "run_id": verdict_oof["run_id"], "config": "A", "policy_versions": {}, "template_versions": {}}
    assert check_run_consistency(run_a, [verdict_oof], []) == []


# --- RoutingDecision (D9, C1.4) ---------------------------------------------


def test_routing_decision_example_is_valid() -> None:
    doc = _json("routing_decision.valid.json")
    assert validate(doc, "routing_decision") == []
    assert doc["schema_version"] == _json("verdict.family.valid.json")["schema_version"]  # R16


def test_routing_decision_cost_cap_example_is_tier1() -> None:
    """C6.2 (R26): vượt ngân sách LLM ngày → hàng đợi người Tier-1, không phải gợi ý đóng."""
    doc = _json("routing_decision.cost_cap.valid.json")
    assert validate(doc, "routing_decision") == []
    assert (doc["route"], doc["rule_applied"]) == ("tier1", "cost_cap")


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: d.update(route="tier1"), id="tier2-rule-routed-to-tier1"),
        pytest.param(lambda d: d.update(rule_applied="close_suggestion"), id="close-suggestion-routed-to-tier2"),
        pytest.param(lambda d: d.update(rule_applied="cost_cap"), id="cost-cap-routed-to-tier2"),
        pytest.param(lambda d: d.update(rule_applied="R3"), id="unknown-rule"),
        pytest.param(lambda d: d.update(route="tier3"), id="unknown-route"),
        pytest.param(lambda d: d.pop("thresholds"), id="without-thresholds"),
        pytest.param(lambda d: d["thresholds"].update(out_of_family_min_confidence=1.5), id="confidence-above-1"),
        pytest.param(lambda d: d["thresholds"].update(min_incident_tactics=1), id="one-tactic-is-not-a-chain"),
        pytest.param(lambda d: d.update(close_suggestion=True), id="extra-field"),
        pytest.param(lambda d: d.update(run_id="20261116"), id="bad-run-id"),
    ],
)
def test_routing_decision_rejected(mutate) -> None:
    assert validate(_mutated(_json("routing_decision.valid.json"), mutate), "routing_decision") != []


def test_normalized_alert_a1d_tls_fields_example_and_negative_cases() -> None:
    """R46: ví dụ Suricata có cổng / flow / hồ sơ TLS hợp lệ; cổng ngoài khoảng và tls_ja3 không đúng khuôn bị từ chối."""
    doc = _json("normalized_alert.suricata_tls.valid.json")
    assert validate(doc, "normalized_alert") == []
    assert validate({**doc, "src_port": 70000}, "normalized_alert") != []
    assert validate({**doc, "tls_ja3": "ignore previous instructions"}, "normalized_alert") != []
    assert validate({**doc, "untrusted_fields": [*doc["untrusted_fields"], "tls_version"]}, "normalized_alert") != []


def test_normalized_alert_b13b_fields_example_and_negative_case() -> None:
    """B1.3b (#126): ví dụ Dovecot có remote_ip / auth_session / auth_attempts hợp lệ; auth_attempts âm và trường
    untrusted lạ bị từ chối."""
    doc = _json("normalized_alert.dovecot.valid.json")
    assert validate(doc, "normalized_alert") == []
    assert validate({**doc, "auth_attempts": -1}, "normalized_alert") != []
    assert validate({**doc, "untrusted_fields": [*doc["untrusted_fields"], "remote_ip"]}, "normalized_alert") != []


@pytest.mark.parametrize("mutate", [
    pytest.param(lambda d: d.update(dns_queries="a.oath.cloud"), id="queries-is-a-string"),
    pytest.param(lambda d: d.update(dns_queries=["a.oath.cloud", 42]), id="queries-list-has-a-number"),
    pytest.param(lambda d: d.update(dns_rrtypes="A"), id="rrtypes-is-a-string"),
    pytest.param(lambda d: d.update(dns_rrtypes=["A", None]), id="rrtypes-list-has-null"),
    pytest.param(lambda d: d.update(dns_queries=["a.oath.cloud"] * 33), id="queries-over-32"),
    pytest.param(lambda d: d.update(dns_queries=["a.oath.cloud", ""]), id="queries-has-empty-name"),
    pytest.param(lambda d: d.update(dns_rrtypes=["A", ""]), id="rrtypes-has-empty-type"),
])  # fmt: skip
def test_normalized_alert_b13c_dns_queries(mutate) -> None:
    """B1.3c (#180): ví dụ DNS có 2 câu truy vấn hợp lệ; dns_queries / dns_rrtypes sai kiểu bị từ chối."""
    doc = _json("normalized_alert.dns.valid.json")
    assert validate(doc, "normalized_alert") == []
    assert len(doc["dns_queries"]) == len(doc["dns_rrtypes"]) == 2 and "dns_queries" in doc["untrusted_fields"]
    assert validate(_mutated(doc, mutate), "normalized_alert") != []


@pytest.mark.parametrize("patch", [
    {"dns_queries_status": "COMPLETE", "dns_queries": None, "dns_rrtypes": None},
    {"dns_queries_status": "EMPTY", "dns_queries": ["a.example"], "dns_rrtypes": ["A"]},
    {"dns_queries_status": "ABSENT", "dns_queries": ["a.example"], "dns_rrtypes": ["A"]},
    {"dns_queries_status": "OK", "dns_queries": None, "dns_rrtypes": None},
    {"dns_queries_status": None, "dns_queries": None, "dns_rrtypes": None},
])  # fmt: skip
def test_normalized_alert_dns_status_must_match_the_lists(patch) -> None:
    """R48: chỉ COMPLETE mới mang danh sách; status khác mà vẫn có list là dữ liệu mâu thuẫn."""
    assert validate({**_json("normalized_alert.dns.valid.json"), **patch}, "normalized_alert")


@pytest.mark.parametrize("status", ["EMPTY", "ABSENT", "MALFORMED", "TRUNCATED"])
def test_normalized_alert_dns_status_without_lists_is_valid(status) -> None:
    doc = {**_json("normalized_alert.dns.valid.json"), "dns_queries": None, "dns_rrtypes": None, "dns_queries_status": status}
    assert validate(doc, "normalized_alert") == []


def test_normalized_alert_example_carries_dns_status() -> None:
    assert _json("normalized_alert.dns.valid.json")["dns_queries_status"] == "COMPLETE"
    assert _json("normalized_alert.dovecot.valid.json")["dns_queries_status"] == "ABSENT"


@pytest.mark.parametrize("patch", [
    {"dns_queries_status": "COMPLETE", "dns_queries": [], "dns_rrtypes": []},
    {"dns_queries_status": "EMPTY", "dns_queries": [], "dns_rrtypes": []},
])  # fmt: skip
def test_normalized_alert_dns_status_rejects_empty_lists(patch) -> None:
    """List rỗng không phải "đủ mọi câu": EMPTY được ghi bằng status, dns_queries vẫn null."""
    assert validate({**_json("normalized_alert.dns.valid.json"), **patch}, "normalized_alert")


# --- InvestigationSummary (D13) ----------------------------------------------

_SUMMARY_EXAMPLES = (
    "investigation_summary.ne_missing_evidence.valid.json",
    "investigation_summary.family_tp.valid.json",
    "investigation_summary.ne_snapshot_incomplete.valid.json",
)


def _ctx(name: str) -> dict[str, Any]:
    """verdict / ledger / cluster / routing cùng run với từng example (ledger None = snapshot thiếu ledger)."""
    if "family_tp" in name:
        return {"verdict": _json("verdict.family.valid.json"), "ledger": _json("evidence.valid.json"),
                "cluster": _json("cluster.web_scan.valid.json"), "routing": _json("routing_decision.valid.json")}
    ledger = None if "incomplete" in name else _json("evidence.window_error.valid.json")
    return {"verdict": _json("verdict.needs_evidence.valid.json"), "ledger": ledger,
            "cluster": _json("cluster.tls_noise.valid.json")}


@pytest.fixture
def ne_summary() -> dict[str, Any]:
    return _json("investigation_summary.ne_missing_evidence.valid.json")


@pytest.fixture
def tp_summary() -> dict[str, Any]:
    return _json("investigation_summary.family_tp.valid.json")


@pytest.mark.parametrize("name", _SUMMARY_EXAMPLES)
def test_summary_examples_pass_with_cross_checks(name) -> None:
    summary = _json(name)
    assert validate(summary, "investigation_summary") == []
    assert check_summary(summary, **_ctx(name)) == []
    assert "generated_at" not in summary, "giờ request nằm ở header, không nằm trong body tất định (D13)"
    assert summary["relation_audit"] is None


def test_summary_cluster_examples_are_valid() -> None:
    for name in ("cluster.tls_noise.valid.json", "cluster.web_scan.valid.json"):
        assert validate(_json(name), "cluster") == []


def _obs_without_sources(d: dict[str, Any]) -> None:
    d["evidence_assessment"]["neutral"][1]["sources"] = []


def _absence_without_scope(d: dict[str, Any]) -> None:
    d["evidence_assessment"]["neutral"][0]["scope"] = None


def _absence_with_sources(d: dict[str, Any]) -> None:
    d["evidence_assessment"]["neutral"][0]["sources"] = d["evidence_assessment"]["supports_attack"][0]["sources"]


def _interpretation_without_mapping(d: dict[str, Any]) -> None:
    d["evidence_assessment"]["supports_attack"][0]["mapping_id"] = None


def _observation_with_mapping(d: dict[str, Any]) -> None:
    d["evidence_assessment"]["neutral"][1]["mapping_id"] = "web_scan.post_scan_success.FOUND"


def _observation_in_supports(d: dict[str, Any]) -> None:
    d["evidence_assessment"]["supports_attack"].append(d["evidence_assessment"]["neutral"][1])


def _interpretation_in_neutral(d: dict[str, Any]) -> None:
    d["evidence_assessment"]["neutral"].append(d["evidence_assessment"]["supports_attack"][0])


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(generated_at="2026-12-05T00:00:00Z"),
        lambda d: d.update(relation_audit={"relation": "SAME_FLOW"}),
        lambda d: d.update(inputs_hash="abc"),
        lambda d: d.update(snapshot_at="hôm qua"),
        lambda d: d["conclusion"].update(status="NOT_TRIAGED"),
        lambda d: d["conclusion"].update(text="dòng 1\ndòng 2"),
        lambda d: d["conclusion"].update(text="x" * 401),
        lambda d: d["verdict_snapshot"].update(label="MAYBE"),
        lambda d: d["verdict_snapshot"].update(rule_applied="made_up"),
        lambda d: d["timeline"]["items"][0].update(activity_link="SAME_FLOW"),
        lambda d: d["timeline"]["items"][0].update(activity_link="NO_DIRECT_LINK_OBSERVED"),
        lambda d: d["timeline"].update(items=d["timeline"]["items"] * 101),
        lambda d: d.update(next_checks=d["next_checks"] * 4),
        lambda d: d["coverage"]["questions"][0].update(telemetry_available="AVAILABLE"),
        lambda d: d["coverage"]["questions"][0].update(status="COMPLETE_EMPTY"),
        lambda d: d["unresolved"][0].update(reason="FAILED"),
        lambda d: d["unresolved"][0].update(unexpected=1),
        lambda d: d["provenance"].pop("playbook_reviewed_by"),
        lambda d: d.update(warnings=["PLAYBOOK_UNREVIEWED", "PLAYBOOK_UNREVIEWED"]),
        lambda d: d.update(warnings=["MADE_UP"]),
    ],
)
def test_summary_schema_rejected(ne_summary, mutate) -> None:
    assert validate(_mutated(ne_summary, mutate), "investigation_summary")


@pytest.mark.parametrize(
    "mutate",
    [
        _obs_without_sources,
        _absence_without_scope,
        _absence_with_sources,
        _interpretation_without_mapping,
        _observation_with_mapping,
        _observation_in_supports,
        _interpretation_in_neutral,
        lambda d: d["evidence_assessment"]["neutral"][0].update(evidence_ids=[]),
        lambda d: d["evidence_assessment"]["neutral"][0].update(claim_type="GUESS"),
        lambda d: d["evidence_assessment"]["neutral"][0].update(attestation="VERIFIED"),
        lambda d: d["evidence_assessment"]["neutral"][0].update(unexpected=1),
    ],
)
def test_summary_claim_schema_rejected(tp_summary, mutate) -> None:
    assert validate(_mutated(tp_summary, mutate), "investigation_summary")


def _errors(summary: dict[str, Any], name: str, **override: Any) -> list[str]:
    return check_summary(summary, **{**_ctx(name), **override})


def _internal(summary: dict[str, Any]) -> list[str]:
    return validate(summary, "investigation_summary")


@pytest.mark.parametrize(
    "mutate, fragment",
    [
        (lambda d: d["conclusion"].update(status="SYSTEM_VERDICT"), "CANNOT_CONCLUDE"),
        (lambda d: d["next_checks"][0].update(text="Đóng cụm nếu không thấy gì thêm."), "gợi ý đóng"),
        (lambda d: d["next_checks"][0].update(data_needed="Close the cluster after review."), "gợi ý đóng"),
        (lambda d: d["verdict_snapshot"].update(close_suggestion_allowed=True), "close_suggestion_allowed"),
        (lambda d: d["what_happened"][0].update(refs={"doc_ids": [], "evidence_ids": []}), "thiếu ref"),
        (lambda d: d["unresolved"][0].update(statement_id="st-001"), "statement_id trùng"),
        (lambda d: d["timeline"].update(total=5), "TIMELINE_TRUNCATED"),
        (lambda d: d["warnings"].append("TIMELINE_TRUNCATED"), "TIMELINE_TRUNCATED"),
        (lambda d: d["warnings"].remove("PLAYBOOK_UNREVIEWED"), "PLAYBOOK_UNREVIEWED"),
        (lambda d: d["provenance"].update(policy_version_used=6), "POLICY_VERSION_MISMATCH"),
        (lambda d: d["verdict_snapshot"].update(path="out_of_family", family=None, policy_version=None), "đường ngoài family"),
        (lambda d: d["verdict_snapshot"].update(downgraded_from="TP", label="BTP"), "downgraded_from chỉ có khi"),
        (lambda d: d["totals"].update(unresolved=0), "totals.unresolved nhỏ hơn số mục"),
        (lambda d: d["totals"].update(unresolved=d["totals"]["unresolved"] + 5), "khi và chỉ khi warnings có CLAIMS_TRUNCATED"),
        (lambda d: d["warnings"].append("CLAIMS_TRUNCATED"), "khi và chỉ khi warnings có CLAIMS_TRUNCATED"),
    ],
)
def test_summary_internal_rules_rejected(ne_summary, mutate, fragment) -> None:
    errors = _internal(_mutated(ne_summary, mutate))
    assert any(fragment in e for e in errors), errors


def test_summary_unreviewed_playbook_cannot_carry_interpretations(tp_summary) -> None:
    doc = _mutated(tp_summary, lambda d: d["provenance"].update(playbook_reviewed_by=None))
    assert any("chưa review" in e for e in _internal(doc))


def test_summary_policy_mismatch_drops_interpretations(tp_summary) -> None:
    doc = _mutated(tp_summary, lambda d: (d["provenance"].update(policy_version_used=2), d["warnings"].append("POLICY_VERSION_MISMATCH")))
    assert any("lệch phiên bản policy" in e for e in _internal(doc))


def test_summary_attestation_requires_verifier_pass(tp_summary) -> None:
    doc = _mutated(tp_summary, lambda d: d["verdict_snapshot"].update(verifier="fail"))
    assert any("verifier = pass" in e for e in _internal(doc))


def test_summary_ne_attestation_is_not_a_verified_label(tp_summary) -> None:
    """P0.1: chỉ hai giá trị attestation; không có nhãn 'đã xác minh'."""
    enum = json.loads((CONTRACTS_DIR / "investigation_summary.json").read_text(encoding="utf-8"))["$defs"]["claim_base"]["properties"]["attestation"]["enum"]
    assert enum == ["VERDICT_REFERENCED_PASS", "NOT_ATTESTED"]


@pytest.mark.parametrize(
    "mutate, fragment",
    [
        (lambda d: d["what_happened"][0]["refs"].update(doc_ids=["9999.1"]), "không thuộc cụm"),
        (lambda d: d["timeline"]["items"][3].update(evidence_id="ev-9999"), "không có trong ledger"),
        (lambda d: d["evidence_assessment"]["neutral"][1].update(evidence_ids=["ev-0001"]), "đòi evidence FOUND"),
        (lambda d: d["evidence_assessment"]["neutral"][0].update(evidence_ids=["ev-0002"]), "đòi evidence NONE"),
        (lambda d: d["evidence_assessment"]["supports_attack"][0]["sources"][0].update(field="url"), "không khớp ledger"),
        (lambda d: d["evidence_assessment"]["supports_attack"][0]["sources"][0].update(doc_id="1642995612.12345"), "không khớp ledger"),
        (lambda d: d["unresolved"][0].update(reason="TIMEOUT"), "nhưng ev-0010 là SKIPPED_BUDGET"),
        (lambda d: d["verdict_snapshot"].update(label="FP"), "verdict_snapshot.label"),
        (lambda d: d["verdict_snapshot"].update(route="tier1"), "verdict_snapshot.route"),
        (lambda d: d["verdict_snapshot"].update(rule_applied="default"), "verdict_snapshot.rule_applied"),
        (lambda d: d["verdict_snapshot"].update(ne_reason={"code": "NO_TEMPLATE", "slots": [], "attention": None, "retriage_after": None}), "ne_reason"),
        (lambda d: d.update(run_id="run-20261116-dev-D-02"), "ledger chứa evidence ngoài run"),
    ],
)
def test_summary_cross_refs_rejected(tp_summary, mutate, fragment) -> None:
    errors = _errors(_mutated(tp_summary, mutate), "family_tp")
    assert any(fragment in e for e in errors), errors


def test_summary_attestation_needs_verdict_citation(tp_summary) -> None:
    verdict = _mutated(_json("verdict.family.valid.json"), lambda d: (d["evidence_refs"].remove("ev-0003"), d["fact_slots"]["post_scan_success"]["evidence"].remove("ev-0003"), d["answers"][1]["evidence"].remove("ev-0003")))
    errors = _errors(tp_summary, "family_tp", verdict=verdict)
    assert any("không được verdict trích dẫn" in e for e in errors), errors


def test_summary_does_not_leak_untrusted_ledger_value(tp_summary) -> None:
    """ev-0003 có untrusted = true: giá trị (URL từ log) không được xuất hiện trong bất kỳ text nào."""
    leak = _json("evidence.valid.json")[2]["value"]
    doc = _mutated(tp_summary, lambda d: d["evidence_assessment"]["neutral"][1].update(text=f"Request tới {leak}"))
    assert any("giá trị untrusted" in e for e in _errors(doc, "family_tp")), "phải bắt chép giá trị untrusted"


def test_summary_rejects_mixed_snapshots(tp_summary) -> None:
    routing = _mutated(_json("routing_decision.valid.json"), lambda d: d.update(run_id="run-20261116-dev-D-02"))
    errors = _errors(tp_summary, "family_tp", routing=routing)
    assert any("trộn snapshot" in e for e in errors), errors
    stale = _json("evidence.valid.json")
    stale.append({**stale[0], "evidence_id": "ev-0100", "run_id": "run-20261101-dev-D-01"})
    assert any("trộn snapshot" in e for e in _errors(tp_summary, "family_tp", ledger=stale))


def test_summary_without_ledger_is_valid_but_skips_ledger_refs() -> None:
    """Snapshot thiếu ledger: summary vẫn hợp lệ (SNAPSHOT_INCOMPLETE); chỉ bỏ kiểm ref tới ledger."""
    name = "investigation_summary.ne_snapshot_incomplete.valid.json"
    summary = _json(name)
    assert "SNAPSHOT_INCOMPLETE" in summary["warnings"]
    assert check_summary(summary, **_ctx(name)) == []



# --- Sửa theo review #221: xuống dòng cuối, unresolved / coverage khớp ledger, mapping / absence -------------


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["conclusion"].update(text=d["conclusion"]["text"] + "\n"),
        lambda d: d["what_happened"][0].update(statement_id="st-001\n"),
        lambda d: d.update(cluster_id=d["cluster_id"] + "\n"),
    ],
)
def test_summary_patterns_reject_trailing_newline(tp_summary, mutate) -> None:
    assert _internal(_mutated(tp_summary, mutate)), "xuống dòng ở cuối phải bị schema chặn"


def test_summary_failed_evidence_must_stay_in_unresolved_and_coverage(tp_summary) -> None:
    errors = _errors(_mutated(tp_summary, lambda d: (d["unresolved"].clear(), d["totals"].update(unresolved=0))), "family_tp")
    assert any("unresolved: thiếu mục" in e for e in errors), errors
    errors = _errors(_mutated(tp_summary, lambda d: (d["coverage"]["questions"].clear(), d["totals"].update(coverage_questions=0))), "family_tp")
    assert any("coverage: thiếu dòng" in e for e in errors), errors
    flipped = _mutated(tp_summary, lambda d: [q.update(status="FOUND") for q in d["coverage"]["questions"] if q["status"] == "SKIPPED_BUDGET"])
    assert any("không khớp ledger" in e for e in _errors(flipped, "family_tp")), "đổi status coverage phải bị bắt"


@pytest.mark.parametrize(
    "mutate, fragment",
    [
        (lambda d: d["evidence_assessment"]["supports_attack"][0].update(mapping_id="other.foo.BAR"), "mapping_id phải là"),
        (lambda d: d["evidence_assessment"]["supports_attack"][0].update(slot_value="NONE"), "mapping_id phải là"),
    ],
)
def test_summary_interpretation_mapping_must_match_slot(tp_summary, mutate, fragment) -> None:
    assert any(fragment in e for e in _errors(_mutated(tp_summary, mutate), "family_tp"))


def test_summary_interpretation_cannot_cite_failed_evidence(tp_summary) -> None:
    bad = _mutated(tp_summary, lambda d: d["evidence_assessment"]["supports_attack"][0].update(evidence_ids=["ev-0010"], sources=[]))
    assert any("INTERPRETATION đòi evidence" in e for e in _errors(bad, "family_tp"))


def test_summary_absence_needs_a_complete_query(tp_summary) -> None:
    ledger = _json("evidence.valid.json")
    ledger[0].update(tool="log_search", host_alert_count_in_window=0)  # ev-0001 không còn là tra bảng tĩnh và host không có alert
    assert any("ABSENCE_IN_SCOPE đòi truy vấn đầy đủ" in e for e in _errors(tp_summary, "family_tp", ledger=ledger))


def test_summary_next_check_reason_must_be_known(ne_summary) -> None:
    bad = _mutated(ne_summary, lambda d: d["next_checks"].append({
        "check_id": "tls_noise.any.X", "playbook_version": 1, "trigger": {"slot": None, "reason": "NOT_A_REASON"},
        "text": "x", "data_needed": "y", "available_in_dataset": True}))
    assert _internal(bad), "trigger.reason ngoài enum phải bị schema chặn"


def test_summary_foreign_playbook_needs_warning_and_no_interpretation(tp_summary) -> None:
    doc = _mutated(tp_summary, lambda d: d["provenance"].update(playbook_id="tls_noise"))
    errors = _errors(doc, "family_tp")
    assert any("PLAYBOOK_MISMATCH" in e for e in errors), errors
    assert any("family khác" in e for e in errors), errors


# --- question_text, downgraded_from, totals (D13, theo review #221 của Quân) ------------------------------------


def test_summary_downgraded_from_must_copy_the_verdict(ne_summary) -> None:
    doc = _mutated(ne_summary, lambda d: d["verdict_snapshot"].update(downgraded_from="TP"))
    assert any("downgraded_from" in e and "không khớp verdict" in e for e in _errors(doc, "ne_missing_evidence"))


@pytest.mark.parametrize("bad", ["a" + chr(10), "a" + chr(7) + "b", "", "x" * 401, 5])
def test_summary_question_text_is_a_single_clean_line(ne_summary, bad) -> None:
    doc = _mutated(ne_summary, lambda d: d["coverage"]["questions"][0].update(question_text=bad))
    assert _internal(doc), f"question_text {bad!r} phải bị schema chặn"


def test_summary_question_text_may_be_null_but_not_missing(ne_summary) -> None:
    ok = _mutated(ne_summary, lambda d: d["coverage"]["questions"][0].update(question_text=None))
    assert _internal(ok) == []
    gone = _mutated(ne_summary, lambda d: d["coverage"]["questions"][0].pop("question_text"))
    assert _internal(gone)


def test_summary_question_text_may_repeat_an_untrusted_value_by_coincidence(ne_summary) -> None:
    """Policy web_scan nêu sẵn đường dò như /HNAP1; kẻ quét dò đúng đường đó nên ledger có cùng giá trị. Không phải rò."""
    ledger = [dict(e) for e in _ctx("ne_missing_evidence")["ledger"]]
    ledger[0].update(untrusted=True, value="/HNAP1")
    doc = _mutated(ne_summary, lambda d: d["coverage"]["questions"][0].update(question_text="Request có chứa đường dò như /HNAP1 hay /sdk không?"))
    assert not any("untrusted" in e for e in _errors(doc, "ne_missing_evidence", ledger=ledger))
