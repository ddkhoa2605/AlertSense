"""Test Citation Verifier (A1.7): không gọi LLM, không cần OpenSearch."""

from __future__ import annotations

import copy
import gzip
import json
from typing import Any

import pytest

from src.agents.triage.contracts import CONTRACTS_DIR, validate
from src.agents.triage.verifier import (
    MIN_CITATIONS,
    CompositeRecordStore,
    DictRecordStore,
    NormalizedRecordStore,
    VerifierResult,
    apply_verifier,
    field_value,
    values_match,
    verify,
)

EXAMPLES = CONTRACTS_DIR / "examples"
INDEX = "alerts-dev-russellmitchell"
DOC = "1642996740.88211"


def _json(name: str) -> Any:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


@pytest.fixture
def verdict() -> dict[str, Any]:
    """Verdict family TP-CRITICAL, trích ev-0001 (NONE, asset_lookup), ev-0002 và ev-0003 (FOUND)."""
    return _json("verdict.family.valid.json")


@pytest.fixture
def ledger() -> list[dict[str, Any]]:
    return _json("evidence.valid.json")


@pytest.fixture
def store() -> DictRecordStore:
    """Bản ghi thật mà ev-0002 (rule.id) và ev-0003 (url) trích tới."""
    record = {
        "doc_id": DOC,
        "rule": {"id": "31104", "groups": ["web", "attack"]},
        "url": "/wp-content/uploads/shell.php?cmd=id",
    }
    return DictRecordStore({INDEX: {DOC: record}})


def _btp_close(verdict: dict[str, Any]) -> dict[str, Any]:
    """Verdict family BTP có gợi ý đóng, hợp lệ khi verifier = pass (R12)."""
    v = copy.deepcopy(verdict)
    v.update(
        label="BTP",
        priority=None,
        close_suggestion_allowed=True,
        verifier="pass",
        recommended_action={"type": "close", "requires_approval": "tier1"},
    )
    assert validate(v, "verdict") == []
    return v


# --- 6 ca bắt buộc theo plan A1.7 ----------------------------------------------------


def test_pass_when_all_citations_check_out(verdict, ledger, store) -> None:
    result = verify(verdict, ledger, store)
    assert result.passed, result.problems
    assert result.valid == ["ev-0001", "ev-0002", "ev-0003"]


def test_fabricated_id_fails(verdict, ledger, store) -> None:
    verdict["evidence_refs"].append("ev-9999")
    result = verify(verdict, ledger, store)
    assert not result.passed
    assert any("ev-9999" in p and "không có trong ledger" in p for p in result.problems)


def test_doc_id_not_in_index_fails(verdict, ledger, store) -> None:
    ledger[1]["source"]["doc_id"] = "0000000000.0"
    result = verify(verdict, ledger, store)
    assert not result.passed
    assert any(p.startswith("ev-0002") and "không có trong" in p for p in result.problems)


def test_value_mismatch_fails(verdict, ledger, store) -> None:
    ledger[2]["value"] = "/wp-content/uploads/benign.png"
    result = verify(verdict, ledger, store)
    assert not result.passed
    assert any(p.startswith("ev-0003") and "giá trị lệch" in p for p in result.problems)


def test_empty_ledger_fails(verdict, store) -> None:
    result = verify(verdict, [], store)
    assert not result.passed
    assert result.valid == []
    assert any(f"cần ≥ {MIN_CITATIONS}" in p for p in result.problems)


def test_duplicate_citations_count_once(verdict, ledger, store) -> None:
    """Cùng một ID trích ở evidence_refs, fact_slots và answers chỉ tính một lần; một ID không đủ cho TP."""
    verdict["evidence_refs"] = ["ev-0002"]
    for slot in verdict["fact_slots"].values():
        slot["evidence"] = ["ev-0002"]
    for answer in verdict["answers"]:
        answer["evidence"] = ["ev-0002"]
    result = verify(verdict, ledger, store)
    assert result.valid == ["ev-0002"]
    assert not result.passed and any("có 1" in p for p in result.problems)


# --- Quy tắc theo trạng thái entry (D2) ---------------------------------------------


def test_none_with_empty_window_is_not_evidence(verdict, ledger, store) -> None:
    ledger[0]["host_alert_count_in_window"] = 0
    result = verify(verdict, ledger, store)
    assert not result.passed and any(p.startswith("ev-0001") and "= 0" in p for p in result.problems)


def test_none_with_logs_in_window_is_evidence(verdict, ledger, store) -> None:
    ledger[0]["host_alert_count_in_window"] = 37
    assert verify(verdict, ledger, store).passed


@pytest.mark.parametrize("status", ["ERROR", "TIMEOUT"])
def test_error_or_timeout_is_never_evidence(verdict, ledger, store, status) -> None:
    ledger[0]["status"] = status
    result = verify(verdict, ledger, store)
    assert not result.passed and any(status in p for p in result.problems)


def test_citation_from_other_cluster_fails(verdict, ledger, store) -> None:
    """D7: cùng run nhưng khác cụm."""
    ledger[2]["cluster_id"] = "cl-russellmitchell-99"
    result = verify(verdict, ledger, store)
    assert not result.passed and any("cụm khác" in p for p in result.problems)
    assert "ev-0003" not in result.valid


def test_citation_from_other_run_fails(verdict, ledger, store) -> None:
    for e in ledger:
        e["run_id"] = "run-20261116-dev-D-02"
    assert not verify(verdict, ledger, store).passed


def test_missing_field_in_record_fails(verdict, ledger, store) -> None:
    ledger[1]["source"]["field"] = "data.srcip"
    result = verify(verdict, ledger, store)
    assert any("không có trường" in p for p in result.problems)


def test_unknown_index_fails(verdict, ledger, store) -> None:
    ledger[1]["source"]["index"] = "alerts-val-santos"
    assert not verify(verdict, ledger, store).passed


def test_needs_evidence_without_citations_passes(verdict, store) -> None:
    """NEEDS_EVIDENCE không cần số trích dẫn tối thiểu."""
    verdict.update(label="NEEDS_EVIDENCE", evidence_refs=[], answers=[])
    for slot in verdict["fact_slots"].values():
        slot.update(value="UNRESOLVED", evidence=[])
    assert verify(verdict, [], store).passed


# --- So giá trị ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cited", "actual", "ok"),
    [
        ("31104", "31104", True),
        (31104, "31104", True),  # số với chuỗi số
        ("attack", ["web", "attack"], True),  # bản ghi là list
        ("Attack", ["web", "attack"], False),  # không so không phân biệt hoa thường
        ("/a ", "/a", False),  # không cắt khoảng trắng
        (True, "True", False),  # bool không đổi ra chuỗi
        (None, None, True),
    ],
)
def test_values_match(cited, actual, ok) -> None:
    assert values_match(cited, actual) is ok


def test_field_value_handles_dotted_and_literal_keys() -> None:
    rec = {"rule": {"id": "1"}, "@timestamp": "t", "a.b": "literal"}
    assert field_value(rec, "rule.id") == "1"
    assert field_value(rec, "@timestamp") == "t"
    assert field_value(rec, "a.b") == "literal"
    assert not values_match("1", field_value(rec, "rule.level"))


# --- Áp kết quả theo cấu hình (D1) --------------------------------------------------


FAIL = VerifierResult("fail", ["ev-0002"], ["ev-0003: giá trị lệch"])
PASS = VerifierResult("pass", ["ev-0001", "ev-0002"], [])


@pytest.mark.parametrize("config", ["A", "R"])
def test_baselines_are_skipped(verdict, config) -> None:
    out = apply_verifier(verdict, None, config)
    assert out["verifier"] == "skipped" and out["label"] == verdict["label"]


def test_config_c_records_fail_but_keeps_label(verdict) -> None:
    out = apply_verifier(verdict, FAIL, "C")
    assert out["verifier"] == "fail" and out["label"] == "TP" and out["downgraded_from"] is None
    assert validate(out, "verdict") == []


def test_config_c_fail_removes_close_suggestion(verdict) -> None:
    """R12: gợi ý đóng cần verifier = pass, nên C giữ nhãn BTP nhưng bỏ gợi ý đóng."""
    out = apply_verifier(_btp_close(verdict), FAIL, "C")
    assert out["label"] == "BTP" and out["close_suggestion_allowed"] is False
    assert out["recommended_action"]["type"] == "escalate"
    assert validate(out, "verdict") == []


def test_config_d_downgrades_tp_and_keeps_priority(verdict) -> None:
    out = apply_verifier(verdict, FAIL, "D")
    assert (out["label"], out["downgraded_from"], out["verifier"]) == ("NEEDS_EVIDENCE", "TP", "fail")
    assert out["priority"] == "CRITICAL"  # C3: priority của giả thuyết TP còn mở
    assert "Verifier fail" in out["reasoning"]
    assert validate(out, "verdict") == []


def test_config_d_downgrades_btp_close(verdict) -> None:
    out = apply_verifier(_btp_close(verdict), FAIL, "D")
    assert (out["label"], out["downgraded_from"], out["priority"]) == ("NEEDS_EVIDENCE", "BTP", None)
    assert out["close_suggestion_allowed"] is False and out["recommended_action"]["type"] == "escalate"
    assert validate(out, "verdict") == []


def test_config_d_pass_keeps_verdict(verdict) -> None:
    out = apply_verifier(verdict, PASS, "D")
    assert out["verifier"] == "pass" and out["label"] == "TP"
    assert validate(out, "verdict") == []


def test_apply_does_not_mutate_input(verdict) -> None:
    before = copy.deepcopy(verdict)
    apply_verifier(verdict, FAIL, "D")
    assert verdict == before


def test_config_c_or_d_requires_result(verdict) -> None:
    with pytest.raises(ValueError):
        apply_verifier(verdict, None, "D")


# --- Store đọc dữ liệu chuẩn hoá (B1.3) ----------------------------------------------


def test_normalized_record_store(tmp_path) -> None:
    docs = [
        {"doc_id": DOC, "split": "dev", "rule": {"id": "31104"}},
        {"doc_id": "x", "split": "val", "rule": {"id": "1"}},
    ]
    with gzip.open(tmp_path / "russellmitchell.jsonl.gz", "wt", encoding="utf-8") as f:
        f.write("\n".join(json.dumps(d) for d in docs) + "\n")
    store = NormalizedRecordStore(tmp_path)
    assert store.get(INDEX, DOC)["rule"]["id"] == "31104"
    assert store.get(INDEX, "x") is None  # khác split
    assert store.get("cmdb", DOC) is None  # index không phải alerts-*
    assert store.get("alerts-dev-shaw", DOC) is None  # thiếu file


# --- Các trường hợp bổ sung sau review lần 2 -----------------------------------------


@pytest.fixture
def policy() -> dict[str, Any]:
    import yaml

    return yaml.safe_load((EXAMPLES / "family_policy.valid.yaml").read_text(encoding="utf-8"))


def test_example_passes_with_policy(verdict, ledger, store, policy) -> None:
    assert verify(verdict, ledger, store, policy=policy).passed


def test_answer_citing_evidence_of_another_question_fails(verdict, ledger, store) -> None:
    """G1: câu trả lời của q1 không được dựa vào bằng chứng của q2."""
    verdict["answers"][0]["evidence"] = ["ev-0002"]
    result = verify(verdict, ledger, store)
    assert not result.passed and any("answers[0]" in p and "web_scan#q2" in p for p in result.problems)


def test_two_ids_for_the_same_fact_count_once(verdict, ledger, store) -> None:
    """G2: hai entry cùng (index, doc_id, field) là một sự kiện, không đủ 2 trích dẫn cho TP."""
    twin = copy.deepcopy(ledger[1])
    twin["evidence_id"] = "ev-0004"
    ledger.append(twin)
    verdict.update(evidence_refs=["ev-0002", "ev-0004"], answers=[])
    for slot in verdict["fact_slots"].values():
        slot["evidence"] = ["ev-0002"]
    result = verify(verdict, ledger, store)
    assert result.valid == ["ev-0002", "ev-0004"]
    assert not result.passed and any("sự kiện khác nhau" in p and "có 1" in p for p in result.problems)


def test_same_record_different_fields_are_two_facts(verdict, ledger, store) -> None:
    """ev-0002 (rule.id) và ev-0003 (url) cùng bản ghi nhưng là hai sự kiện khác nhau."""
    verdict["evidence_refs"] = ["ev-0002", "ev-0003"]
    verdict["fact_slots"]["source_class"]["evidence"] = ["ev-0002"]
    verdict["answers"] = [verdict["answers"][1]]
    assert verify(verdict, ledger, store).passed


def test_duplicate_evidence_id_in_ledger_fails(verdict, ledger, store) -> None:
    """G3: ledger có hai entry cùng ID (một bản bịa) là mơ hồ, không tin bản nào."""
    fake = copy.deepcopy(ledger[1])
    fake["value"] = "BỊA"
    ledger.insert(0, fake)
    result = verify(verdict, ledger, store)
    assert not result.passed and any(p.startswith("ev-0002") and "nhiều entry" in p for p in result.problems)


def test_duplicate_id_in_another_run_is_ignored(verdict, ledger, store) -> None:
    other = copy.deepcopy(ledger[1])
    other.update(run_id="run-20261116-dev-D-02", value="khác")
    assert verify(verdict, [*ledger, other], store).passed


def test_store_error_fails_without_crashing(verdict, ledger) -> None:
    """G4: store lỗi (ví dụ OpenSearch timeout) → trích dẫn fail, lần chạy không hỏng."""

    class Broken:
        def get(self, index: str, doc_id: str) -> Any:
            raise TimeoutError("opensearch timeout")

    result = verify(verdict, ledger, Broken())
    assert not result.passed and any("không tra được" in p and "TimeoutError" in p for p in result.problems)


@pytest.mark.parametrize(("cited", "actual"), [(1, True), (True, 1), (0, False), ("true", True)])
def test_bool_is_strict(cited, actual) -> None:
    """G5: 1 == True trong Python; trích dẫn thì không."""
    assert values_match(cited, actual) is False


@pytest.mark.parametrize("index", ["alerts-test-fox", "alerts-dev-shaw", "alerts-val-russellmitchell"])
def test_record_from_other_scenario_or_split_fails(verdict, ledger, index) -> None:
    """G6: cụm russellmitchell (dev) không được trích bản ghi của kịch bản / tập khác, kể cả tập test."""
    record = {"rule": {"id": "31104"}, "url": "/wp-content/uploads/shell.php?cmd=id"}
    for e in ledger:
        if e["source"]:
            e["source"]["index"] = index
    result = verify(verdict, ledger, DictRecordStore({index: {DOC: record}}))
    assert not result.passed and any("không thuộc kịch bản" in p for p in result.problems)


def test_slot_citing_evidence_of_another_slot_fails(verdict, ledger, store, policy) -> None:
    """G8: source_class không được dựa vào câu q2 (câu điền post_scan_success)."""
    verdict["fact_slots"]["source_class"]["evidence"] = ["ev-0002"]
    assert verify(verdict, ledger, store).passed  # không có policy thì không biết slot của câu hỏi
    result = verify(verdict, ledger, store, policy=policy)
    assert not result.passed and any(
        "fact_slots.source_class" in p and "post_scan_success" in p for p in result.problems
    )


def test_slot_value_contradicting_value_map_fails(verdict, ledger, store, policy) -> None:
    """G9: q2 có value_map FOUND→FOUND; bằng chứng FOUND mà slot ghi NONE là trái bằng chứng."""
    verdict["fact_slots"]["post_scan_success"]["value"] = "NONE"
    result = verify(verdict, ledger, store, policy=policy)
    assert not result.passed and any("trái bằng chứng" in p for p in result.problems)


def test_unresolved_slot_is_not_a_contradiction(verdict, ledger, store, policy) -> None:
    verdict.update(label="NEEDS_EVIDENCE")
    verdict["fact_slots"]["post_scan_success"]["value"] = "UNRESOLVED"
    assert verify(verdict, ledger, store, policy=policy).passed


def test_slot_evidence_outside_family_fails(verdict, ledger, store) -> None:
    ledger[0]["question_id"] = "wazuh-5503#q1"
    verdict["answers"][0]["question_id"] = "wazuh-5503#q1"
    result = verify(verdict, ledger, store)
    assert not result.passed and any("ngoài family web_scan" in p for p in result.problems)


def test_policy_of_another_version_fails(verdict, ledger, store, policy) -> None:
    policy["version"] = 2
    result = verify(verdict, ledger, store, policy=policy)
    assert not result.passed and any("web_scan@2" in p for p in result.problems)


def test_composite_store_routes_by_index_prefix(verdict, ledger, store) -> None:
    """G7: evidence của asset_lookup / ti_lookup (index cmdb / ti) cần store riêng."""
    ledger[1]["source"].update(index="cmdb", doc_id="HOST_004", field="role")
    ledger[1]["value"] = "web_server"
    cmdb = DictRecordStore({"cmdb": {"HOST_004": {"role": "web_server"}}})
    assert not verify(verdict, ledger, store).passed  # store alert không biết cmdb
    composite = CompositeRecordStore({"alerts-": store, "cmdb": cmdb})
    assert verify(verdict, ledger, composite).passed
    assert composite.get("ti", "x") is None
