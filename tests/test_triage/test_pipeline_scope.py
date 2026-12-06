"""A2.3: pipeline không ném lỗi theo phạm vi. Cụm ngoài family đi nhánh template + Classifier, hoặc ra NEEDS_EVIDENCE."""

from __future__ import annotations

import json
from typing import Any

import pytest
from cryptography.fernet import Fernet

from src.agents.triage.budget import Budget
from src.agents.triage.contracts import validate
from src.agents.triage.guard.mapping_store import EncryptedMappingStore
from src.agents.triage.llm_clients import LLMReply
from src.agents.triage.pipeline import run_clusters
from src.agents.triage.templates import TEMPLATES_DIR, load_template
from src.context import SimulatedCMDB
from tests.test_triage.fakes import FakeToolbox, rec, tool_result
from tests.test_triage.test_pipeline import CLUSTERS, WS_CLUSTER, _cluster, make_env

MAIL = "cl-shaw-5"            # rule 5503: có template mail-auth
NO_TEMPLATE = "cl-shaw-6"     # rule 2501: không policy, không template
CLUSTERS_ALL = {**CLUSTERS, MAIL: _cluster(MAIL, "5503"), NO_TEMPLATE: _cluster(NO_TEMPLATE, "2501")}
_MAIL = load_template(TEMPLATES_DIR / "mail-auth.json")  # q1 user_profile (context), q2 same_source (malicious)
# Bản thật không có câu bắt buộc; test ép q2 bắt buộc để thử hành vi hết ngân sách ở câu bắt buộc.
MAIL_TEMPLATE = {**_MAIL, "questions": [_MAIL["questions"][0], {**_MAIL["questions"][1], "required": True}]}


class CitingLLM:
    """Classifier giả: trả TP và trích hai id đầu tiên mà schema cho phép."""

    provider, model, effort = "fake", "fake-model", None
    price_input_per_mtok = price_output_per_mtok = 1.0

    def __init__(self, label: str = "TP") -> None:
        self.label, self.calls = label, 0

    def __call__(self, system: str, user: str, schema: Any) -> LLMReply:
        self.calls += 1
        ids = schema["properties"]["evidence_ids"]["items"]["enum"][:2]
        reply = {"label": self.label, "priority": "HIGH" if self.label == "TP" else "NONE", "confidence": 0.7,
                 "reasoning": "Cùng nguồn còn quét host.", "evidence_ids": ids}
        return LLMReply(text=json.dumps(reply), model="fake-model", stop_reason="end_turn", input_tokens=50, output_tokens=10)


@pytest.fixture
def cmdb_env(tmp_path):
    mapping = EncryptedMappingStore(tmp_path / "mapping.enc", Fernet.generate_key())
    return mapping, SimulatedCMDB(mapping)


def _env(cmdb_env, *, classifier: CitingLLM | None, templates: bool = True, mail_found: bool = True):
    env = make_env(cmdb_env)
    env.clusters = CLUSTERS_ALL
    mail_box = FakeToolbox({
        ("asset_lookup", "user_profile"): lambda p: tool_result("asset_lookup", "user_profile", p, "NONE", count=None),
        ("related_alerts", "same_source_scan_alerts"): lambda p: tool_result(
            "related_alerts", "same_source_scan_alerts", p, "FOUND" if mail_found else "NONE",
            [rec("rule.id", "31151", "r1"), rec("rule.id", "31104", "r2")] if mail_found else [], count=300),
    })
    base_toolbox = env.toolbox_for
    env.toolbox_for = lambda c: mail_box if c["cluster_id"] == MAIL else base_toolbox(c)
    env.templates = {"mail-auth": MAIL_TEMPLATE} if templates else {}
    env.classifier_llm = classifier
    return env


def test_run_clusters_mixed_scope_does_not_raise(cmdb_env) -> None:
    """Review Focus 1: cụm trong family, ngoài family có template, và không policy lẫn template → ba verdict hợp lệ."""
    llm = CitingLLM()
    out = run_clusters([MAIL, WS_CLUSTER, NO_TEMPLATE], _env(cmdb_env, classifier=llm))
    by_cluster = {v["cluster_id"]: v for v in out.verdicts}
    assert set(by_cluster) == {MAIL, WS_CLUSTER, NO_TEMPLATE}
    assert all(validate(v, "verdict") == [] for v in out.verdicts)
    assert by_cluster[WS_CLUSTER]["path"] == "family"
    mail, none = by_cluster[MAIL], by_cluster[NO_TEMPLATE]
    assert (mail["path"], mail["label"], mail["priority"]) == ("out_of_family", "TP", "HIGH")
    assert mail["close_suggestion_allowed"] is False and mail["verifier"] == "pass"
    assert (none["path"], none["label"], none["close_suggestion_allowed"]) == ("out_of_family", "NEEDS_EVIDENCE", False)
    assert none["model"] is None and llm.calls == 1  # chỉ cụm có template mới gọi Classifier


def test_run_records_template_versions_and_classifier_prompts(cmdb_env) -> None:
    out = run_clusters([MAIL], _env(cmdb_env, classifier=CitingLLM()))
    assert out.run["template_versions"] == {"mail-auth": MAIL_TEMPLATE["version"]}
    assert out.run["policy_versions"] == {} and out.run["model"] == "fake-model"
    assert set(out.run["prompt_hashes"]) == {"out_of_family_classifier.md", "out_of_family_classifier_user.md"}
    assert validate(out.run, "run") == []


def test_out_of_family_ledger_uses_template_question_ids(cmdb_env) -> None:
    out = run_clusters([MAIL], _env(cmdb_env, classifier=CitingLLM()))
    assert {e["question_id"] for e in out.ledger} == {"mail-auth#q1", "mail-auth#q2"}
    assert {a["question_id"] for a in out.verdicts[0]["answers"]} == {"mail-auth#q1", "mail-auth#q2"}


def test_without_classifier_llm_out_of_family_is_needs_evidence(cmdb_env) -> None:
    """Mock-first: không có LLM thì không gọi mạng, cụm ra NEEDS_EVIDENCE (vẫn điều tra bằng template)."""
    out = run_clusters([MAIL], _env(cmdb_env, classifier=None))
    (v,) = out.verdicts
    assert v["label"] == "NEEDS_EVIDENCE" and v["model"] is None and out.run["model"] is None
    assert out.ledger  # đã hỏi tool, chỉ chưa phân loại


def test_cluster_without_policy_or_template_asks_nothing(cmdb_env) -> None:
    out = run_clusters([NO_TEMPLATE], _env(cmdb_env, classifier=CitingLLM()))
    assert out.ledger == [] and out.traces[0].template is None and out.traces[0].policy is None
    assert out.verdicts[0]["label"] == "NEEDS_EVIDENCE"


def test_no_templates_loaded_sends_every_out_of_family_cluster_to_needs_evidence(cmdb_env) -> None:
    out = run_clusters([MAIL, NO_TEMPLATE], _env(cmdb_env, classifier=CitingLLM(), templates=False))
    assert {v["label"] for v in out.verdicts} == {"NEEDS_EVIDENCE"}


def test_budget_exhaustion_never_closes_out_of_family(cmdb_env) -> None:
    """Hết ngân sách ở câu bắt buộc đầu tiên: Classifier dù nói BTP cũng ra NEEDS_EVIDENCE."""
    env = _env(cmdb_env, classifier=CitingLLM("BTP"), mail_found=False)
    env.budget = Budget(max_tool_calls=1)  # q1 chạy (NONE, count None); q2 bị bỏ
    out = run_clusters([MAIL], env)
    (v,) = out.verdicts
    assert v["label"] == "NEEDS_EVIDENCE" and v["close_suggestion_allowed"] is False
    assert v["unanswered_required"] == ["mail-auth#q2"]
    assert any(e["status"] == "SKIPPED_BUDGET" for e in out.ledger)


def test_outputs_are_written_for_out_of_family_runs(cmdb_env, tmp_path) -> None:
    out = run_clusters([MAIL, NO_TEMPLATE], _env(cmdb_env, classifier=CitingLLM()), out_dir=tmp_path / "runs")
    assert (out.out_dir / "verdicts.jsonl").read_text(encoding="utf-8").count("\n") == 2
