"""Pipeline triage cho rule thuộc family (demo MVP): plan → investigate → fact slots → entailment → Verifier.

Verdict của rule thuộc family do bảng entailment (code thuần) quyết định; bước điền slot chỉ đọc ledger (D3).
Cấu hình (MVP 10.1): `D` chạy Verifier và hạ verdict thiếu trích dẫn xuống NEEDS_EVIDENCE; `C` chạy Verifier,
ghi pass / fail nhưng không hạ verdict (D1). Cấu hình A, R không đi qua pipeline này.

Cụm không thuộc family nào đi nhánh ngoài family (A2.3): có template (`templates/`) thì điều tra theo template rồi
Classifier đề xuất nhãn (không bao giờ gợi ý đóng); không có policy lẫn template thì NEEDS_EVIDENCE, không bịa verdict.
Không còn raise theo phạm vi. Hàm ghi ba file vào `out_dir/<run_id>/`: `run.json`, `ledger.jsonl`, `verdicts.jsonl` (và `verdict.json` khi run chỉ có một cụm, cho API).
Trước khi trả kết quả, mọi bản ghi được kiểm bằng `validate`, `check_citations` và `check_run_consistency`; sai là
raise `PipelineError`, không ghi file nửa vời.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from src.agents.triage.budget import Budget
from src.agents.triage.classifier import (
    classifier_prompt_hashes,
    classify_out_of_family,
    no_template_verdict,
)
from src.agents.triage.contracts import check_run_consistency, validate
from src.agents.triage.entailment import UNRESOLVED, Decision, evaluate
from src.agents.triage.facts import SlotFill, build_answers, fill_slots, unanswered_required
from src.agents.triage.investigate import EvidenceIds, Investigation, Toolbox, budget_allows, investigate
from src.agents.triage.ne_reason import attention_of, family_ne_reason, make_reason, retriage_after
from src.agents.triage.planner import PlannedQuestion, plan, plan_follow_up, plan_template
from src.agents.triage.policy import select_family
from src.agents.triage.templates import select_template
from src.agents.triage.verifier import RecordStore, VerifierResult, apply_verifier, verify
from src.context.cmdb import CONTEXT_TAG

SCHEMA_VERSION = "1"
CONFIGS = ("C", "D")
RUN_ID_MAX = 64
_CLUSTER_ID = re.compile(r"cl-[a-z]+-[0-9]+")  # contracts/cluster.json


class OutOfScopeError(ValueError):
    """Không còn được pipeline ném (cụm ngoài family đi nhánh template / Classifier). Giữ lại để API và CLI cũ vẫn import được."""


class PipelineError(RuntimeError):
    """Output của pipeline sai hợp đồng (lỗi lập trình hoặc dữ liệu), không ghi gì ra đĩa."""


@dataclass
class Environment:
    """Mọi thứ pipeline cần từ bên ngoài, để test được bằng bản giả và chạy thật bằng dữ liệu đã chuẩn hóa."""

    clusters: Mapping[str, Mapping[str, Any]]  # cluster_id → Cluster (contracts/cluster.json)
    alert_of: Callable[[Mapping[str, Any]], Mapping[str, Any]]  # Cluster → NormalizedAlert đại diện
    toolbox_for: Callable[[Mapping[str, Any]], Toolbox]  # Cluster → Toolbox (ngữ cảnh theo kịch bản)
    record_store: RecordStore  # cho Verifier: alerts-* và cmdb
    policies: Mapping[str, Mapping[str, Any]]  # family → policy
    context_tag: str = CONTEXT_TAG
    fact_extractor: Any = None  # LLMFactExtractor (llm_facts.py); None = bộ trích tất định, không gọi LLM
    templates: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)  # template ngoài family đã duyệt (templates.py)
    classifier_llm: Any = None  # JsonLLM cho Classifier ngoài family; None = không gọi LLM, cụm ra NEEDS_EVIDENCE
    budget: Budget = field(default_factory=Budget)  # ngân sách điều tra mỗi cụm (budget.py)
    skills: bool | None = None  # M7b: chèn skill vào prompt của Classifier; None = theo TRIAGE_SKILLS


@dataclass
class ClusterTrace:
    """Từng bước của một cụm, để CLI in ra và test kiểm."""

    cluster: Mapping[str, Any]
    policy: Mapping[str, Any] | None  # None ở nhánh ngoài family
    planned: list[PlannedQuestion]
    investigation: Investigation
    fills: dict[str, SlotFill]  # rỗng ở nhánh ngoài family (không có slot)
    decision: Decision | None  # None ở nhánh ngoài family (không có bảng entailment)
    verifier: VerifierResult | None  # None khi không có gì để kiểm (NEEDS_EVIDENCE không trích dẫn)
    verdict: dict[str, Any]
    template: Mapping[str, Any] | None = None  # template ngoài family đã dùng
    rounds: int = 1  # số lượt điều tra đã chạy (R36): 1 = chỉ lượt 1, 2 = có thêm lượt stage 2


@dataclass
class RunOutput:
    run: dict[str, Any]
    verdicts: list[dict[str, Any]]
    ledger: list[dict[str, Any]]
    traces: list[ClusterTrace] = field(default_factory=list)
    out_dir: Path | None = None


def _git_sha() -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True)
        return out.stdout.strip() or "0000000"
    except (OSError, subprocess.CalledProcessError):
        return "0000000"


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_run_id(split: str, config: str, cluster_id: str | None = None, *, now: datetime | None = None) -> str:
    """`run-<ngày>-<giờ>-<split>-<config>[-<cluster>]`, khớp `^run-[A-Za-z0-9_-]{4,64}$`."""
    base = f"run-{(now or datetime.now(UTC)):%Y%m%d-%H%M%S}-{split}-{config}"
    with_cluster = f"{base}-{cluster_id}" if cluster_id else base
    return with_cluster if len(with_cluster) <= RUN_ID_MAX else base


def _reasoning(policy: Mapping[str, Any], decision: Decision, fills: Mapping[str, SlotFill]) -> str:
    """Giải thích ngắn từ slot và dòng entailment. Không chép giá trị từ log (trường untrusted)."""
    slots = ", ".join(f"{name}={fill.value}" for name, fill in fills.items()) or "không có slot nào"
    unresolved = [name for name, fill in fills.items() if fill.value == UNRESOLVED]
    why = f"dòng {decision.matched_row} của policy {policy['family']}@{policy['version']}"
    if decision.note:
        why += f" ({decision.note})"
    text = f"Slot: {slots}. Khớp {why} → {decision.label}."
    if unresolved:
        text += f" Chưa xác định được: {', '.join(unresolved)}."
    return text


def _action(decision: Decision) -> dict[str, str]:
    if decision.label == "BTP" and decision.close_suggestion_allowed:
        return {"type": "close", "requires_approval": "tier1"}
    if decision.label in ("FP", "BTP"):
        return {"type": "none", "requires_approval": "tier1"}
    return {"type": "escalate", "requires_approval": "tier2"}  # TP, NEEDS_EVIDENCE


def _evidence_refs(fills: Mapping[str, SlotFill]) -> list[str]:
    refs: list[str] = []
    for fill in fills.values():
        refs += [ev for ev in fill.evidence if ev not in refs]
    return refs


def _verdict(*, run_id: str, cluster: Mapping[str, Any], policy: Mapping[str, Any], decision: Decision,
             fills: Mapping[str, SlotFill], planned: Sequence[PlannedQuestion], latency_ms: int) -> dict[str, Any]:
    closes = decision.label in ("FP", "BTP") and decision.close_suggestion_allowed
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "cluster_id": cluster["cluster_id"],
        "path": "family",
        "label": decision.label,
        "priority": decision.priority,
        "confidence": None,
        "family": policy["family"],
        "policy_version": policy["version"],
        "matched_row": decision.matched_row,
        "fact_slots": {name: fill.as_dict() for name, fill in fills.items()},
        "answers": build_answers(planned, fills),
        "reasoning": _reasoning(policy, decision, fills)[:4000],
        "evidence_refs": _evidence_refs(fills),
        "unanswered_required": unanswered_required(planned, fills),
        "recommended_action": _action(decision),
        "close_suggestion_allowed": closes,  # apply_verifier bỏ cờ này nếu Verifier fail (R12)
        "downgraded_from": None,
        "verifier": "skipped",  # apply_verifier ghi pass / fail
        "model": None,  # bộ trích tất định không gọi LLM
        "cost_usd": 0.0,
        "latency_ms": latency_ms,
        "trace_id": None,
    }


def _record_llm_use(verdict: dict[str, Any], extractor: Any, before: Any) -> None:
    """Ghi model và chi phí của các lời gọi Fact Extractor của riêng cụm này vào verdict. Không gọi LLM thì giữ null / 0."""
    calls, cost, _, slots = extractor.since(before)
    if calls:
        verdict["model"] = extractor.stats.model or extractor.llm.model
        verdict["cost_usd"] = round(cost, 8)
    if slots:  # chỉ tên slot, không chép giá trị từ log
        verdict["reasoning"] = (verdict["reasoning"] + f" Slot do LLM trích: {', '.join(slots)}.")[:4000]


def _downgrade_if_budget_skipped(verdict: dict[str, Any], ledger: Sequence[Mapping[str, Any]]) -> None:
    """Hết ngân sách thì không bao giờ đóng cụm (A2.4), không phụ thuộc cách viết policy.

    Một dòng BTP / FP không nêu đủ slot trong `when` vẫn khớp khi slot kia bị bỏ vì SKIPPED_BUDGET; chốt ở đây để cam kết
    không dựa vào policy. TP và NEEDS_EVIDENCE giữ nguyên (không đóng cụm).
    """
    if verdict["label"] not in ("FP", "BTP") or not any(e["status"] == "SKIPPED_BUDGET" for e in ledger):
        return
    verdict["downgraded_from"] = verdict["label"]
    verdict["label"] = "NEEDS_EVIDENCE"
    verdict["priority"] = None
    verdict["close_suggestion_allowed"] = False
    verdict["recommended_action"] = {"type": "escalate", "requires_approval": "tier2"}
    verdict["reasoning"] = (verdict["reasoning"] + " Hạ xuống NEEDS_EVIDENCE: có câu hỏi bị bỏ vì hết ngân sách điều tra.")[:4000]


def _skipped_slots(planned: Sequence[PlannedQuestion], ledger: Sequence[Mapping[str, Any]]) -> list[str]:
    """Slot của các câu hỏi bị bỏ vì hết ngân sách (entry SKIPPED_BUDGET)."""
    skipped = {e["question_id"] for e in ledger if e["status"] == "SKIPPED_BUDGET"}
    return [q.slot for q in planned if q.question_id in skipped]


def _family_verdict(cluster: Mapping[str, Any], policy: Mapping[str, Any], decision: Decision,
                    fills: Mapping[str, SlotFill], planned: Sequence[PlannedQuestion], ledger: Sequence[Mapping[str, Any]],
                    env: Environment, *, run_id: str, latency_ms: int, extractor_before: Any, rounds: int = 1,
                    budget_blocked: bool = False) -> dict[str, Any]:
    """Verdict của cụm thuộc family từ quyết định entailment. Pipeline thuần và graph.py cùng gọi hàm này.

    `rounds`, `budget_blocked` (R36): số lượt điều tra đã chạy; lượt 2 có câu cần hỏi nhưng KHÔNG đủ ngân sách để bắt đầu."""
    verdict = _verdict(run_id=run_id, cluster=cluster, policy=policy, decision=decision, fills=fills, planned=planned,
                       latency_ms=latency_ms)
    if env.fact_extractor is not None:
        _record_llm_use(verdict, env.fact_extractor, extractor_before)
    _downgrade_if_budget_skipped(verdict, ledger)
    if verdict["label"] == "NEEDS_EVIDENCE":  # kể cả verdict vừa bị hạ vì hết ngân sách
        skipped = _skipped_slots(planned, ledger)
        if skipped or budget_blocked:
            verdict["ne_reason"] = make_reason("BUDGET_EXHAUSTED", skipped, rounds)
        else:
            verdict["ne_reason"] = family_ne_reason(
                policy, cluster["key"]["rule_id"], decision, {name: fill.value for name, fill in fills.items()}, rounds=rounds)
        if verdict["ne_reason"]["code"] == "MISSING_EVIDENCE" and (later := retriage_after(planned, ledger, verdict["ne_reason"]["slots"])):
            verdict["ne_reason"]["retriage_after"] = later  # R43: kết luận lại khi dữ liệu thu tới mốc này; không đổi verdict
        attention = attention_of(policy, {name: fill.value for name, fill in fills.items()})
        if attention:
            verdict["ne_reason"]["attention"] = attention  # PR-B1: mức ưu tiên cho analyst, không đổi verdict
    return verdict


def _out_of_family_verdict(cluster: Mapping[str, Any], planned: Sequence[PlannedQuestion], investigation: Investigation,
                           env: Environment, *, run_id: str, latency_ms: int) -> dict[str, Any]:
    """Verdict của cụm ngoài family (Classifier). Pipeline thuần và graph.py cùng gọi hàm này."""
    verdict = classify_out_of_family(
        cluster, planned, investigation.ledger, env.classifier_llm, run_id=run_id, skills=env.skills
    )
    verdict["latency_ms"] = latency_ms
    if verdict["label"] == "NEEDS_EVIDENCE" and "ne_reason" not in verdict:
        skipped = _skipped_slots(planned, investigation.ledger)
        verdict["ne_reason"] = make_reason("BUDGET_EXHAUSTED" if skipped else "OUT_OF_SCOPE", (), 1)
    return verdict


def _verify_verdict(verdict: dict[str, Any], ledger: Sequence[Mapping[str, Any]], env: Environment, *,
                    policy: Mapping[str, Any] | None, config: str, rounds: int = 1) -> tuple[VerifierResult | None, dict[str, Any]]:
    """(kết quả Verifier, verdict cuối). Ngoài family mà không trích dẫn gì thì không có gì để kiểm."""
    if policy is None and not verdict["evidence_refs"]:
        return None, verdict
    result = verify(verdict, ledger, env.record_store, policy=policy)
    final = apply_verifier(verdict, result, config)
    reason = final.get("ne_reason")
    if reason and reason["code"] == "VERIFIER_FAIL":
        reason["rounds"] = rounds  # apply_verifier không biết số lượt
    if reason and result is not None and not result.passed and "attention" in reason:
        reason["attention"] = "HIGH"  # bằng chứng phân tầng không kiểm được thì không được dùng để xếp cụm xuống ROUTINE (verdict NE không bị hạ nên apply_verifier không đụng tới)
    return result, final


@dataclass
class FollowUp:
    """Kết quả của `follow_up_round`: trạng thái sau lượt 2 (hoặc nguyên trạng nếu không có lượt 2)."""

    planned: list[PlannedQuestion]
    investigation: Investigation
    fills: dict[str, SlotFill]
    decision: Decision
    rounds: int = 1
    budget_blocked: bool = False  # có câu stage 2 cần hỏi nhưng không đủ ngân sách để bắt đầu


def _slots_used_by_entailment(policy: Mapping[str, Any]) -> set[str]:
    """Slot xuất hiện trong `when` hoặc `requires_resolved` của một dòng entailment: chỉ những slot này mới có thể đổi verdict."""
    rows = policy["entailment"]
    named = {key for row in rows for key in row.get("when", {}) if key != "rule_id"}
    return named | {key for row in rows for key in row.get("requires_resolved", ())}


def follow_up_round(
    cluster: Mapping[str, Any], alert: Mapping[str, Any], policy: Mapping[str, Any], env: Environment, *, run_id: str,
    ids: EvidenceIds, extractor: Any, planned: list[PlannedQuestion], investigation: Investigation,
    fills: dict[str, SlotFill], decision: Decision,
) -> FollowUp:
    """Lượt 2 (R36): chỉ khi lượt 1 chưa kết luận (NEEDS_EVIDENCE), policy có câu stage 2 mà `ask_when` khớp slot hiện tại, và còn đủ
    ngân sách dùng chung với lượt 1. Tối đa MỘT lượt thêm. Hỏi các câu đó, điền slot của chúng (slot lượt 1 giữ nguyên, không gọi lại
    LLM) rồi chạy lại bảng entailment. Verdict vẫn do `evaluate` quyết định trên slot cuối; Verifier chạy một lần ở cuối.

    Câu stage 2 hiện hành chỉ là q8 `blockers_breakdown` của tls_noise / infra_noise (R40): chỉ chia tầng ưu tiên (`ne_reason.attention`), không
    có dòng entailment nào dùng slot của nó, nên lượt 2 không đổi verdict nào."""
    unchanged = FollowUp(planned, investigation, fills, decision)
    if decision.label != "NEEDS_EVIDENCE":
        return unchanged
    follow = plan_follow_up(cluster, alert, policy, {name: fill.value for name, fill in fills.items()})
    if not follow:
        return unchanged
    clash = sorted(q.slot for q in follow if q.slot in fills)
    if clash:  # check_policy đã cấm; chặn nốt lúc chạy để lượt 2 không bao giờ thay giá trị / trích dẫn của lượt 1
        raise ValueError(f"câu stage 2 ghi đè slot của lượt 1: {clash}")
    if not budget_allows(investigation, env.budget, sum(q.runnable for q in follow)):
        # Chỉ câu hỏi mà slot của nó nằm trong một `when` của bảng entailment mới có thể đổi verdict, nên chỉ khi đó thiếu ngân sách mới là
        # BUDGET_EXHAUSTED. Câu CHỈ ĐỌC (q9 của R43, tầng ưu tiên q8 của infra_noise) thiếu ngân sách thì bỏ qua: lý do NEEDS_EVIDENCE của lượt 1
        # (MISSING_EVIDENCE kèm `retriage_after`...) phải giữ nguyên (Codex review PR-C3).
        if any(q.slot in _slots_used_by_entailment(policy) for q in follow):
            return FollowUp(planned, investigation, fills, decision, 1, True)
        return unchanged
    investigation = investigate(
        follow, env.toolbox_for(cluster), run_id=run_id, cluster_id=cluster["cluster_id"], ids=ids, budget=env.budget,
        resume=investigation,
    )
    fills = {**fills, **fill_slots(follow, investigation.ledger, policy, llm_extractor=extractor)}
    decision = evaluate(policy, cluster["key"]["rule_id"], {name: fill.value for name, fill in fills.items()})
    return FollowUp([*planned, *follow], investigation, fills, decision, 2)


def _triage_one(cluster: Mapping[str, Any], policy: Mapping[str, Any], env: Environment, *, run_id: str,
                config: str, ids: EvidenceIds) -> ClusterTrace:
    started = time.perf_counter()
    alert = env.alert_of(cluster)
    planned = plan(cluster, alert, policy)
    investigation = investigate(
        planned, env.toolbox_for(cluster), run_id=run_id, cluster_id=cluster["cluster_id"], ids=ids,
        budget=env.budget,
    )
    extractor = env.fact_extractor
    before = extractor.snapshot() if extractor is not None else None
    fills = fill_slots(planned, investigation.ledger, policy, llm_extractor=extractor)
    decision = evaluate(policy, cluster["key"]["rule_id"], {name: fill.value for name, fill in fills.items()})
    more = follow_up_round(cluster, alert, policy, env, run_id=run_id, ids=ids, extractor=extractor, planned=planned,
                           investigation=investigation, fills=fills, decision=decision)
    planned, investigation, fills, decision = more.planned, more.investigation, more.fills, more.decision
    verdict = _family_verdict(cluster, policy, decision, fills, planned, investigation.ledger, env, run_id=run_id,
                              latency_ms=int((time.perf_counter() - started) * 1000), extractor_before=before,
                              rounds=more.rounds, budget_blocked=more.budget_blocked)
    result, final = _verify_verdict(verdict, investigation.ledger, env, policy=policy, config=config, rounds=more.rounds)
    return ClusterTrace(cluster, policy, planned, investigation, fills, decision, result, final, rounds=more.rounds)


def _triage_out_of_family(cluster: Mapping[str, Any], template: Mapping[str, Any] | None, env: Environment, *,
                         run_id: str, config: str, ids: EvidenceIds) -> ClusterTrace:
    """Cụm ngoài family: điều tra theo template rồi Classifier. Không template thì NEEDS_EVIDENCE, không gọi gì."""
    if template is None:
        verdict = no_template_verdict(cluster, run_id=run_id)
        return ClusterTrace(cluster, None, [], Investigation(), {}, None, None, verdict)
    started = time.perf_counter()
    planned = plan_template(cluster, env.alert_of(cluster), template)
    investigation = investigate(
        planned, env.toolbox_for(cluster), run_id=run_id, cluster_id=cluster["cluster_id"], ids=ids, budget=env.budget
    )
    verdict = _out_of_family_verdict(cluster, planned, investigation, env, run_id=run_id,
                                     latency_ms=int((time.perf_counter() - started) * 1000))
    result, final = _verify_verdict(verdict, investigation.ledger, env, policy=None, config=config)
    return ClusterTrace(cluster, None, planned, investigation, {}, None, result, final, template)


def _triage_cluster(cluster: Mapping[str, Any], env: Environment, *, run_id: str, config: str,
                    ids: EvidenceIds) -> ClusterTrace:
    """Chọn nhánh theo phạm vi: có policy thì family, không thì template + Classifier (hoặc NEEDS_EVIDENCE)."""
    policy = select_family(cluster, env.policies)
    if policy is not None:
        return _triage_one(cluster, policy, env, run_id=run_id, config=config, ids=ids)
    return _triage_out_of_family(cluster, select_template(cluster, env.templates), env, run_id=run_id, config=config,
                                 ids=ids)


ClusterRunner = Callable[..., ClusterTrace]  # chữ ký của `_triage_cluster`; graph.py cắm bản chạy qua LangGraph vào đây


def run_clusters(
    cluster_ids: Sequence[str],
    env: Environment,
    *,
    config: str = "D",
    out_dir: Path | str | None = None,
    run_id: str | None = None,
    now: datetime | None = None,
    runner: ClusterRunner | None = None,
) -> RunOutput:
    if config not in CONFIGS:
        raise ValueError(f"cấu hình {config!r} không đi qua pipeline này (chỉ {CONFIGS})")
    if not cluster_ids or len(set(cluster_ids)) != len(cluster_ids):
        raise ValueError("cần ít nhất một cụm và không trùng cụm")
    malformed = [c for c in cluster_ids if not _CLUSTER_ID.fullmatch(c)]
    if malformed:  # id đi vào run_id và tên thư mục kết quả; từ API thì là dữ liệu không tin cậy
        raise ValueError(f"cluster_id sai dạng cl-<kịch bản>-<số>: {malformed}")
    unknown = [c for c in cluster_ids if c not in env.clusters]
    if unknown:
        raise ValueError(f"không có cụm {unknown} trong danh sách cụm")
    clusters = [env.clusters[c] for c in cluster_ids]
    splits = {c["split"] for c in clusters}
    versions = {c["cluster_config_version"] for c in clusters}
    if len(splits) != 1 or len(versions) != 1:
        raise ValueError(f"một run chỉ nhận một tập và một cluster_config_version, có {splits} / {versions}")
    split, started_at = splits.pop(), now or datetime.now(UTC)

    run_id = run_id or make_run_id(split, config, cluster_ids[0] if len(cluster_ids) == 1 else None, now=started_at)
    ids = EvidenceIds()
    triage = runner or _triage_cluster
    traces = [triage(c, env, run_id=run_id, config=config, ids=ids) for c in clusters]
    used = {t.policy["family"]: t.policy for t in traces if t.policy is not None}
    used_templates = {t.template["template_id"]: t.template for t in traces if t.template is not None}
    classified = env.classifier_llm is not None and bool(used_templates)
    llm = env.fact_extractor.llm if env.fact_extractor else (env.classifier_llm if classified else None)
    prompt_hashes = dict(env.fact_extractor.prompt_hashes()) if env.fact_extractor else {}  # tất định: không prompt
    if classified:
        prompt_hashes.update(classifier_prompt_hashes(skills=env.skills))

    run = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "config": config,
        "split": split,
        "git_sha": _git_sha(),
        "git_tag": None,
        "cluster_config_version": versions.pop(),
        "context_tag": env.context_tag,
        "policy_versions": {family: policy["version"] for family, policy in used.items()},
        "template_versions": {tid: t["version"] for tid, t in used_templates.items()},
        "prompt_hashes": prompt_hashes,
        "model": llm.model if llm else None,
        "temperature": None,
        "effort": llm.effort if llm else None,
        "repeat_index": 1,
        "started_at": _iso(started_at),
        "finished_at": _iso(datetime.now(UTC)),
    }
    verdicts = [t.verdict for t in traces]
    ledger = [e for t in traces for e in t.investigation.ledger]
    _check(run, verdicts, ledger, used, clusters)
    output = RunOutput(run, verdicts, ledger, traces)
    if out_dir is not None:
        output.out_dir = write_outputs(output, Path(out_dir))
    return output


def run(cluster_id: str, env: Environment, *, config: str = "D", out_dir: Path | str | None = None) -> dict[str, Any]:
    """Một cụm → verdict (dict đúng contracts/verdict.json). Ledger ở `out_dir/<run_id>/ledger.jsonl`, `run_id` lấy
    từ `verdict["run_id"]`. Đây là hàm cho API (`POST /api/triage/{cluster_id}`)."""
    return run_clusters([cluster_id], env, config=config, out_dir=out_dir).verdicts[0]


def _check(run_: dict[str, Any], verdicts: list[dict[str, Any]], ledger: list[dict[str, Any]],
           policies: Mapping[str, Mapping[str, Any]], clusters: Sequence[Mapping[str, Any]]) -> None:
    errors = [f"run: {e}" for e in validate(run_, "run")]
    errors += [f"verdict {v['cluster_id']}: {e}" for v in verdicts for e in validate(v, "verdict")]
    errors += [f"evidence {e['evidence_id']}: {m}" for e in ledger for m in validate(e, "evidence")]
    errors += check_run_consistency(
        run_, verdicts, ledger,
        policies={(f, p["version"]): dict(p) for f, p in policies.items()},
        clusters={c["cluster_id"]: dict(c) for c in clusters},
    )
    if errors:
        raise PipelineError("output của pipeline sai hợp đồng:\n  " + "\n  ".join(errors[:20]))


def _dump(path: Path, records: Sequence[Mapping[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False, sort_keys=False) + "\n")


def write_outputs(output: RunOutput, out_dir: Path) -> Path:
    target = out_dir / output.run["run_id"]
    target.mkdir(parents=True, exist_ok=True)
    (target / "run.json").write_text(json.dumps(output.run, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    _dump(target / "ledger.jsonl", output.ledger)
    _dump(target / "verdicts.jsonl", output.verdicts)
    if len(output.verdicts) == 1:
        (target / "verdict.json").write_text(
            json.dumps(output.verdicts[0], ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    return target
