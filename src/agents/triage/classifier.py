"""Classifier cho cụm NGOÀI family (A2.3, MVP 6.4): LLM đề xuất nhãn từ bằng chứng của template; code kiểm và chặn.

LLM chỉ đọc ledger rồi chọn nhãn + id bằng chứng. Mọi thứ quanh nó vẫn là code, nên LLM không thể tự quyết hay tự chế:

- Chỉ bằng chứng dùng được (FOUND, hoặc NONE khi cửa sổ có log) đến tay LLM; ERROR / TIMEOUT / SKIPPED_BUDGET hiện là
  UNKNOWN. Trường untrusted bọc `<untrusted>`.
- Đầu ra ép bằng JSON Schema (nhãn, id là enum) rồi code kiểm lại: sai là thử lại một lần, vẫn sai thì NEEDS_EVIDENCE.
- Luật tổng hợp (R22), áp bằng code sau khi LLM trả lời: FP / BTP bị hạ về NEEDS_EVIDENCE nếu (a) còn câu hỏi bắt buộc
  UNKNOWN (lỗi tool, hết ngân sách...), (b) không có câu hỏi `benign` nào trả FOUND, hoặc (c) có câu hỏi `malicious` trả FOUND
  (bằng chứng mâu thuẫn thì để người xem). NONE của câu `malicious` và mọi câu `context` không phải bằng chứng lành tính: "không thấy dấu hiệu tấn công" chưa đủ để nói lành tính. TP vẫn giữ (chuyển cho
  người là hướng an toàn).
- `close_suggestion_allowed` luôn false, không có hành động `close`: người quyết định đóng (hợp đồng `verdict.json`).
- `answers` và `unanswered_required` do code dựng từ ledger (D3), không do LLM.

Không có LLM (None, chế độ mock-first) hoặc LLM hỏng thì verdict là NEEDS_EVIDENCE với `confidence = 0`.
Lỗi cấu hình / xác thực thì raise `ClassifierError`, không để mọi cụm lặng lẽ ra NEEDS_EVIDENCE.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Mapping, Sequence
from typing import Any

import anthropic
import openai

from src.agents.prompts import load_prompt
from src.agents.triage.llm_clients import TRANSIENT_ERRORS, JsonLLM, reply_cost
from src.agents.triage.llm_facts import VALUE_MAX_CHARS, group_entries, untrusted_block
from src.agents.triage.planner import PlannedQuestion
from src.agents.triage.skills import render_skills, skill_hashes, skills_enabled

SCHEMA_VERSION = "1"
SYSTEM_PROMPT = "triage/out_of_family_classifier.md"
USER_PROMPT = "triage/out_of_family_classifier_user.md"
MAX_ATTEMPTS = 2
LABELS = ("TP", "FP", "BTP", "NEEDS_EVIDENCE")
PRIORITIES = ("CRITICAL", "HIGH", "LOW")
REASONING_MAX_CHARS = 1500
_NO_EVIDENCE = ("ERROR", "TIMEOUT", "SKIPPED_BUDGET")


class ClassifierError(RuntimeError):
    """LLM của Classifier hỏng theo cách không nên bỏ qua (xác thực, cấu hình)."""


def classifier_prompt_hashes(*, skills: bool | None = None) -> dict[str, str]:
    hashes = {
        name.rsplit("/", 1)[-1]: hashlib.sha256(load_prompt(name).encode("utf-8")).hexdigest()
        for name in (SYSTEM_PROMPT, USER_PROMPT)
    }
    return {**hashes, **skill_hashes("classifier")} if skills_enabled(skills) else hashes


def output_schema(evidence_ids: Sequence[str]) -> dict[str, Any]:
    """Nhãn và id đều là enum. Khoảng của `confidence` không đưa vào schema (một số nhà cung cấp không nhận); code kiểm."""
    return {
        "type": "object",
        "properties": {
            "label": {"type": "string", "enum": list(LABELS)},
            "priority": {"type": "string", "enum": [*PRIORITIES, "NONE"]},
            "confidence": {"type": "number"},
            "reasoning": {"type": "string"},
            "evidence_ids": {"type": "array", "items": {"type": "string", "enum": list(evidence_ids)}},
        },
        "required": ["label", "priority", "confidence", "reasoning", "evidence_ids"],
        "additionalProperties": False,
    }


# --- Trạng thái từng câu hỏi (dựng từ ledger, không qua LLM) ------------------------------------------------


def _usable(entry: Mapping[str, Any]) -> bool:
    """Cùng quy tắc Admissibility với Verifier: FOUND, hoặc NONE khi cửa sổ có log (D2)."""
    if entry["status"] == "FOUND":
        return True
    return entry["status"] == "NONE" and entry.get("host_alert_count_in_window") != 0


def _question_state(q: PlannedQuestion, entries: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    """(YES | NO | UNKNOWN, lý do khi UNKNOWN)."""
    if not q.runnable:
        return "UNKNOWN", f"thiếu {', '.join(q.unresolved)}"
    if not entries:
        return "UNKNOWN", "không có kết quả"
    statuses = {e["status"] for e in entries}
    if statuses & set(_NO_EVIDENCE):
        return "UNKNOWN", ", ".join(sorted(statuses & set(_NO_EVIDENCE)))
    if "FOUND" in statuses:
        return "YES", ""
    if all(_usable(e) for e in entries):
        return "NO", ""
    return "UNKNOWN", "cửa sổ truy vấn không có log, không kết luận được 'không có'"


def build_answers(planned: Sequence[PlannedQuestion], ledger: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    by_q: dict[str, list[Mapping[str, Any]]] = {}
    for e in ledger:
        by_q.setdefault(e["question_id"], []).append(e)
    answers = []
    for q in planned:
        entries = by_q.get(q.question_id, [])
        state, _ = _question_state(q, entries)
        evidence = [e["evidence_id"] for e in entries if state != "UNKNOWN" and _usable(e)]
        answers.append({"question_id": q.question_id, "answer": state, "evidence": evidence})
    return answers


# --- Dựng prompt --------------------------------------------------------------------------------------------


def _render_question(q: PlannedQuestion, entries: Sequence[Mapping[str, Any]]) -> tuple[str, list[str]]:
    """(khối văn bản, id bằng chứng LLM được trích)."""
    state, why = _question_state(q, entries)
    interp = q.interpretation or {}
    lines = [
        f"### {q.question_id} ({'bắt buộc' if q.required else 'tùy chọn'}) | hypothesis: {q.hypothesis}",
        f"Câu hỏi: {q.text}",
    ]
    ids: list[str] = []
    if state == "UNKNOWN":
        lines.append(f"Trạng thái: UNKNOWN ({why}): không có dữ kiện")
    elif state == "NO":
        entry = next(e for e in entries if _usable(e))
        ids.append(entry["evidence_id"])
        lines += [f"Trạng thái: NONE | diễn giải: {interp.get('NONE', '')}",
                  f"- id: {entry['evidence_id']} | không có bản ghi nào (cửa sổ có log)"]
    else:
        groups = group_entries([e for e in entries if e["status"] == "FOUND"])
        lines += [f"Trạng thái: FOUND | diễn giải: {interp.get('FOUND', '')}"]
        for g in groups:
            ids.append(g.evidence_id)
            if g.untrusted and isinstance(g.value, str):
                shown = untrusted_block(g.field, g.value)
            else:
                shown = json.dumps(g.value, ensure_ascii=False)[:VALUE_MAX_CHARS]
            lines.append(f"- id: {g.evidence_id} | field: {g.field} | seen: {g.seen} | value: {shown}")
    return "\n".join(lines), ids


def _render_user(cluster: Mapping[str, Any], blocks: Sequence[str]) -> str:
    signatures = ", ".join(
        untrusted_block("suricata_signature", s) for s in (cluster.get("suricata_signatures") or [])[:5]
    ) or "không có"
    return (
        load_prompt(USER_PROMPT)
        .replace("{{rule_id}}", str(cluster["key"]["rule_id"]))
        .replace("{{alert_count}}", str(cluster.get("alert_count", "?")))
        .replace("{{first_ts}}", str(cluster.get("first_ts", "?")))
        .replace("{{last_ts}}", str(cluster.get("last_ts", "?")))
        .replace("{{signatures}}", signatures)
        .replace("{{questions}}", "\n\n".join(blocks))
    )


# --- Đọc và kiểm đầu ra của LLM -----------------------------------------------------------------------------


def parse_classification(text: str | None, valid_ids: Sequence[str]) -> dict[str, Any]:
    """JSON của LLM → {label, priority | None, confidence, reasoning, evidence_ids}. Raise ValueError nếu sai; không sửa hộ."""
    if not text:
        raise ValueError("không có khối text")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON không hợp lệ: {exc}") from exc
    keys = {"label", "priority", "confidence", "reasoning", "evidence_ids"}
    if not isinstance(data, dict) or set(data) != keys:
        raise ValueError(f"JSON phải là object có đúng các khóa {sorted(keys)}")
    label, priority, confidence = data["label"], data["priority"], data["confidence"]
    reasoning, ids = data["reasoning"], data["evidence_ids"]
    if label not in LABELS:
        raise ValueError(f"label {label!r} ngoài {LABELS}")
    if priority not in (*PRIORITIES, "NONE"):
        raise ValueError(f"priority {priority!r} không hợp lệ")
    if isinstance(confidence, bool) or not isinstance(confidence, int | float) or not 0 <= confidence <= 1:
        raise ValueError(f"confidence {confidence!r} phải là số trong [0, 1]")
    if not isinstance(reasoning, str) or not reasoning.strip():
        raise ValueError("reasoning phải là chuỗi không rỗng")
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids) or len(set(ids)) != len(ids):
        raise ValueError("evidence_ids phải là danh sách chuỗi không trùng")
    unknown = [i for i in ids if i not in set(valid_ids)]
    if unknown:
        raise ValueError(f"evidence_ids có id không có trong bằng chứng: {unknown[:3]}")
    if label != "NEEDS_EVIDENCE" and not ids:
        raise ValueError(f"label {label} không kèm bằng chứng")
    if label == "TP" and priority == "NONE":
        raise ValueError("TP phải có priority")
    return {
        "label": label, "priority": priority if label == "TP" else None, "confidence": float(confidence),
        "reasoning": reasoning.strip()[:REASONING_MAX_CHARS], "evidence_ids": ids,
    }


# --- Verdict ------------------------------------------------------------------------------------------------


def _verdict(cluster: Mapping[str, Any], run_id: str, *, label: str, priority: str | None, confidence: float,
             reasoning: str, evidence_refs: Sequence[str], answers: list[dict[str, Any]],
             unanswered_required: list[str], downgraded_from: str | None = None, model: str | None = None,
             cost_usd: float = 0.0, latency_ms: int = 0) -> dict[str, Any]:
    action = {"type": "none", "requires_approval": "tier1"} if label in ("FP", "BTP") else \
        {"type": "escalate", "requires_approval": "tier2"}
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "cluster_id": cluster["cluster_id"],
        "path": "out_of_family",
        "label": label,
        "priority": priority,
        "confidence": confidence,
        "family": None,
        "policy_version": None,
        "matched_row": None,
        "fact_slots": None,
        "answers": answers,
        "reasoning": reasoning[:4000],
        "evidence_refs": list(evidence_refs),
        "unanswered_required": unanswered_required,
        "recommended_action": action,
        "close_suggestion_allowed": False,  # luôn false ngoài family (plan 3.5)
        "downgraded_from": downgraded_from,
        "verifier": "skipped",  # pipeline ghi pass / fail
        "model": model,
        "cost_usd": round(cost_usd, 8),
        "latency_ms": latency_ms,
        "trace_id": None,
    }


def no_template_verdict(cluster: Mapping[str, Any], *, run_id: str) -> dict[str, Any]:
    """Không có policy và không có template: không có câu hỏi nào để hỏi, nên không có gì để kết luận."""
    verdict = _verdict(
        cluster, run_id, label="NEEDS_EVIDENCE", priority=None, confidence=0.0, answers=[], evidence_refs=[],
        unanswered_required=[],
        reasoning=f"Rule {cluster['key']['rule_id']} không thuộc family nào có policy và chưa có template điều tra "
                  "(templates/): chưa hỏi gì được, chuyển cho analyst.",
    )
    verdict["ne_reason"] = {"code": "NO_TEMPLATE", "slots": [], "rounds": 0}  # R36: chưa điều tra lượt nào
    return verdict


def classify_out_of_family(
    cluster: Mapping[str, Any],
    planned: Sequence[PlannedQuestion],
    ledger: Sequence[Mapping[str, Any]],
    client: JsonLLM | None,
    *,
    run_id: str,
    skills: bool | None = None,
) -> dict[str, Any]:
    """Verdict (`contracts/verdict.json`, path = out_of_family) cho một cụm đã điều tra xong bằng template.

    `planned` và `ledger` là của đúng cụm này. `client = None` thì không gọi LLM (NEEDS_EVIDENCE).
    `skills`: chèn skill `classifier` vào system prompt (M7b); None = theo `TRIAGE_SKILLS`.
    """
    answers = build_answers(planned, ledger)
    by_q: dict[str, list[Mapping[str, Any]]] = {}
    for e in ledger:
        by_q.setdefault(e["question_id"], []).append(e)
    unanswered = [q.question_id for q, a in zip(planned, answers, strict=True) if q.required and a["answer"] == "UNKNOWN"]
    blocks, valid_ids = [], []
    for q in planned:
        block, ids = _render_question(q, by_q.get(q.question_id, []))
        blocks.append(block)
        valid_ids += ids

    def fallback(why: str, **extra: Any) -> dict[str, Any]:
        return _verdict(cluster, run_id, label="NEEDS_EVIDENCE", priority=None, confidence=0.0, answers=answers,
                        evidence_refs=[], unanswered_required=unanswered, reasoning=why, **extra)

    if client is None:
        return fallback("Chưa chạy Classifier (không có LLM); chuyển cho analyst.")
    system = load_prompt(SYSTEM_PROMPT)
    extra = render_skills("classifier") if skills_enabled(skills) else ""
    if extra:
        system = f"{system}\n\n{extra}"
    user, schema = _render_user(cluster, blocks), output_schema(valid_ids)
    started = time.perf_counter()
    cost, model, problems, parsed = 0.0, None, [], None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            reply = client(system, user, schema)
        except TRANSIENT_ERRORS as exc:
            problems.append(f"lần {attempt}: {type(exc).__name__}")
            continue
        except (anthropic.APIError, openai.APIError) as exc:  # xác thực, request hỏng...: thử lại không giúp gì
            raise ClassifierError(f"{cluster['cluster_id']}: LLM {client.provider} lỗi {type(exc).__name__}: {exc}") from exc
        cost += reply_cost(reply, client)
        model = reply.model or client.model
        if reply.stop_reason in ("refusal", "max_tokens"):
            problems.append(f"lần {attempt}: stop_reason={reply.stop_reason}")
            continue
        try:
            parsed = parse_classification(reply.text, valid_ids)
            break
        except ValueError as exc:
            problems.append(f"lần {attempt}: {exc}"[:200])
    latency = round((time.perf_counter() - started) * 1000)
    if parsed is None:
        return fallback("Classifier không trả kết quả hợp lệ (" + "; ".join(problems)[:600] + "); chuyển cho analyst.",
                        model=model, cost_usd=cost, latency_ms=latency)

    label, priority, confidence = parsed["label"], parsed["priority"], parsed["confidence"]
    reasoning, downgraded = "Classifier: " + parsed["reasoning"], None
    found = {h: any(q.hypothesis == h and a["answer"] == "YES" for q, a in zip(planned, answers, strict=True))
             for h in ("benign", "malicious")}
    if label in ("FP", "BTP"):
        gaps = []
        if unanswered:
            gaps.append(f"câu hỏi bắt buộc chưa có dữ kiện ({', '.join(unanswered)})")
        if not found["benign"]:
            gaps.append("chưa có câu hỏi lành tính nào trả FOUND (không thấy dấu hiệu tấn công chưa phải bằng chứng lành tính)")
        if found["malicious"]:
            gaps.append("có câu hỏi hướng tấn công trả FOUND, mâu thuẫn với nhãn lành tính")
        # Câu hướng tấn công tùy chọn chưa có dữ kiện (kể cả bị bỏ vì hết ngân sách) không loại trừ được tấn công.
        open_malicious = [q.question_id for q, a in zip(planned, answers, strict=True)
                          if q.hypothesis == "malicious" and a["answer"] == "UNKNOWN"]
        if open_malicious:
            gaps.append(f"câu hỏi hướng tấn công chưa có dữ kiện ({', '.join(open_malicious)})")
        if any(e["status"] == "SKIPPED_BUDGET" for e in ledger):
            gaps.append("có câu hỏi bị bỏ vì hết ngân sách điều tra")
        if gaps:
            downgraded, label, priority, confidence = label, "NEEDS_EVIDENCE", None, 0.0
            reasoning += " Hạ xuống NEEDS_EVIDENCE: " + "; ".join(gaps) + "."
    return _verdict(cluster, run_id, label=label, priority=priority, confidence=confidence, answers=answers,
                    evidence_refs=parsed["evidence_ids"], unanswered_required=unanswered, reasoning=reasoning,
                    downgraded_from=downgraded, model=model, cost_usd=cost, latency_ms=latency)
