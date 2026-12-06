"""Hiển thị một lần triage cho người xem demo: câu hỏi → bằng chứng → slot → dòng entailment → verdict.

Giá trị lấy từ log (trường untrusted: url, user_agent…) do kẻ tấn công kiểm soát. Khi in ra terminal chúng bị:
loại ký tự điều khiển (chống chuỗi escape làm sai lệch màn hình), cắt độ dài, và gắn nhãn `(untrusted)`.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Mapping, Sequence
from typing import Any

from src.agents.triage.pipeline import ClusterTrace
from src.agents.triage.planner import PlannedQuestion


def use_utf8_output() -> None:
    """Ép stdout / stderr sang UTF-8. Trên Windows, in tiếng Việt qua pipe hoặc `> file` mà không đặt
    PYTHONIOENCODING thì Python dùng cp1252 và sập với UnicodeEncodeError, kể cả `--help`."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)  # luồng giả của pytest không có
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


SHOW_VALUE_CHARS = 70
SHOW_RECORDS = 2
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def safe_text(value: Any, limit: int = SHOW_VALUE_CHARS) -> str:
    text = _CONTROL.sub("?", str(value))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _question_lines(q: PlannedQuestion, entries: Sequence[Mapping[str, Any]], status: str) -> list[str]:
    head = f"  {q.question_id}  {q.text}"
    if not q.runnable:
        return [head, f"      không hỏi được: thiếu {', '.join(q.unresolved)}  → UNRESOLVED"]
    if status == "SKIPPED_BUDGET":
        return [head, f"      {q.tool}/{q.query_template}  → SKIPPED_BUDGET (hết ngân sách điều tra, chưa hỏi)"]
    found = [e for e in entries if e["status"] == "FOUND"]
    count = f"{len(found)} bản ghi" if status == "FOUND" else "không có kết quả"
    window = entries[0].get("host_alert_count_in_window") if entries else None
    suffix = f", {window} alert trong cửa sổ truy vấn" if window is not None else ""
    lines = [head, f"      {q.tool}/{q.query_template}  → {status} ({count}{suffix})"]
    for e in found[:SHOW_RECORDS]:
        tag = " (untrusted)" if e["untrusted"] else ""
        lines.append(f"      {e['evidence_id']}  {e['source']['field']} = {safe_text(e['value'])!r}{tag}")
    if len(found) > SHOW_RECORDS:
        lines.append(f"      … và {len(found) - SHOW_RECORDS} bản ghi khác trong ledger")
    return lines


def format_trace(trace: ClusterTrace) -> str:
    c, p, v = trace.cluster, trace.policy, trace.verdict
    by_question: dict[str, list[Mapping[str, Any]]] = {}
    for e in trace.investigation.ledger:
        by_question.setdefault(e["question_id"], []).append(e)
    scope = f"family {p['family']}@{p['version']}" if p else (
        f"ngoài family, template {trace.template['template_id']}@{trace.template['version']}" if trace.template
        else "ngoài family, chưa có template")
    out = [f"=== {c['cluster_id']} | rule {c['key']['rule_id']} | {c['alert_count']} alert | {scope} ===",
           "Câu hỏi và bằng chứng:"]
    for q in trace.planned:
        out += _question_lines(q, by_question.get(q.question_id, []), trace.investigation.statuses[q.question_id])
    if p:
        out.append("Slot:")
        for name, fill in trace.fills.items():
            cited = f"  [{', '.join(fill.evidence)}]" if fill.evidence else ""
            out.append(f"  {name} = {fill.value}{cited}")
        d = trace.decision
        out.append(f"Entailment: dòng {d.matched_row}" + (f" ({d.note})" if d.note else ""))
    else:
        out.append(f"Classifier: độ tin cậy {v['confidence']}")
    label = v["label"] + (f" / {v['priority']}" if v["priority"] else "")
    problems = trace.verifier.problems if trace.verifier else []
    verifier = v["verifier"] + (f" ({len(problems)} vấn đề)" if problems else "")
    out.append(
        f"Verdict: {label} | Verifier: {verifier} | "
        f"gợi ý đóng: {'có' if v['close_suggestion_allowed'] else 'không'} | "
        f"hành động: {v['recommended_action']['type']} ({v['recommended_action']['requires_approval']})"
    )
    if v["downgraded_from"]:
        out.append(f"  Hạ từ {v['downgraded_from']}: {'; '.join(problems)[:300] or v['reasoning'][-200:]}")
    if v["unanswered_required"]:
        out.append(f"  Câu hỏi bắt buộc chưa trả lời: {', '.join(v['unanswered_required'])}")
    return "\n".join(out)
