"""Investigation (MVP 6.5): chạy từng câu hỏi bằng tool chỉ đọc và ghi evidence ledger.

Ledger chỉ chứa dữ kiện lấy từ ToolResult (D3): mỗi record của ToolResult thành một EvidenceEntry; ToolResult có
status khác FOUND thành đúng một entry với `source = null`, `value = null`. Không trường nào do LLM sinh, nên
Verifier đối chiếu được 100%.

Câu hỏi chưa chạy được (placeholder rỗng, D6) không gọi tool và không có entry; slot của nó là UNRESOLVED.
Lỗi lập trình (sai tên template, sai tham số) làm tool raise và đi thẳng lên: không đổi thành "không có X".
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from src.agents.triage.budget import Budget
from src.agents.triage.contracts import validate
from src.agents.triage.planner import PlannedQuestion
from src.tools.base import DEFAULT_TIMEOUT_S, ToolContext, query_hash
from src.tools.base import run as run_tool

SCHEMA_VERSION = "1"


class Toolbox(Protocol):
    def run(self, tool: str, query_template: str, params: Mapping[str, Any]) -> dict[str, Any]:
        """Trả ToolResult (contracts/tool_result.json)."""
        ...


class ContextToolbox:
    """Toolbox thật: gọi `src.tools.base.run` với ngữ cảnh (store alert, CMDB) của một kịch bản."""

    def __init__(self, ctx: ToolContext, *, timeout_s: float = DEFAULT_TIMEOUT_S) -> None:
        self.ctx = ctx
        self.timeout_s = timeout_s

    def run(self, tool: str, query_template: str, params: Mapping[str, Any]) -> dict[str, Any]:
        return run_tool(tool, query_template, params, self.ctx, timeout_s=self.timeout_s)


class EvidenceIds:
    """Sinh `ev-0001, ev-0002…` duy nhất trong một run (D7), dùng chung giữa các cụm của run đó."""

    def __init__(self, start: int = 1) -> None:
        self._next = start

    def next(self) -> str:
        value = f"ev-{self._next:04d}"
        self._next += 1
        return value


@dataclass
class Investigation:
    ledger: list[dict[str, Any]] = field(default_factory=list)
    # question_id → status của tool (FOUND / NONE / ERROR / TIMEOUT), "SKIPPED_BUDGET" khi hết ngân sách,
    # hoặc "UNRESOLVED" khi không chạy được.
    statuses: dict[str, str] = field(default_factory=dict)
    # Ngân sách đã dùng (R36): lượt 2 tiếp tục bộ đếm của lượt 1 thay vì bắt đầu lại 8 câu / 12 call / 20 giây.
    asked: int = 0
    calls: int = 0
    elapsed_s: float = 0.0


def budget_allows(investigation: Investigation, budget: Budget, questions: int) -> bool:
    """Còn đủ ngân sách cho thêm `questions` câu hỏi chạy được (mỗi câu một tool call) không. Dùng trước khi mở lượt 2: nếu không đủ
    thì KHÔNG bắt đầu (không ghi SKIPPED_BUDGET cho câu chưa hỏi), vì lượt 2 chỉ để thêm bằng chứng, không phải điều kiện bắt buộc."""
    return (
        budget.max_questions - investigation.asked >= questions
        and budget.max_tool_calls - investigation.calls >= questions
        and investigation.elapsed_s < budget.max_seconds
    )


_ERROR_PATTERNS = (  # (mã, regex trên thông điệp lỗi của tool đã hạ chữ thường); thứ tự là thứ tự ưu tiên
    ("TOO_MANY_RESULTS", re.compile(r"quá \d+|nhiều hơn \d+")),
    ("WINDOW_OUTSIDE_DATA", re.compile(r"vượt .{0,40}dữ liệu|trước (?:khoảng )?dữ liệu")),
    ("MISSING_FIELD", re.compile(r"thiếu")),
)


def classify_error(message: str | None) -> str:
    """Mã loại lỗi cho `error_code` của EvidenceEntry (contracts/evidence.json) từ thông điệp lỗi của tool. Phân loại theo mẫu chữ, không
    chắc chắn: không khớp mẫu nào thì OTHER. Chỉ trả mã, không bao giờ trả lại thông điệp (có thể kèm id bản ghi)."""
    text = (message or "").lower()
    return next((code for code, rx in _ERROR_PATTERNS if rx.search(text)), "OTHER")


# Thông điệp lỗi của tool khi cửa sổ vượt khoảng dữ liệu (src/tools/related_alerts.py), dạng:
#   "cửa sổ [lo, hi) vượt khoảng dữ liệu đã thu thập [data_lo, data_hi]: ..."  (isoformat, có múi giờ)
_WINDOW_RX = re.compile(
    r"\[(?P<lo>[^,\]\)]+), (?P<hi>[^,\]\)]+)\) vượt khoảng dữ liệu đã thu thập \[(?P<dlo>[^,\]]+), (?P<dhi>[^\]]+)\]"
)


def window_complete_at(message: str | None) -> str | None:
    """Thời điểm (UTC, `YYYY-MM-DDTHH:MM:SSZ`) dữ liệu phải thu tới thì câu hỏi trả lời được, NẾU cửa sổ chỉ vượt CUỐI khoảng dữ liệu đã thu.

    None khi: không đọc được thông điệp; cửa sổ vượt cả phía ĐẦU (bắt đầu trước khi thu thập: chờ không giúp được, cần dữ liệu lịch sử); hoặc không
    vượt cuối. Chỉ đọc mốc thời gian, không trả lại thông điệp (có thể kèm id bản ghi)."""
    match = _WINDOW_RX.search(message or "")
    if match is None:
        return None
    try:
        lo, hi, data_lo, data_hi = (datetime.fromisoformat(match.group(k)) for k in ("lo", "hi", "dlo", "dhi"))
    except ValueError:
        return None
    if lo < data_lo or hi <= data_hi:
        return None
    hi = hi.astimezone(UTC)
    if hi.microsecond:  # làm tròn LÊN giây: làm tròn xuống thì mốc có thể đến trước khi dữ liệu thật sự tới `hi` (Codex review PR-C3: kết luận lại quá sớm)
        hi += timedelta(seconds=1) - timedelta(microseconds=hi.microsecond)
    return hi.strftime("%Y-%m-%dT%H:%M:%SZ")


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _entries(
    q: PlannedQuestion, result: Mapping[str, Any], *, run_id: str, cluster_id: str, ids: EvidenceIds, at: str
) -> list[dict[str, Any]]:
    base = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "cluster_id": cluster_id,
        "question_id": q.question_id,
        "tool": result["tool"],
        "query_template": result["template_id"],  # R6: EvidenceEntry.query_template = ToolResult.template_id
        "params": dict(result["params"]),
        "status": result["status"],
        "host_alert_count_in_window": result["host_alert_count_in_window"],
        "query_hash": result["query_hash"],
        "retrieved_at": at,
    }
    if result["status"] == "ERROR":
        base["error_code"] = classify_error(result.get("error"))
        if base["error_code"] == "WINDOW_OUTSIDE_DATA" and (complete := window_complete_at(result.get("error"))):
            base["window_complete_at"] = complete  # R43: chờ dữ liệu thu tới mốc này là câu hỏi trả lời được
    if result["status"] != "FOUND":
        return [{**base, "evidence_id": ids.next(), "source": None, "value": None, "untrusted": False}]
    return [
        {
            **base,
            "evidence_id": ids.next(),
            "source": {"index": r["index"], "doc_id": r["doc_id"], "field": r["field"]},
            "value": r["value"],
            "untrusted": r["untrusted"],
        }
        for r in result["records"]
    ]


def _skipped_entry(q: PlannedQuestion, *, run_id: str, cluster_id: str, ids: EvidenceIds, at: str) -> dict[str, Any]:
    """Câu hỏi bị bỏ vì hết ngân sách: không gọi tool, không có bằng chứng (như ERROR / TIMEOUT)."""
    assert q.params is not None  # chỉ câu runnable mới tốn ngân sách
    return {
        "schema_version": SCHEMA_VERSION,
        "evidence_id": ids.next(),
        "run_id": run_id,
        "cluster_id": cluster_id,
        "question_id": q.question_id,
        "tool": q.tool,
        "query_template": q.query_template,
        "params": dict(q.params),
        "status": "SKIPPED_BUDGET",
        "source": None,
        "value": None,
        "host_alert_count_in_window": None,
        "untrusted": False,
        "query_hash": query_hash(q.tool, q.query_template, q.params),
        "retrieved_at": at,
    }


def investigate(
    planned: Sequence[PlannedQuestion],
    toolbox: Toolbox,
    *,
    run_id: str,
    cluster_id: str,
    ids: EvidenceIds | None = None,
    budget: Budget = Budget(),
    clock: Callable[[], float] = time.monotonic,
    resume: Investigation | None = None,
) -> Investigation:
    """Chạy `planned` và ghi ledger. `resume` (R36): kết quả lượt 1; lượt 2 nối tiếp ledger và bộ đếm ngân sách của nó, không reset."""
    ids = ids or EvidenceIds()
    prior = resume or Investigation()
    out = Investigation(
        ledger=list(prior.ledger), statuses=dict(prior.statuses), asked=prior.asked, calls=prior.calls, elapsed_s=prior.elapsed_s
    )
    at = _now()
    started = clock() - prior.elapsed_s
    asked, calls = prior.asked, prior.calls
    for q in planned:
        if not q.runnable:
            out.statuses[q.question_id] = "UNRESOLVED"
            continue
        assert q.params is not None  # runnable
        if asked >= budget.max_questions or calls >= budget.max_tool_calls or clock() - started >= budget.max_seconds:
            entry = _skipped_entry(q, run_id=run_id, cluster_id=cluster_id, ids=ids, at=at)
            errors = validate(entry, "evidence")
            if errors:
                raise ValueError(f"{q.question_id}: EvidenceEntry sai hợp đồng: {errors[:3]}")
            out.ledger.append(entry)
            out.statuses[q.question_id] = "SKIPPED_BUDGET"
            continue
        asked += 1
        calls += 1
        result = toolbox.run(q.tool, q.query_template, q.params)
        errors = validate(result, "tool_result")
        if errors:
            raise ValueError(f"{q.question_id}: ToolResult sai hợp đồng: {errors[:3]}")
        if (result["tool"], result["template_id"]) != (q.tool, q.query_template):
            raise ValueError(f"{q.question_id}: tool trả {result['tool']}/{result['template_id']}, hỏi {q.tool}/{q.query_template}")
        entries = _entries(q, result, run_id=run_id, cluster_id=cluster_id, ids=ids, at=at)
        for entry in entries:
            entry_errors = validate(entry, "evidence")
            if entry_errors:
                raise ValueError(f"{q.question_id}: EvidenceEntry sai hợp đồng: {entry_errors[:3]}")
        out.ledger.extend(entries)
        out.statuses[q.question_id] = result["status"]
    out.asked, out.calls, out.elapsed_s = asked, calls, clock() - started
    return out
