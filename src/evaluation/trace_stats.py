"""Task 5.6: số liệu trace (latency p95, chi phí LLM) cho score.md.

Harness gom các span mà `src.observability.trace` sinh ra trong lúc chạy pipeline (mỗi tool call qua `trace_tool`, mỗi
LLM call qua `trace_llm`), không cần server Langfuse. Có cấu hình LANGFUSE_* thì span vẫn được gửi lên Langfuse như
bình thường: bộ gom chỉ đứng giữa, chép lại latency / cost rồi chuyển tiếp mọi lệnh cho client thật.

Số đo ở đây là theo từng lần gọi (tool call, LLM call). p95 theo từng cụm vẫn lấy từ verdict (bảng Vận hành), vì span
không mang cluster_id.
"""

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from typing import Any

from src.observability import trace as _trace_module

KINDS = {"span": "tool", "generation": "llm"}
# Tool lỗi / quá hạn không ném exception: `src/tools/base.py` trả ToolResult có status ERROR / TIMEOUT và ghi vào output
# của span (#203 mục 1). LLM lỗi thì ném exception, `trace._trace` ghi level ERROR.
ERROR_STATUSES = frozenset({"ERROR", "TIMEOUT"})
# Dung sai khi đối chiếu cost theo trace với cost theo verdict: verdict làm tròn cost từng cụm tới 6 chữ số, nên chỉ cho
# lệch phần làm tròn (#203 mục 5; trước đây là 1%).
COST_TOLERANCE_REL = 0.001
COST_TOLERANCE_ABS_PER_CALL = 1e-6


@dataclass
class Span:
    kind: str  # tool | llm
    name: str
    model: str | None = None
    latency_ms: float | None = None
    cost_usd: float | None = None
    error: bool = False


class _Observation:
    """Chép latency / cost / lỗi từ các lệnh update, rồi chuyển tiếp cho observation thật (nếu có)."""

    def __init__(self, span: Span, inner: Any | None) -> None:
        self._span, self._inner = span, inner

    def update(self, **fields: Any) -> None:
        latency = (fields.get("metadata") or {}).get("latency_ms")
        if latency is not None:
            self._span.latency_ms = float(latency)
        cost = (fields.get("cost_details") or {}).get("total")
        if cost is not None:
            self._span.cost_usd = float(cost)
        output = fields.get("output")
        if fields.get("level") == "ERROR" or (isinstance(output, Mapping) and output.get("status") in ERROR_STATUSES):
            self._span.error = True
        if self._inner is not None:
            self._inner.update(**fields)


class TraceCollector:
    """Client giả lập giao diện Langfuse mà `trace._trace` dùng (`start_as_current_observation`, `flush`)."""

    def __init__(self, inner: Any | None = None) -> None:
        self.inner = inner
        self.spans: list[Span] = []

    @contextmanager
    def start_as_current_observation(self, **fields: Any) -> Iterator[_Observation]:
        span = Span(kind=KINDS.get(fields.get("as_type", ""), "tool"), name=fields.get("name", "?"),
                    model=fields.get("model"))
        self.spans.append(span)
        if self.inner is None:
            yield _Observation(span, None)
            return
        with self.inner.start_as_current_observation(**fields) as real:
            yield _Observation(span, real)

    def flush(self) -> None:
        if self.inner is not None:
            self.inner.flush()


@contextmanager
def collect_traces() -> Iterator[TraceCollector]:
    """Trong khối `with`, mọi span của tool / LLM được chép vào collector.spans. Ra khỏi khối thì trả lại client cũ."""
    original = _trace_module._get_client
    collector = TraceCollector(original())
    _trace_module._get_client = lambda: collector
    try:
        yield collector
    finally:
        _trace_module._get_client = original
        collector.flush()


def _percentile(values: Sequence[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))]


def summarize(spans: Sequence[Span], alerts: int) -> dict[str, Any]:
    """Theo từng loại (tool / llm): số lần gọi, số lỗi, latency p50 / p95; với LLM thêm tổng cost và USD / 1.000 alert."""
    out: dict[str, Any] = {"alerts": alerts}
    for kind in ("tool", "llm"):
        group = [s for s in spans if s.kind == kind]
        lat = [s.latency_ms for s in group if s.latency_ms is not None]
        costed = [s.cost_usd for s in group if s.cost_usd is not None]
        names: dict[str, list[float]] = {}
        name_errors: dict[str, int] = {}
        for s in group:
            names.setdefault(s.name, [])
            name_errors[s.name] = name_errors.get(s.name, 0) + s.error
            if s.latency_ms is not None:
                names[s.name].append(s.latency_ms)
        out[kind] = {
            "calls": len(group),
            "errors": sum(s.error for s in group),
            "p50_ms": _percentile(lat, 0.50),
            "p95_ms": _percentile(lat, 0.95),
            "cost_usd": sum(costed) if costed else None,
            "missing_cost": len(group) - len(costed),  # lời gọi không ghi được cost (#203 mục 4)
            "by_name": {n: {"calls": sum(1 for s in group if s.name == n), "errors": name_errors[n],
                            "p95_ms": _percentile(v, 0.95)} for n, v in sorted(names.items())},
        }
    cost = out["llm"]["cost_usd"]
    out["llm"]["usd_per_1k_alerts"] = cost / alerts * 1000 if cost is not None and alerts else None
    return out


def _ms(value: float | None) -> str:
    if value is None:
        return "—"
    return f"{value:,.0f} ms" if value >= 10 else (f"{value:.1f} ms" if value >= 1 else f"{value:.2f} ms")


def _usd(value: float | None) -> str:
    return "—" if value is None else f"${value:.4f}"


def render(summary: Mapping[str, Any], verdict_cost_usd: float | None) -> str:
    """Mục "Trace (5.6)" nối vào cuối score.md."""
    tool, llm = summary["tool"], summary["llm"]
    lines = [
        "## Trace (5.6)",
        "",
        "Số đo lấy từ span của `src/observability/trace.py` trong lần chạy này: mỗi tool call một span, mỗi LLM call "
        "một span (cũng là những span được gửi lên Langfuse khi có cấu hình LANGFUSE_*). Latency ở đây tính theo "
        "từng lần gọi; p95 theo từng cụm ở bảng Vận hành phía trên.",
        "",
        "| Loại | Số lần gọi | Lỗi | Latency p50 | Latency p95 | Chi phí | USD / 1.000 alert |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| Tool call | {tool['calls']:,} | {tool['errors']} | {_ms(tool['p50_ms'])} | {_ms(tool['p95_ms'])} | — | — |",
        f"| LLM call | {llm['calls']:,} | {llm['errors']} | {_ms(llm['p50_ms'])} | {_ms(llm['p95_ms'])} | "
        f"{_usd(llm['cost_usd'])} | {_usd(llm['usd_per_1k_alerts'])} |",
        "",
    ]
    lines.append(f"> {reconcile(llm, verdict_cost_usd)}")
    if tool["by_name"]:
        lines += ["", "| Tool | Số lần gọi | Lỗi (status ERROR / TIMEOUT) | p95 |", "| --- | ---: | ---: | ---: |"]
        lines += [f"| `{n}` | {v['calls']:,} | {v['errors']:,} | {_ms(v['p95_ms'])} |" for n, v in tool["by_name"].items()]
    return "\n".join(lines) + "\n"


def reconcile(llm: Mapping[str, Any], verdict_cost_usd: float | None) -> str:
    """Dòng đối chiếu cost LLM theo trace với cost theo verdict. Luôn có một dòng (#203 mục 2-4): thiếu số ở một bên
    hoặc một bên bằng 0 mà bên kia > 0 thì báo, không im lặng."""
    calls, missing = llm["calls"], llm.get("missing_cost", 0)
    trace_cost, verdict = llm["cost_usd"], verdict_cost_usd
    if calls == 0:
        if verdict:
            return (f"Đối chiếu: không có span LLM nào nhưng verdict ghi chi phí {_usd(verdict)} "
                    "(LỆCH, cần kiểm: trace không ghi được LLM call).")
        return "Không có LLM call: chi phí LLM theo trace là $0."
    if missing:
        return (f"Đối chiếu: {missing}/{calls} lời gọi LLM không có cost trong trace; tổng theo trace "
                f"{_usd(trace_cost)}, theo verdict {_usd(verdict)} (THIẾU cost, không kết luận được).")
    if verdict is None:
        return f"Đối chiếu: tổng cost theo trace {_usd(trace_cost)}, verdict không ghi chi phí (THIẾU cost, cần kiểm)."
    tolerance = max(COST_TOLERANCE_ABS_PER_CALL * calls, COST_TOLERANCE_REL * verdict)
    same = abs(trace_cost - verdict) <= tolerance
    return (f"Đối chiếu: tổng cost theo trace {_usd(trace_cost)}, theo verdict {_usd(verdict)}, dung sai "
            f"{COST_TOLERANCE_REL:.1%} ({'khớp' if same else 'LỆCH, cần kiểm'}).")


def span_dicts(spans: Sequence[Span]) -> list[dict[str, Any]]:
    return [asdict(s) for s in spans]
