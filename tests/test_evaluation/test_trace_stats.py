"""Task 5.6: harness gom span trace (tool / LLM) và ghi latency p95, chi phí vào score.md."""

import json

import pytest

from src.evaluation import harness, trace_stats
from src.evaluation.harness import Prediction, run
from src.observability import trace
from src.observability.trace import trace_llm, trace_tool


class FakeObservation:
    def __init__(self):
        self.updates = []

    def update(self, **fields):
        self.updates.append(fields)


class FakeLangfuse:
    """Client Langfuse giả: ghi lại observation nhận được để kiểm bộ gom có chuyển tiếp không."""

    def __init__(self):
        self.observations, self.flushed = [], 0

    def start_as_current_observation(self, **fields):
        obs = FakeObservation()
        obs.fields = fields
        self.observations.append(obs)

        class _Ctx:
            def __enter__(self):
                return obs

            def __exit__(self, *exc):
                return False

        return _Ctx()

    def flush(self):
        self.flushed += 1


@pytest.fixture
def no_langfuse(monkeypatch):
    monkeypatch.setattr(trace, "_get_client", lambda: None)


def _llm_call(cost):
    with trace_llm("triage_json_llm", model="m", prompt={"redacted": True}) as t:
        t.update(usage={"input": 10, "output": 2}, cost_usd=cost)


def test_collector_records_tool_and_llm_spans_without_langfuse(no_langfuse):
    with trace_stats.collect_traces() as c:
        with trace_tool("log_search", query={"template_id": "x", "query_hash": "h"}):
            pass
        _llm_call(0.002)
    assert [(s.kind, s.name) for s in c.spans] == [("tool", "log_search"), ("llm", "triage_json_llm")]
    assert all(s.latency_ms is not None for s in c.spans) and c.spans[1].cost_usd == 0.002
    assert trace._get_client() is None  # ra khỏi khối thì trả lại client cũ


def test_collector_still_sends_spans_to_real_langfuse(monkeypatch):
    real = FakeLangfuse()
    monkeypatch.setattr(trace, "_get_client", lambda: real)
    with trace_stats.collect_traces() as c:
        _llm_call(0.5)
    assert len(c.spans) == 1 and len(real.observations) == 1
    assert {"total": 0.5} in [u.get("cost_details") for u in real.observations[0].updates]
    assert real.flushed == 1


def test_error_span_is_counted(no_langfuse):
    with trace_stats.collect_traces() as c, pytest.raises(ValueError):
        with trace_tool("related_alerts", query={"template_id": "x", "query_hash": "h"}):
            raise ValueError("boom")
    s = trace_stats.summarize(c.spans, alerts=10)
    assert s["tool"]["calls"] == 1 and s["tool"]["errors"] == 1


def test_summary_p95_and_cost_per_1k_alerts():
    spans = [trace_stats.Span("tool", "log_search", latency_ms=float(i)) for i in range(1, 101)]
    spans += [trace_stats.Span("llm", "x", latency_ms=1000.0, cost_usd=0.01) for _ in range(4)]
    s = trace_stats.summarize(spans, alerts=2000)
    assert s["tool"]["p95_ms"] == 95.0 and s["tool"]["by_name"]["log_search"]["calls"] == 100
    assert s["llm"]["cost_usd"] == pytest.approx(0.04) and s["llm"]["usd_per_1k_alerts"] == pytest.approx(0.02)


@pytest.mark.parametrize("verdict_cost, word", [(0.04, "khớp"), (0.08, "LỆCH")])
def test_render_cross_checks_trace_cost_with_verdict_cost(verdict_cost, word):
    s = trace_stats.summarize([trace_stats.Span("llm", "x", latency_ms=10.0, cost_usd=0.04)], alerts=100)
    assert f"({word}" in trace_stats.render(s, verdict_cost)


def test_render_without_llm_says_cost_is_zero():
    s = trace_stats.summarize([trace_stats.Span("tool", "log_search", latency_ms=0.5)], alerts=1)
    text = trace_stats.render(s, 0.0)
    assert "| LLM call | 0 |" in text and "chi phí LLM theo trace là $0" in text


def test_harness_writes_trace_section_and_json(tmp_path, monkeypatch, no_langfuse):
    """Pipeline (giả) gọi tool / LLM có trace: score.md có mục Trace (5.6), trace.json ghi tóm tắt."""
    labels = tmp_path / "l1.csv"
    labels.write_text("cluster_id,rule_id,primary_label,attack_steps\ncl-x-1,31101,MALICIOUS,dirb\n", encoding="utf-8")
    monkeypatch.setitem(harness.LABELS_PATH, "dev", labels)
    clusters = tmp_path / "dev.jsonl"
    clusters.write_text(json.dumps({"cluster_id": "cl-x-1", "split": "dev", "key": {"rule_id": "31101"},
                                    "alert_count": 10, "suricata_signatures": []}) + "\n", encoding="utf-8")

    def fake_pipeline(config, split, clusters_path, norm_dir, out_dir, *, scope, allow_test=False):
        for _ in range(3):
            with trace_tool("log_search", query={"template_id": "x", "query_hash": "h"}):
                pass
        _llm_call(0.003)
        return [Prediction("cl-x-1", "31101", "TP", priority="HIGH", family="web_scan", latency_ms=5,
                           cost_usd=0.003, alert_count=10)]

    monkeypatch.setattr(harness, "predict_pipeline", fake_pipeline)
    out = run("D", "dev", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path / "result")
    text = (out / "score.md").read_text(encoding="utf-8")
    assert "## Trace (5.6)" in text and "| Tool call | 3 | 0 |" in text and "(khớp)" in text
    summary = json.loads((out / "trace.json").read_text(encoding="utf-8"))
    assert summary["tool"]["calls"] == 3 and summary["llm"]["cost_usd"] == pytest.approx(0.003)


# --- #203: lỗi tool qua status, đối chiếu cost luôn có dòng -------------------------------------------------------


@pytest.mark.parametrize("status, error", [("ERROR", 1), ("TIMEOUT", 1), ("FOUND", 0), ("NONE", 0)])
def test_tool_error_status_is_counted_without_exception(no_langfuse, status, error):
    """Tool lỗi / quá hạn không ném exception: src/tools/base.py ghi status vào output của span."""
    with trace_stats.collect_traces() as c:
        with trace_tool("log_search", query={"template_id": "x", "query_hash": "h"}) as t:
            t.update(output={"status": status, "total_hits": 0})
    assert trace_stats.summarize(c.spans, alerts=1)["tool"]["errors"] == error


def _llm_summary(*costs):
    return trace_stats.summarize([trace_stats.Span("llm", "x", latency_ms=10.0, cost_usd=c) for c in costs], alerts=100)


def test_no_llm_span_but_verdict_has_cost_is_flagged():
    s = trace_stats.summarize([trace_stats.Span("tool", "log_search", latency_ms=0.5)], alerts=1)
    text = trace_stats.render(s, 0.5)
    assert "không có span LLM nào nhưng verdict ghi chi phí $0.5000" in text and "LỆCH" in text
    assert "là $0" not in text


@pytest.mark.parametrize("verdict_cost", [None, 0.0])
def test_no_llm_and_no_verdict_cost_says_zero(verdict_cost):
    s = trace_stats.summarize([], alerts=1)
    assert "Không có LLM call: chi phí LLM theo trace là $0." in trace_stats.render(s, verdict_cost)


def test_llm_spans_without_any_cost_are_reported():
    text = trace_stats.render(_llm_summary(None, None), 0.04)
    assert "2/2 lời gọi LLM không có cost" in text and "THIẾU cost" in text and "khớp" not in text


def test_one_call_missing_cost_is_not_called_a_match():
    """Hai lời gọi, một thiếu cost: tổng theo trace có thể trùng tổng verdict, nhưng không được ghi 'khớp'."""
    s = _llm_summary(0.04, None)
    assert s["llm"]["missing_cost"] == 1
    text = trace_stats.render(s, 0.04)
    assert "1/2 lời gọi LLM không có cost" in text and "khớp" not in text


def test_verdict_without_cost_is_reported():
    assert "verdict không ghi chi phí (THIẾU cost" in trace_stats.render(_llm_summary(0.04), None)


@pytest.mark.parametrize("trace_cost, verdict_cost, word", [
    (100.05, 100.0, "khớp"),  # trong 0,1%
    (100.9, 100.0, "LỆCH"),  # 0,9%: trước đây (dung sai 1%) vẫn ra "khớp"
    (0.002, 0.002001, "khớp"),  # lệch do làm tròn 6 chữ số
])
def test_cost_tolerance_is_tight_and_stated(trace_cost, verdict_cost, word):
    text = trace_stats.render(_llm_summary(trace_cost), verdict_cost)
    assert f"({word}" in text and "dung sai 0.1%" in text
