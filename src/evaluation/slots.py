"""Task 7b.2: so slot do LLM điền theo provider trên dev.

    python -m src.evaluation.slots --provider local [--skills] [--limit 20]

Chạy pipeline D trên một mẫu cụm thuộc family của dev, Fact Extractor dùng LLM của `--provider` (chế độ `llm`, tin LLM
sau các kiểm tra của `llm_facts`). Mỗi slot LLM điền được so với bộ trích tất định (`facts.EXTRACTORS`): chưa có gold
answer (task 2.9) nên bộ tất định là mốc. Ghi `result/slots-<provider>[-skills]-dev@<sha>.md` (+ `.jsonl` từng slot):

- độ khớp slot với bộ tất định, theo từng slot;
- JSON hợp lệ: câu trả lời parse được và có đúng hai khóa `value`, `evidence_ids`;
- trích dẫn hợp lệ: `value` thuộc tập cho phép, mọi id có trong bằng chứng, không trùng, có id khi không UNRESOLVED;
- latency p50 / p95 mỗi lời gọi, chi phí.

Chỉ dev (không bao giờ đọc val / test): đây là số mốc để chọn model / skill (7b.3), không phải số eval.
Gọi LLM thật tốn phí với provider anthropic / openai: `--provider` bắt buộc, mặc định chỉ 20 cụm.
"""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from src.agents.triage.entailment import UNRESOLVED
from src.agents.triage.llm_clients import LLMReply, reply_cost
from src.agents.triage.llm_facts import LLMFactExtractor

SPLIT = "dev"
DEFAULT_LIMIT = 20
PROVIDERS = ("anthropic", "openai", "local")


@dataclass
class Call:
    """Một lời gọi LLM, kiểm độc lập với `parse_answer` dựa trên schema đã gửi."""

    json_ok: bool
    cite_ok: bool
    latency_ms: float
    cost_usd: float
    stop_reason: str | None = None
    problem: str | None = None


def check_reply(text: str | None, schema: Mapping[str, Any]) -> tuple[bool, bool, str | None]:
    """(JSON hợp lệ, trích dẫn hợp lệ, lý do sai). Trích dẫn chỉ xét khi JSON hợp lệ."""
    try:
        data = json.loads(text or "")
    except json.JSONDecodeError:
        return False, False, "JSON không parse được"
    if not isinstance(data, dict) or set(data) != {"value", "evidence_ids"}:
        return False, False, "sai khóa (cần đúng value, evidence_ids)"
    props = schema["properties"]
    values, ids = set(props["value"]["enum"]), set(props["evidence_ids"]["items"]["enum"])
    value, got = data["value"], data["evidence_ids"]
    if value not in values:
        return True, False, f"value {value!r} ngoài tập cho phép"
    if not isinstance(got, list) or not all(isinstance(i, str) for i in got):
        return True, False, "evidence_ids không phải danh sách chuỗi"
    if len(set(got)) != len(got):
        return True, False, "evidence_ids có id trùng"
    if set(got) - ids:
        return True, False, "evidence_ids có id không có trong bằng chứng"
    if value != UNRESOLVED and not got:
        return True, False, "có giá trị nhưng không kèm id bằng chứng"
    return True, True, None


class RecordingLLM:
    """Bọc một JsonLLM: chuyển tiếp lời gọi, ghi lại từng lời gọi (Call). Lỗi mạng / API vẫn raise như cũ."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.calls: list[Call] = []

    def __getattr__(self, name: str) -> Any:  # provider, model, effort, giá token...
        return getattr(self.inner, name)

    def __call__(self, system: str, user: str, schema: Mapping[str, Any]) -> LLMReply:
        started = time.perf_counter()
        reply = self.inner(system, user, schema)
        latency = (time.perf_counter() - started) * 1000
        if reply.stop_reason in ("refusal", "max_tokens"):
            ok_json, ok_cite, problem = False, False, f"stop_reason={reply.stop_reason}"
        else:
            ok_json, ok_cite, problem = check_reply(reply.text, schema)
        self.calls.append(Call(ok_json, ok_cite, latency, reply_cost(reply, self.inner), reply.stop_reason, problem))
        return reply


@dataclass
class SlotRow:
    cluster_id: str
    question_id: str
    slot: str
    deterministic: str | None  # None: bộ tất định không kết luận được
    llm: str | None  # None: slot UNRESOLVED (LLM trả UNRESOLVED hoặc câu trả lời bị loại)
    failed: bool  # câu trả lời bị loại (JSON hỏng, id lạ, lỗi mạng sau khi thử lại...)


class RecordingExtractor(LLMFactExtractor):
    """Fact Extractor LLM ghi lại từng slot: giá trị LLM và giá trị bộ tất định trên cùng bằng chứng."""

    def __init__(self, llm: Any, *, skills: bool | None = None) -> None:
        super().__init__(llm, checked=False, skills=skills)
        self.cluster_id = "?"
        self.rows: list[SlotRow] = []

    def extract(self, q, entries, slot, deterministic):  # noqa: ANN001, ANN201 - cùng chữ ký lớp cha
        det = deterministic(entries) if deterministic is not None else None
        failed_before = self.stats.failed_calls
        got = super().extract(q, entries, slot, deterministic)
        self.rows.append(SlotRow(self.cluster_id, q.question_id, q.slot, det[0] if det else None,
                                 got[0] if got else None, self.stats.failed_calls > failed_before))
        return got


def measure(cluster_ids: Sequence[str], env: Any, extractor: RecordingExtractor) -> list[float]:
    """Chạy pipeline từng cụm với `extractor` (đã gắn vào env). Trả latency (ms) mỗi cụm."""
    from src.agents.triage.pipeline import run

    env.fact_extractor = extractor
    latencies = []
    for cid in cluster_ids:
        extractor.cluster_id = cid
        started = time.perf_counter()
        run(cid, env)
        latencies.append((time.perf_counter() - started) * 1000)
    return latencies


def _pct(values: Sequence[float], q: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    return s[min(len(s) - 1, max(0, round(q * (len(s) - 1))))]


def summarize(rows: Sequence[SlotRow], calls: Sequence[Call], alerts: int) -> dict[str, Any]:
    comparable = [r for r in rows if r.deterministic is not None]
    per_slot: dict[str, Counter] = defaultdict(Counter)
    for r in rows:
        c = per_slot[r.slot]
        c["slots"] += 1
        if r.failed:
            c["failed"] += 1
        elif r.llm is None:
            c["unresolved"] += 1
        if r.deterministic is not None:
            c["comparable"] += 1
            c["match" if r.llm == r.deterministic else "mismatch"] += 1
    json_ok = [c for c in calls if c.json_ok]
    cost = sum(c.cost_usd for c in calls)
    return {
        "slots": len(rows),
        "comparable": len(comparable),
        "match": sum(r.llm == r.deterministic for r in comparable),
        "unresolved": sum(r.llm is None and not r.failed for r in rows),
        "failed": sum(r.failed for r in rows),
        "calls": len(calls),
        "json_ok": len(json_ok),
        "cite_ok": sum(c.cite_ok for c in json_ok),
        "latency_p50_ms": _pct([c.latency_ms for c in calls], 0.50),
        "latency_p95_ms": _pct([c.latency_ms for c in calls], 0.95),
        "cost_usd": cost,
        "alerts": alerts,
        "usd_per_1k_alerts": cost / alerts * 1000 if alerts else None,
        "problems": Counter(c.problem for c in calls if c.problem).most_common(10),
        "per_slot": {k: dict(v) for k, v in sorted(per_slot.items())},
    }


def _ratio(num: int, den: int) -> str:
    return f"{num}/{den} ({num / den:.1%})" if den else f"{num}/0 (—)"


def _ms(v: float | None) -> str:
    return "—" if v is None else f"{v:,.0f} ms"


def render(s: Mapping[str, Any], *, provider: str, model: str | None, skills: bool, sha: str, clusters: int,
           cluster_p95_ms: float | None, mismatches: Sequence[SlotRow]) -> str:
    lines = [
        f"# Slot theo provider: {provider}{' + skills' if skills else ''} trên dev @ {sha} (7b.2)",
        "",
        f"Model `{model or '?'}`. {clusters} cụm thuộc family của dev, Fact Extractor chế độ `llm`. Mốc so sánh là bộ "
        "trích tất định (chưa có gold answer 2.9): \"khớp\" nghĩa là LLM chọn cùng giá trị với bộ tất định trên cùng "
        "bằng chứng. Chỉ dev, không phải số eval.",
        "",
        "| Metric | Giá trị |",
        "| --- | --- |",
        f"| Slot LLM được hỏi | {s['slots']} |",
        f"| **Khớp bộ tất định** (trên slot bộ tất định có giá trị) | **{_ratio(s['match'], s['comparable'])}** |",
        f"| Slot UNRESOLVED do LLM chủ động trả | {s['unresolved']} |",
        f"| Slot bị loại (câu trả lời hỏng / lỗi gọi) | {s['failed']} |",
        f"| **JSON hợp lệ** (trên số lời gọi) | **{_ratio(s['json_ok'], s['calls'])}** |",
        f"| **Trích dẫn hợp lệ** (trên số lời gọi JSON hợp lệ) | **{_ratio(s['cite_ok'], s['json_ok'])}** |",
        f"| Latency mỗi lời gọi p50 / p95 | {_ms(s['latency_p50_ms'])} / {_ms(s['latency_p95_ms'])} |",
        f"| Latency mỗi cụm p95 | {_ms(cluster_p95_ms)} |",
        f"| Chi phí: tổng / mỗi 1.000 alert ({s['alerts']:,} alert) | ${s['cost_usd']:.4f} / "
        + (f"${s['usd_per_1k_alerts']:.4f}" if s["usd_per_1k_alerts"] is not None else "—") + " |",
        "",
        "## Theo slot",
        "",
        "| Slot | Được hỏi | Khớp / so được | Lệch | UNRESOLVED | Bị loại |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, c in s["per_slot"].items():
        lines.append(f"| `{name}` | {c.get('slots', 0)} | {_ratio(c.get('match', 0), c.get('comparable', 0))} | "
                     f"{c.get('mismatch', 0)} | {c.get('unresolved', 0)} | {c.get('failed', 0)} |")
    if s["problems"]:
        lines += ["", "## Lỗi câu trả lời hay gặp", "", "| Lỗi | Số lời gọi |", "| --- | ---: |"]
        lines += [f"| {p} | {n} |" for p, n in s["problems"]]
    if mismatches:
        lines += ["", "## Slot lệch bộ tất định (tối đa 20)", "",
                  "| Cụm | Câu hỏi | LLM | Tất định |", "| --- | --- | --- | --- |"]
        lines += [f"| `{r.cluster_id}` | `{r.question_id}` | {r.llm or UNRESOLVED} | {r.deterministic} |"
                  for r in mismatches[:20]]
    return "\n".join(lines) + "\n"


def select_clusters(store: Any, policies: Mapping[str, Any], limit: int) -> list[str]:
    """Cụm thuộc family của dev, lấy xen kẽ theo family để mẫu nhỏ vẫn có đủ các family."""
    from src.agents.triage.policy import select_family

    by_family: dict[str, list[str]] = defaultdict(list)
    for cid in store.cluster_ids():
        policy = select_family(store.cluster(cid), policies)
        if policy:
            by_family[policy["family"]].append(cid)
    queues = [list(v) for _, v in sorted(by_family.items())]
    out: list[str] = []
    while len(out) < limit and any(queues):
        for q in queues:
            if q and len(out) < limit:
                out.append(q.pop(0))
    return out


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.evaluation.slots", description=__doc__.split("\n\n")[0])
    ap.add_argument("--provider", required=True, choices=PROVIDERS, help="anthropic / openai tốn phí; local = vLLM")
    ap.add_argument("--skills", action="store_true", help="bật skill M7b trong system prompt của Fact Extractor")
    ap.add_argument("--limit", type=int, default=DEFAULT_LIMIT, help=f"số cụm family (mặc định {DEFAULT_LIMIT})")
    ap.add_argument("--clusters", type=Path, default=Path("clusters/dev.jsonl"))
    ap.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    ap.add_argument("--result-dir", type=Path, default=Path("result"))
    a = ap.parse_args(argv)
    if a.limit < 1:
        raise SystemExit("--limit phải ≥ 1")

    from dotenv import load_dotenv

    from src.agents.triage.environment import build_environment, make_cmdb
    from src.agents.triage.llm_clients import make_json_llm
    from src.evaluation.harness import _git_sha, check_clusters_file
    from src.tools.store import NormalizedStore

    check_clusters_file(a.clusters, SPLIT)  # chỉ dev: file của val / test bị từ chối trước khi đọc dữ liệu
    load_dotenv()
    llm = RecordingLLM(make_json_llm(a.provider))
    extractor = RecordingExtractor(llm, skills=a.skills)
    store = NormalizedStore(a.norm_dir, a.clusters, allow_test=False)
    store.preload()
    env = build_environment(store, cmdb=make_cmdb(), norm_dir=a.norm_dir,
                            fact_extractor=extractor, skills=a.skills)
    ids = select_clusters(store, env.policies, a.limit)
    if not ids:
        raise SystemExit(f"{a.clusters}: không có cụm nào thuộc family")
    cluster_ms = measure(ids, env, extractor)
    alerts = sum(store.cluster(c).get("alert_count") or 0 for c in ids)
    s = summarize(extractor.rows, llm.calls, alerts)
    sha = _git_sha()
    name = f"slots-{a.provider}{'-skills' if a.skills else ''}-{SPLIT}@{sha}"
    a.result_dir.mkdir(parents=True, exist_ok=True)
    mismatches = [r for r in extractor.rows if r.deterministic is not None and r.llm != r.deterministic]
    text = render(s, provider=a.provider, model=getattr(llm, "model", None), skills=a.skills, sha=sha,
                  clusters=len(ids), cluster_p95_ms=_pct(cluster_ms, 0.95), mismatches=mismatches)
    (a.result_dir / f"{name}.md").write_text(text, encoding="utf-8")
    with (a.result_dir / f"{name}.jsonl").open("w", encoding="utf-8") as f:
        for r in extractor.rows:
            f.write(json.dumps(asdict(r), ensure_ascii=False) + "\n")
    print(f"Đã ghi {a.result_dir / name}.md: khớp {_ratio(s['match'], s['comparable'])}, "
          f"JSON hợp lệ {_ratio(s['json_ok'], s['calls'])}, chi phí ${s['cost_usd']:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
