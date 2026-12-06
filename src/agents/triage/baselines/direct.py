"""Baseline A — Direct (A1.3, đặc tả MVP 10.1): cụm → alert đại diện → một lời gọi LLM → Verdict.

Cấu hình A trả lời câu hỏi "sao không dùng thẳng LLM?": không tool, không policy, không CMDB / TI,
cùng model, cùng effort và cùng bước pre-triage (cụm v1 của B1.4) với cấu hình C, D.

Đầu vào cho mỗi cụm (Cluster, contracts/cluster.json):
- tóm tắt cụm: rule_id, alert_count, first_ts, last_ts, suricata_signatures, reopen;
- NormalizedAlert đại diện (representative_doc_id), đã qua guard D1.1 (pseudonymized = true).
  Trường untrusted bọc trong <untrusted> và cắt độ dài (MVP 9).

Đầu ra: Verdict path = out_of_family (contracts/verdict.json), confidence bắt buộc, không trích dẫn
(D1), verifier = skipped, close_suggestion_allowed = false. LLM chỉ sinh {label, priority,
confidence, reasoning}; mọi trường khác do code điền. A không được trả NEEDS_EVIDENCE: nhãn này chỉ
xuất hiện khi LLM hỏng sau MAX_ATTEMPTS lần (đếm riêng trong summary, kỳ vọng 0).

Dùng:
    python -m src.agents.triage.baselines.direct --split dev --dry-run
    python -m src.agents.triage.baselines.direct --split dev --sample 20      # ước tính chi phí
    python -m src.agents.triage.baselines.direct --split dev                  # cả tập dev
    python -m src.agents.triage.baselines.direct --split dev --provider openai --cluster cl-shaw-2375  # GPT-6 Luna
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import random
import re
import statistics
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field, ValidationError

from src.agents.prompts import load_prompt
from src.agents.triage.contracts import check_run_consistency, validate
from src.agents.triage.llm_clients import (
    TRANSIENT_ERRORS,
    AnthropicJsonLLM,
    LLMReply,
    LocalJsonLLM,
    OpenAIJsonLLM,
    reply_cost,
)
from src.config import get_settings

SYSTEM_PROMPT = "triage/baseline_direct.md"
USER_PROMPT = "triage/baseline_direct_user.md"
SCHEMA_VERSION = "1"
MAX_ATTEMPTS = 3
ABORT_AFTER = 10  # 10 cụm đầu đều hỏng thì dừng, không gán NEEDS_EVIDENCE hàng loạt
UNTRUSTED_MAX_CHARS = 2000
MAX_SIGNATURES = 10
MAX_TOKENS = 4096
REASONING_MAX = 4000
# Trường không tin cậy (contracts/normalized_alert.json): chỉ đưa vào trong thẻ <untrusted>.
UNTRUSTED = ("full_log", "url", "user_agent", "command_line")
# Trường còn lại cho LLM thấy, theo thứ tự này. Không đưa doc_id / scenario / split (không mang
# thông tin phân loại; scenario còn gợi ý kịch bản).
TRUSTED = (
    "@timestamp",
    "rule",
    "suricata_signature",
    "host",
    "location",
    "src_ip",
    "dst_ip",
    "user",
    "src_user",
    "dst_user",
    "process",
)

OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "label": {"type": "string", "enum": ["TP", "FP", "BTP"]},
        "priority": {"anyOf": [{"type": "string", "enum": ["CRITICAL", "HIGH", "LOW"]}, {"type": "null"}]},
        "confidence": {"type": "number"},
        "reasoning": {"type": "string"},
    },
    "required": ["label", "priority", "confidence", "reasoning"],
    "additionalProperties": False,
}


class DirectAnswer(BaseModel):
    """Phần duy nhất LLM sinh ra. Ràng buộc số kiểm ở đây vì structured output không ép minimum / maximum."""

    label: Literal["TP", "FP", "BTP"]
    priority: Literal["CRITICAL", "HIGH", "LOW"] | None
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str = Field(min_length=1)


class DirectLLM(Protocol):
    """Lớp gọi LLM của baseline A. Bản thật: AnthropicDirectLLM / OpenAIDirectLLM; test inject bản giả (mock-first)."""

    model: str
    effort: str | None

    def __call__(self, system: str, user: str) -> LLMReply: ...


class AnthropicDirectLLM(AnthropicJsonLLM):
    """Haiku: một lời gọi Messages API với structured output (OUTPUT_SCHEMA) và effort. Không gửi temperature (R18)."""

    def __call__(self, system: str, user: str, schema: Mapping[str, Any] = OUTPUT_SCHEMA) -> LLMReply:
        return super().__call__(system, user, schema)


class OpenAIDirectLLM(OpenAIJsonLLM):
    """GPT-6 Luna: cùng prompt, cùng schema, cùng effort với bản Haiku để so sánh công bằng."""

    def __call__(self, system: str, user: str, schema: Mapping[str, Any] = OUTPUT_SCHEMA) -> LLMReply:
        return super().__call__(system, user, schema)


class LocalDirectLLM(LocalJsonLLM):
    """Model mở trên vLLM tự host (M7): cùng prompt, cùng schema, để so A với C / D trên CÙNG model local."""

    def __call__(self, system: str, user: str, schema: Mapping[str, Any] = OUTPUT_SCHEMA) -> LLMReply:
        return super().__call__(system, user, schema)


DIRECT_PROVIDERS = ("anthropic", "openai", "local")


def make_direct_llm(provider: str | None = None, *, client: Any = None, **kwargs: Any) -> DirectLLM:
    provider = provider or get_settings().triage_provider
    if provider == "anthropic":
        return AnthropicDirectLLM(client, **kwargs)
    if provider == "openai":
        return OpenAIDirectLLM(client, **kwargs)
    if provider == "local":
        return LocalDirectLLM(client, **kwargs)
    raise ValueError(f"nhà cung cấp LLM {provider!r} không hợp lệ cho baseline A, chọn một trong {DIRECT_PROVIDERS}")


# --- Dựng prompt ----------------------------------------------------------------

_UNTRUSTED_TAG = re.compile(r"(?i)</?\s*untrusted")


def _untrusted_block(name: str, value: str) -> str:
    """Bọc một trường untrusted; chặn chuỗi đóng thẻ giả trong log và cắt độ dài."""
    text = _UNTRUSTED_TAG.sub(lambda m: m.group(0).replace("<", "&lt;"), value)
    note = ""
    if len(text) > UNTRUSTED_MAX_CHARS:
        note = f' truncated="{len(text) - UNTRUSTED_MAX_CHARS} ký tự bị cắt"'
        text = text[:UNTRUSTED_MAX_CHARS]
    return f'<untrusted field="{name}"{note}>\n{text}\n</untrusted>'


def cluster_summary(cluster: Mapping[str, Any]) -> dict[str, Any]:
    sigs = list(cluster.get("suricata_signatures") or [])
    summary: dict[str, Any] = {
        "rule_id": cluster["key"]["rule_id"],
        "alert_count": cluster["alert_count"],
        "first_ts": cluster["first_ts"],
        "last_ts": cluster["last_ts"],
        "reopen": cluster["reopen"],
    }
    if sigs:
        summary["suricata_signatures"] = sigs[:MAX_SIGNATURES]
        if len(sigs) > MAX_SIGNATURES:
            summary["suricata_signatures_omitted"] = len(sigs) - MAX_SIGNATURES
    return summary


def render_user(cluster: Mapping[str, Any], alert: Mapping[str, Any]) -> str:
    trusted = {k: alert[k] for k in TRUSTED if alert.get(k) not in (None, "", [])}
    blocks = [_untrusted_block(k, alert[k]) for k in UNTRUSTED if isinstance(alert.get(k), str) and alert[k]]
    return (
        load_prompt(USER_PROMPT)
        .replace("{{cluster_summary}}", json.dumps(cluster_summary(cluster), ensure_ascii=False, indent=2))
        .replace("{{alert}}", json.dumps(trusted, ensure_ascii=False, indent=2))
        .replace("{{untrusted}}", "\n".join(blocks) if blocks else "(không có trường untrusted)")
    )


def prompt_hashes() -> dict[str, str]:
    return {
        Path(name).name: hashlib.sha256(load_prompt(name).encode("utf-8")).hexdigest()
        for name in (SYSTEM_PROMPT, USER_PROMPT)
    }


# --- Phân loại một cụm ------------------------------------------------------------


def parse_answer(text: str | None) -> DirectAnswer:
    """JSON của LLM → DirectAnswer. TP thiếu priority là lỗi; FP / BTP có priority thì bỏ priority."""
    if not text:
        raise ValueError("không có khối text")
    try:
        answer = DirectAnswer.model_validate(json.loads(text))
    except (json.JSONDecodeError, ValidationError) as exc:
        raise ValueError(f"JSON không hợp lệ: {exc}") from exc
    if answer.label == "TP" and answer.priority is None:
        raise ValueError("TP nhưng thiếu priority")
    if answer.label != "TP" and answer.priority is not None:
        answer = answer.model_copy(update={"priority": None})
    return answer


def _cost(reply: LLMReply, llm: Any = None) -> float:
    """USD của một lời gọi, theo bảng giá của nhà cung cấp của `llm` (mặc định giá Haiku)."""
    return reply_cost(reply, llm)


@dataclass
class Outcome:
    verdict: dict[str, Any]
    attempts: int
    failed: bool
    errors: list[str] = field(default_factory=list)


def classify_cluster(cluster: Mapping[str, Any], alert: Mapping[str, Any], *, run_id: str, llm: DirectLLM) -> Outcome:
    if alert.get("doc_id") != cluster["representative_doc_id"]:
        raise ValueError(f"{cluster['cluster_id']}: alert không phải representative_doc_id")
    if alert.get("pseudonymized") is not True:
        raise ValueError(f"{cluster['cluster_id']}: alert chưa qua guard D1.1, không gửi cho LLM (MVP 9)")
    system, user = load_prompt(SYSTEM_PROMPT), render_user(cluster, alert)
    cost, errors, model = 0.0, [], llm.model
    answer: DirectAnswer | None = None
    started = time.perf_counter()
    attempt = 0
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            reply = llm(system, user)
        except TRANSIENT_ERRORS as exc:
            errors.append(f"lần {attempt}: {type(exc).__name__}")
            continue
        cost += _cost(reply, llm)
        model = reply.model or model
        if reply.stop_reason in ("refusal", "max_tokens"):
            errors.append(f"lần {attempt}: stop_reason={reply.stop_reason}")
            continue
        try:
            answer = parse_answer(reply.text)
            break
        except ValueError as exc:
            errors.append(f"lần {attempt}: {exc}"[:300])
    latency_ms = round((time.perf_counter() - started) * 1000)
    failed = answer is None
    if failed:
        label, priority, confidence = "NEEDS_EVIDENCE", None, 0.0
        reasoning = f"Baseline A: LLM không trả kết quả hợp lệ sau {MAX_ATTEMPTS} lần ({'; '.join(errors)})."
        action = {"type": "escalate", "requires_approval": "tier2"}
    else:
        label, priority, confidence, reasoning = answer.label, answer.priority, answer.confidence, answer.reasoning
        action = (
            {"type": "escalate", "requires_approval": "tier2"}
            if label == "TP"
            else {"type": "none", "requires_approval": "tier1"}
        )
    verdict = {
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
        "answers": [],
        "reasoning": reasoning[:REASONING_MAX],
        "evidence_refs": [],
        "unanswered_required": [],
        "recommended_action": action,
        "close_suggestion_allowed": False,
        "downgraded_from": None,
        "verifier": "skipped",
        "model": model,
        "cost_usd": round(cost, 8),
        "latency_ms": latency_ms,
        "trace_id": None,
    }
    return Outcome(verdict, attempt, failed, errors)


# --- Chạy trên một tập ------------------------------------------------------------


def _git_sha() -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True)
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "0000000"


def new_run_id(split: str) -> str:
    return f"run-{datetime.now(UTC):%Y%m%d-%H%M%S}-{split}-A"


@dataclass
class RunResult:
    run: dict[str, Any]
    verdicts: list[dict[str, Any]]
    outcomes: list[Outcome]


def run_direct(
    clusters: Iterable[Mapping[str, Any]],
    alerts_by_doc_id: Mapping[str, Mapping[str, Any]],
    *,
    split: str,
    llm: DirectLLM,
    run_id: str | None = None,
    git_sha: str | None = None,
    progress: bool = False,
) -> RunResult:
    """Chạy baseline A trên các cụm của một tập. Raise nếu dữ liệu lệch hoặc output sai hợp đồng."""
    clusters = list(clusters)
    if not clusters:
        raise ValueError("không có cụm nào")
    wrong = sorted({c["split"] for c in clusters} - {split})
    if wrong:
        raise ValueError(f"có cụm thuộc tập {wrong}, run thuộc tập {split}")
    versions = {c["cluster_config_version"] for c in clusters}
    if len(versions) != 1:
        raise ValueError(f"cụm có nhiều cluster_config_version: {sorted(versions)}")
    missing = [c["cluster_id"] for c in clusters if c["representative_doc_id"] not in alerts_by_doc_id]
    if missing:
        raise ValueError(f"{len(missing)} cụm thiếu alert đại diện, ví dụ {missing[:3]}")

    run_id = run_id or new_run_id(split)
    run: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "config": "A",
        "split": split,
        "git_sha": git_sha or _git_sha(),
        "git_tag": None,
        "cluster_config_version": versions.pop(),
        "context_tag": "none",
        "policy_versions": {},
        "template_versions": {},
        "prompt_hashes": prompt_hashes(),
        "model": llm.model,
        "temperature": None,
        "effort": llm.effort,
        "repeat_index": 1,
        "started_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "finished_at": None,
    }
    outcomes = []
    for i, c in enumerate(clusters, start=1):
        outcomes.append(classify_cluster(c, alerts_by_doc_id[c["representative_doc_id"]], run_id=run_id, llm=llm))
        if i == ABORT_AFTER and all(o.failed for o in outcomes):
            raise RuntimeError(
                f"{ABORT_AFTER} cụm đầu đều hỏng, dừng chạy (mạng / API / prompt?): {outcomes[-1].errors}"
            )
        if progress and (i % 50 == 0 or i == len(clusters)):
            print(f"  {i}/{len(clusters)} cụm", flush=True)
    run["finished_at"] = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    verdicts = [o.verdict for o in outcomes]

    errors = validate(run, "run")
    for v in verdicts:
        errors += [f"{v['cluster_id']}: {e}" for e in validate(v, "verdict")]
    errors += check_run_consistency(run, verdicts, [], clusters={c["cluster_id"]: c for c in clusters})
    if errors:
        raise ValueError("output baseline A sai hợp đồng:\n  " + "\n  ".join(errors[:20]))
    return RunResult(run, verdicts, outcomes)


def summarize(result: RunResult) -> str:
    v, o = result.verdicts, result.outcomes
    labels = Counter(x["label"] for x in v)
    prio = Counter(x["priority"] for x in v if x["label"] == "TP")
    lat = sorted(x["latency_ms"] for x in v)
    p95 = lat[min(len(lat) - 1, int(0.95 * len(lat)))]
    cost = sum(x["cost_usd"] for x in v)
    r = result.run
    lines = [
        f"# Baseline A — {r['run_id']}",
        "",
        f"Tập `{r['split']}`, model `{r['model']}`, effort `{r['effort']}`, git `{r['git_sha']}`, "
        f"cụm `{r['cluster_config_version']}`.",
        "",
        "| Chỉ số | Giá trị |",
        "|---|---|",
        f"| Số cụm | {len(v):,} |",
        *[f"| Nhãn {k} | {labels.get(k, 0):,} |" for k in ("TP", "FP", "BTP", "NEEDS_EVIDENCE")],
        *[f"| TP-{k} | {prio.get(k, 0):,} |" for k in ("CRITICAL", "HIGH", "LOW")],
        f"| LLM hỏng sau {MAX_ATTEMPTS} lần (→ NEEDS_EVIDENCE) | {sum(x.failed for x in o):,} |",
        f"| Cụm cần thử lại ≥ 1 lần | {sum(x.attempts > 1 for x in o):,} |",
        f"| Chi phí | {cost:.4f} USD ({cost / len(v) * 1000:.4f} USD / 1.000 cụm) |",
        f"| Latency p50 / p95 | {statistics.median(lat):.0f} / {p95} ms |",
        "",
        "Metric so với nhãn người (recall, FP reduction…) do eval harness (B1.8) tính từ `verdicts.jsonl`.",
    ]
    return "\n".join(lines) + "\n"


def write_outputs(result: RunResult, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "verdicts.jsonl").open("w", encoding="utf-8") as f:
        for v in result.verdicts:
            f.write(json.dumps(v, ensure_ascii=False) + "\n")
    (out_dir / "run.json").write_text(json.dumps(result.run, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "summary.md").write_text(summarize(result), encoding="utf-8")


# --- Đọc dữ liệu -------------------------------------------------------------------


def load_clusters(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def load_alerts(norm_dir: Path, clusters: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """Chỉ đọc alert đại diện của các cụm đã chọn từ data/normalized/<scenario>.jsonl.gz (B1.3)."""
    need: dict[str, set[str]] = {}
    for c in clusters:
        need.setdefault(c["scenario"], set()).add(c["representative_doc_id"])
    found: dict[str, dict[str, Any]] = {}
    for scenario, ids in need.items():
        path = norm_dir / f"{scenario}.jsonl.gz"
        if not path.exists():
            raise FileNotFoundError(
                f"Không thấy {path}. Chạy B1.3: python -m src.ingest.load_ait --scenario {scenario}"
            )
        with gzip.open(path, "rt", encoding="utf-8") as f:
            for line in f:
                doc = json.loads(line)
                if doc["doc_id"] in ids:
                    found[doc["doc_id"]] = doc
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", choices=["dev", "val", "test"], required=True)
    ap.add_argument("--clusters", type=Path, help="mặc định clusters/<split>.jsonl")
    ap.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    ap.add_argument("--out-dir", type=Path, help="mặc định result/baseline-A/<run_id>/")
    ap.add_argument("--sample", type=int, help="chỉ chạy N cụm lấy ngẫu nhiên (ước tính chi phí)")
    ap.add_argument("--cluster", nargs="+", metavar="ID", help="chỉ chạy các cluster_id này (ví dụ 6 cụm demo)")
    ap.add_argument(
        "--provider",
        choices=DIRECT_PROVIDERS,
        help="anthropic (Haiku) hoặc openai (GPT-6 Luna); mặc định TRIAGE_PROVIDER trong .env",
    )
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--dry-run", action="store_true", help="in prompt của cụm đầu tiên, không gọi LLM")
    ap.add_argument(
        "--allow-test",
        action="store_true",
        help="bắt buộc khi --split test; không chạy eval trên test trước 09/12 (PROJECT_CONTEXT)",
    )
    a = ap.parse_args(argv)

    if a.split == "test" and not a.allow_test:
        ap.error("--split test cần --allow-test (chống leakage: test chỉ chạy một lần cho eval-final)")
    clusters = load_clusters(a.clusters or Path("clusters") / f"{a.split}.jsonl")
    if a.cluster:
        by_id = {c["cluster_id"]: c for c in clusters}
        unknown = [cid for cid in a.cluster if cid not in by_id]
        if unknown:
            ap.error(f"không có cụm {unknown} trong tập {a.split}")
        clusters = [by_id[cid] for cid in dict.fromkeys(a.cluster)]
    if a.sample:
        clusters = random.Random(a.seed).sample(clusters, min(a.sample, len(clusters)))
    alerts = load_alerts(a.norm_dir, clusters)
    if a.dry_run:
        c = clusters[0]
        print(load_prompt(SYSTEM_PROMPT))
        print("=" * 60)
        print(render_user(c, alerts[c["representative_doc_id"]]))
        print(f"\n{len(clusters):,} cụm sẽ được gửi (mỗi cụm 1 lời gọi, tối đa {MAX_ATTEMPTS} lần thử).")
        return 0
    result = run_direct(clusters, alerts, split=a.split, llm=make_direct_llm(a.provider), progress=True)
    out_dir = a.out_dir or Path("result") / "baseline-A" / result.run["run_id"]
    write_outputs(result, out_dir)
    print(summarize(result))
    print(f"Đã ghi {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
