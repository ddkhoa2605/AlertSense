"""CLI triage cho demo: `python -m src.agents.triage run --cluster <id> [<id> ...] --config D`.

In từng cụm theo thứ tự câu hỏi → bằng chứng → slot → dòng entailment → verdict, rồi ghi `run.json`, `ledger.jsonl`,
`verdict(s)` vào `--out/<run_id>/`. Cụm ngoài family của demo thì báo rõ và thoát với mã 2, không bịa verdict.

Cần `data/normalized/<scenario>.jsonl.gz` (B1.3), `clusters/<split>.jsonl` (B1.4), và cùng `ALERTSENSE_PSEUDONYM_KEY`
với lúc ingest (CMDB tra token HOST_ / USER_ bằng khóa này).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from src.agents.triage.llm_clients import PROVIDERS
from src.agents.triage.llm_facts import MODES as EXTRACTOR_MODES
from src.agents.triage.pipeline import CONFIGS, Environment, run_clusters
from src.agents.triage.report import format_trace, use_utf8_output

EnvFactory = Callable[[argparse.Namespace], Environment]


def _default_env(args: argparse.Namespace) -> Environment:
    from src.agents.triage.environment import default_environment
    from src.agents.triage.llm_facts import build_fact_extractor

    skills = True if args.skills else None  # None: theo TRIAGE_SKILLS
    extractor = build_fact_extractor(args.extractor, args.provider, skills=skills)  # None = tất định, không cần khoá LLM
    return default_environment(args.norm_dir, args.clusters, fact_extractor=extractor, skills=skills)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m src.agents.triage", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="chạy triage cho một hoặc nhiều cụm")
    run.add_argument("--cluster", nargs="+", required=True, metavar="ID", help="cluster_id, ví dụ cl-shaw-2339")
    run.add_argument("--config", choices=CONFIGS, default="D", help="D: Verifier hạ verdict; C: chỉ báo pass / fail")
    run.add_argument("--out", type=Path, default=Path("runs"), help="thư mục ghi kết quả (mặc định runs/)")
    run.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    run.add_argument("--clusters", type=Path, default=Path("clusters/dev.jsonl"))
    run.add_argument("--no-write", action="store_true", help="chỉ in, không ghi file")
    run.add_argument(
        "--extractor", choices=EXTRACTOR_MODES, default=None,
        help="bộ trích slot: deterministic (không LLM), llm, llm-checked (lệch bộ tất định thì UNRESOLVED); "
             "mặc định TRIAGE_EXTRACTOR trong .env",
    )
    run.add_argument(
        "--provider", choices=PROVIDERS, default=None,
        help="LLM cho --extractor llm* và Classifier: anthropic (Haiku), openai (GPT-6 Luna) hoặc local (vLLM); "
             "mặc định TRIAGE_PROVIDER",
    )
    run.add_argument(
        "--skills", action="store_true",
        help="chèn prompts/skills/* vào system prompt của bộ trích và Classifier (M7b); mặc định TRIAGE_SKILLS",
    )
    return ap


def main(argv: Sequence[str] | None = None, *, env_factory: EnvFactory | None = None) -> int:
    use_utf8_output()
    args = build_parser().parse_args(argv)
    try:
        env = (env_factory or _default_env)(args)
        output = run_clusters(args.cluster, env, config=args.config, out_dir=None if args.no_write else args.out)
    except (RuntimeError, ValueError, FileNotFoundError, KeyError) as exc:  # gồm PipelineError (RuntimeError)
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 1
    for trace in output.traces:
        print(format_trace(trace))
        print()
    print(f"Run {output.run['run_id']} (config {output.run['config']}): " + ", ".join(
        f"{v['cluster_id']}={v['label']}" + (f"/{v['priority']}" if v["priority"] else "") for v in output.verdicts))
    if output.out_dir:
        print(f"Đã ghi: {output.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
