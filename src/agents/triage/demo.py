"""Demo MVP: bảng verdict của 6 cụm demo, và `--sweep` kiểm mọi cụm dev của 3 rule demo so với nhãn L1.

    python scripts/demo_run.py                # 6 cụm demo (DEMO_CLUSTERS), in bảng và số alert → số cụm
    python scripts/demo_run.py --sweep        # mọi cụm dev của family, đối chiếu nhãn L1, liệt kê cụm báo sai

Nhãn L1 (`labels/dev/l1.csv`, B1.6) là nhãn tự động của dev, chỉ để đối chiếu, không phải ground truth cuối. Sai chiều
nguy hiểm là "BỎ SÓT" (cụm tấn công ra BTP / FP, có thể bị đóng) và "BÁO NHẦM" (cụm benign ra TP); NEEDS_EVIDENCE ở
cụm tấn công là "chưa kết luận", không sai nhưng cần người xem. Chỉ dùng dev: không đọc validation hay test.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from src.agents.triage.llm_clients import PROVIDERS
from src.agents.triage.llm_facts import MODES as EXTRACTOR_MODES
from src.agents.triage.pipeline import CONFIGS, Environment, RunOutput, run_clusters
from src.agents.triage.policy import select_family
from src.agents.triage.report import use_utf8_output

# 6 ca demo (plan MVP). `--sweep` trên dữ liệu dev thật: 23/11 policy v2 pha 1, 89 cụm của 12 rule + chữ ký Nmap, không cụm nào sai chiều
# (19/11, policy v1: 53 cụm của 3 rule). Ca 5501 sshd từng là BTP, từ v2 là NEEDS_EVIDENCE (policy_v2_phase1.md D4b).
# Cụm theo cluster_id nên không đổi khi đổi token giả danh. Dùng với file cụm gom lại từ data/normalized
# (`--clusters out/clusters_check/dev.jsonl`), không dùng clusters/dev.jsonl đã commit (token cũ).
DEMO_CLUSTERS: list[tuple[str, str | None]] = [
    ("31101 TP-HIGH (wpscan + dirb, 7.068 alert)", "cl-russellmitchell-1329"),
    ("31101 BTP (không dấu vết quét)", "cl-shaw-1910"),
    ("5501 TP-CRITICAL (su / sudo sau quét)", "cl-shaw-2375"),
    ("5501 phiên sshd (không đóng từ v2, D4b)", "cl-shaw-1067"),
    ("5402 TP-CRITICAL (sudo lên root sau quét)", "cl-shaw-2377"),
    ("NEEDS_EVIDENCE (cửa sổ 60 phút không có log)", "cl-russellmitchell-185"),
]

OK, MISSED, FALSE_ALARM, OPEN = "ok", "BỎ SÓT", "BÁO NHẦM", "chưa kết luận"


def load_l1(path: Path | str) -> dict[str, dict[str, str]]:
    with Path(path).open(encoding="utf-8", newline="") as f:
        return {row["cluster_id"]: row for row in csv.DictReader(f)}


def load_clusters(path: Path | str) -> list[dict[str, Any]]:
    with Path(path).open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def judge(verdict: Mapping[str, Any], l1_row: Mapping[str, str] | None) -> str:
    """So verdict với nhãn L1. Không có nhãn L1 thì không đánh giá."""
    if l1_row is None:
        return "không có nhãn L1"
    label = verdict["label"]
    if l1_row["primary_label"] == "MALICIOUS":
        return OK if label == "TP" else OPEN if label == "NEEDS_EVIDENCE" else MISSED
    return FALSE_ALARM if label == "TP" else OK


def _row(title: str, output: RunOutput, index: int, l1: Mapping[str, Mapping[str, str]]) -> list[str]:
    v, trace = output.verdicts[index], output.traces[index]
    row = l1.get(v["cluster_id"])
    return [
        title, v["cluster_id"], trace.cluster["key"]["rule_id"], v["family"], v["label"], v["priority"] or "-",
        v["verifier"], "có" if v["close_suggestion_allowed"] else "không",
        row["primary_label"] if row else "?", judge(v, row),
    ]


HEADER = ["Ca", "Cụm", "Rule", "Family", "Verdict", "Priority", "Verifier", "Đóng", "L1", "Đối chiếu"]


def render_table(rows: Sequence[Sequence[str]], header: Sequence[str] = HEADER) -> str:
    widths = [max(len(str(r[i])) for r in [header, *rows]) for i in range(len(header))]
    line = lambda r: "  ".join(str(c).ljust(w) for c, w in zip(r, widths, strict=True)).rstrip()  # noqa: E731
    return "\n".join([line(header), "  ".join("-" * w for w in widths), *(line(r) for r in rows)])


def compression(clusters: Sequence[Mapping[str, Any]]) -> str:
    alerts = sum(c["alert_count"] for c in clusters)
    return f"{alerts:,} alert → {len(clusters):,} cụm (pre-triage, gom theo rule + host + nguồn)"


def run_demo(env: Environment, l1: Mapping[str, Mapping[str, str]], *, demo: Sequence[tuple[str, str | None]],
             config: str = "D", out_dir: Path | None = None) -> tuple[str, RunOutput | None, list[str]]:
    """(bảng, kết quả run, các ca chưa chọn cụm)."""
    chosen = [(title, cid) for title, cid in demo if cid]
    unchosen = [title for title, cid in demo if not cid]
    if not chosen:
        return "(chưa chọn cụm demo nào)", None, unchosen
    output = run_clusters([cid for _, cid in chosen], env, config=config, out_dir=out_dir)
    return render_table([_row(t, output, i, l1) for i, (t, _) in enumerate(chosen)]), output, unchosen


def run_sweep(env: Environment, clusters: Sequence[Mapping[str, Any]], l1: Mapping[str, Mapping[str, str]], *,
              config: str = "D", out_dir: Path | None = None) -> tuple[str, bool]:
    """Chạy mọi cụm thuộc family; trả (báo cáo, có ca sai chiều nguy hiểm không)."""
    selected = [c for c in clusters if select_family(c, env.policies)]
    if not selected:
        return "Không có cụm nào thuộc family trong tập này.", False
    output = run_clusters([c["cluster_id"] for c in selected], env, config=config, out_dir=out_dir)
    rows = [_row("", output, i, l1) for i in range(len(selected))]
    verdicts = Counter((r[2], r[4], r[8], r[9]) for r in rows)  # (rule, verdict, L1, đối chiếu)
    lines = [f"{len(selected)} cụm thuộc family, config {config}, run {output.run['run_id']}", "",
             render_table([[*k, str(n)] for k, n in sorted(verdicts.items())],
                          ["Rule", "Verdict", "L1", "Đối chiếu", "Số cụm"]), ""]
    bad = [r for r in rows if r[9] in (MISSED, FALSE_ALARM)]
    open_ = [r for r in rows if r[9] == OPEN or (r[4] == "NEEDS_EVIDENCE" and r[8] == "BENIGN")]
    if bad:
        lines += ["SAI CHIỀU NGUY HIỂM (sửa policy / template trước khi chọn cụm demo):",
                  render_table([r[1:] for r in bad], HEADER[1:]), ""]
    lines.append(f"NEEDS_EVIDENCE ({len(open_)} cụm, ứng viên cho ca NEEDS_EVIDENCE của demo): "
                 + (", ".join(r[1] for r in open_) or "không có"))
    lines.append("Kết quả: " + ("CÓ cụm sai chiều nguy hiểm" if bad else "không có cụm sai chiều nguy hiểm"))
    return "\n".join(lines), bool(bad)


def main(argv: Sequence[str] | None = None, *, env_factory: Callable[[argparse.Namespace], Environment] | None = None) -> int:
    use_utf8_output()
    ap = argparse.ArgumentParser(prog="demo_run", description=__doc__.split("\n\n")[0])
    ap.add_argument("--sweep", action="store_true", help="chạy mọi cụm dev thuộc family, đối chiếu nhãn L1")
    ap.add_argument("--config", choices=CONFIGS, default="D")
    ap.add_argument("--out", type=Path, default=Path("runs"))
    ap.add_argument("--no-write", action="store_true")
    ap.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    ap.add_argument("--clusters", type=Path, default=Path("clusters/dev.jsonl"))
    ap.add_argument("--l1", type=Path, default=Path("labels/dev/l1.csv"))
    ap.add_argument("--strict", action="store_true", help="thoát mã 1 nếu còn ca demo chưa chọn cụm")
    ap.add_argument("--extractor", choices=EXTRACTOR_MODES, default=None, help="deterministic | llm | llm-checked")
    ap.add_argument("--provider", choices=PROVIDERS, default=None, help="anthropic (Haiku) | openai (GPT-6 Luna) | local (vLLM)")
    ap.add_argument("--skills", action="store_true", help="chèn prompts/skills/* vào system prompt (M7b)")
    args = ap.parse_args(argv)
    out_dir = None if args.no_write else args.out
    try:
        from src.agents.triage.environment import default_environment
        from src.agents.triage.llm_facts import build_fact_extractor

        def _env(a: argparse.Namespace) -> Environment:
            skills = True if a.skills else None
            return default_environment(
                a.norm_dir, a.clusters, fact_extractor=build_fact_extractor(a.extractor, a.provider, skills=skills),
                skills=skills,
            )

        env = (env_factory or _env)(args)
        l1, clusters = load_l1(args.l1), load_clusters(args.clusters)
        if args.sweep:
            report, dangerous = run_sweep(env, clusters, l1, config=args.config, out_dir=out_dir)
            print(report)
            return 1 if dangerous else 0
        table, output, unchosen = run_demo(env, l1, config=args.config, out_dir=out_dir, demo=DEMO_CLUSTERS)
    except (RuntimeError, ValueError, FileNotFoundError, KeyError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 1
    print(compression(clusters))
    print()
    print(table)
    if unchosen:
        print("\nChưa chọn cụm cho: " + "; ".join(unchosen))
    if output and output.out_dir:
        print(f"\nĐã ghi: {output.out_dir}")
    return 1 if (args.strict and unchosen) else 0


if __name__ == "__main__":
    raise SystemExit(main())
