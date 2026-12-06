"""S1.5 (D13): kiểm khả thi Investigation Summary trên một lần chạy R0, CHỈ ĐỌC, chỉ dev.

Dựng summary cho MỌI cụm đã triage của lần chạy rồi đếm: build được không, ref truy hồi được không, warning / unresolved /
claim phân bố ra sao, kích thước báo cáo. Lấy mẫu phân tầng (cố định theo seed) để người review đọc từng claim đối chiếu nguồn
(Gate A). Không đổi verdict, policy hay câu hỏi; không đọc nhãn (labels/) vì summary không dùng nhãn; không đọc dữ liệu val / test.

Dừng cả lượt (không đếm một phần) khi: file cụm không phải của `--split`; alert không thuộc `--split`; phiên bản policy trong
thư mục khác với `run.json`; cụm của verdict không có trong file cụm hoặc `predictions.jsonl`; ledger có evidence của run khác.

Khác với API (D13):
- `snapshot_at` ở đây là `run.finished_at` (công cụ phân tích không có `created_at` của từng verdict). Endpoint dùng `created_at`
  của verdict đã lưu; đừng lấy đoạn này làm mẫu cho endpoint.
- Cụm ngoài family (verdict không có policy_version, không có template_id) nhận `policy=None` và playbook `generic`, đúng quy ước D13;
  policy luôn được nạp đúng phiên bản của run, nên `POLICY_VERSION_MISMATCH` ở bất kỳ cụm nào là lỗi và dừng cả lượt.

Dùng:
    python -m src.analysis.summary_feasibility --run-dir <R0>/run/<run_id> --predictions <R0>/predictions.jsonl \\
        --clusters clusters/dev.jsonl --norm-dir data/normalized --out result/summary_feasibility/dev
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import random
import subprocess
import sys
from collections import Counter, defaultdict
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import yaml

from src.agents.triage.summary import build_summary, load_playbook, render_markdown
from src.agents.triage.summary.builder import BUILDER_VERSION, SummaryContractError, canonical_json
from src.evaluation.harness import check_clusters_file

ALERT_FIELDS = ("@timestamp", "dns_queries_status")
INDEX_PREFIX = "alerts-"


class FeasibilityMismatch(SystemExit):
    """Dữ liệu hoặc bất biến không khớp: dừng cả lượt."""


def _jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _repo_state() -> dict[str, Any]:
    """Commit của repo đang chạy công cụ (builder dùng để đo) và cây làm việc có sửa file đã theo dõi không; None nếu không có git."""
    root = Path(__file__).resolve().parents[2]
    try:
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=True, timeout=10).stdout.strip()
        dirty = bool(subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=root, capture_output=True, text=True,
                                    check=True, timeout=10).stdout.strip())  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return {"builder_git_sha": None, "builder_tree_dirty": None}
    return {"builder_git_sha": sha, "builder_tree_dirty": dirty}


def reject_policy_version_mismatch(rows: Sequence[dict[str, Any]]) -> None:
    """Policy được nạp đúng phiên bản của run (load_policies dừng nếu khác), nên POLICY_VERSION_MISMATCH nghĩa là builder / quy ước sai.

    Review #222: truyền template cho cụm ngoài family làm cảnh báo này bật với mọi cụm ngoài family mà S1.5 không thấy.
    """
    bad = [r["cluster_id"] for r in rows if "POLICY_VERSION_MISMATCH" in r["warnings"]]
    if bad:
        raise FeasibilityMismatch(f"POLICY_VERSION_MISMATCH ở {len(bad)} cụm (ví dụ {bad[:3]}): policy đã nạp đúng phiên bản của run")


def percentile(values: Sequence[float], q: float) -> float:
    if not values:
        return 0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(q * len(ordered)))]


def distribution(values: Sequence[float]) -> dict[str, float]:
    return {"min": min(values, default=0), "p50": percentile(values, 0.5), "p95": percentile(values, 0.95), "max": max(values, default=0)}


def load_policies(directory: Path, versions: dict[str, int], families: set[str]) -> dict[str, dict[str, Any]]:
    policies = {}
    for family in sorted(families):
        policy = yaml.safe_load((directory / f"{family}.yaml").read_text(encoding="utf-8"))
        if policy["version"] != versions.get(family):
            raise FeasibilityMismatch(f"{family}: policy v{policy['version']} trong {directory} khác run.json v{versions.get(family)}")
        policies[family] = policy
    return policies


def needed_docs(clusters: dict[str, dict[str, Any]], ledger: dict[str, list[dict[str, Any]]], split: str) -> dict[str, set[str]]:
    """scenario -> doc_id cần nạp: alert của cụm và nguồn alert của evidence (index alerts-<split>-<scenario>)."""
    docs: dict[str, set[str]] = defaultdict(set)
    for cid, cluster in clusters.items():
        docs[cluster["scenario"]].update(cluster["doc_ids"])
        for e in ledger.get(cid, []):
            src = e.get("source")
            if src and src["index"].startswith(INDEX_PREFIX):
                prefix = f"{INDEX_PREFIX}{split}-"
                if not src["index"].startswith(prefix):
                    raise FeasibilityMismatch(f"{e['evidence_id']}: source.index {src['index']} không thuộc tập {split}")
                docs[src["index"][len(prefix) :]].add(src["doc_id"])
    return docs


def load_alerts(norm_dir: Path, docs: dict[str, set[str]], split: str) -> dict[str, dict[str, Any]]:
    alerts: dict[str, dict[str, Any]] = {}
    for scenario, wanted in sorted(docs.items()):
        path = norm_dir / f"{scenario}.jsonl.gz"
        if not path.exists():
            raise FeasibilityMismatch(f"không thấy {path}")
        with gzip.open(path, "rt", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                alert = json.loads(line)
                if alert["doc_id"] not in wanted:
                    continue
                if alert.get("split") != split:
                    raise FeasibilityMismatch(f"{path.name}: alert {alert['doc_id']} thuộc tập {alert.get('split')!r}, không phải {split!r}")
                alerts[alert["doc_id"]] = {"@timestamp": alert.get("@timestamp"), "rule": {k: (alert.get("rule") or {}).get(k) for k in ("id", "level", "description")},
                                           **{k: alert[k] for k in ALERT_FIELDS[1:] if k in alert}}  # fmt: skip
    return alerts


def sample_ids(rows: list[dict[str, Any]], n: int, seed: int) -> list[str]:
    """Mẫu phân tầng theo (family, label, mã NE): lần lượt lấy từ từng tầng cho tới đủ n; cố định theo seed."""
    strata: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for r in rows:
        strata[(r["family"] or "out_of_family", r["label"], r["ne_code"] or "-")].append(r["cluster_id"])
    rng = random.Random(seed)
    for key in sorted(strata):  # theo thứ tự khoá, không theo thứ tự dòng đầu vào: mẫu không đổi khi verdicts.jsonl đổi thứ tự
        strata[key].sort()
        rng.shuffle(strata[key])
    chosen: list[str] = []
    while len(chosen) < n and any(strata.values()):
        for key in sorted(strata):
            if strata[key] and len(chosen) < n:
                chosen.append(strata[key].pop())
    return chosen


def audit(a: argparse.Namespace) -> dict[str, Any]:
    check_clusters_file(a.clusters, a.split)
    run = json.loads((a.run_dir / "run.json").read_text(encoding="utf-8"))
    if run["split"] != a.split:
        raise FeasibilityMismatch(f"run.json thuộc tập {run['split']!r}, không phải {a.split!r}")
    verdicts = list(_jsonl(a.run_dir / "verdicts.jsonl"))
    ledger: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in _jsonl(a.run_dir / "ledger.jsonl"):
        ledger[e["cluster_id"]].append(e)
    predictions = {p["cluster_id"]: p for p in _jsonl(a.predictions)}
    clusters = {c["cluster_id"]: c for c in _jsonl(a.clusters)}
    cids = [v["cluster_id"] for v in verdicts]
    if len(set(cids)) != len(cids):
        raise FeasibilityMismatch("cluster_id trùng trong verdicts.jsonl")
    for cid in cids:
        if cid not in clusters or cid not in predictions:
            raise FeasibilityMismatch(f"{cid}: không có trong file cụm hoặc predictions.jsonl")
    if any(v["run_id"] != run["run_id"] for v in verdicts):
        raise FeasibilityMismatch("verdicts.jsonl có verdict của run khác run.json")
    families = {v["family"] for v in verdicts if v.get("family")}
    policies = load_policies(a.policies_dir, run["policy_versions"], families)
    playbooks = {f: load_playbook(f, a.playbooks_dir) for f in families | {"generic"}}  # generic: đường ngoài family (không có template id trong verdict)
    population = {cid: clusters[cid] for cid in cids}
    alerts = load_alerts(a.norm_dir, needed_docs(population, ledger, a.split), a.split)
    snapshot_at = run.get("finished_at") or run["started_at"]

    def build(v: dict[str, Any]) -> dict[str, Any]:
        cid, pred, family = v["cluster_id"], predictions[v["cluster_id"]], v.get("family")
        routing = {"run_id": v["run_id"], "cluster_id": cid, "route": pred["route"], "rule_applied": pred["rule_applied"]}
        return build_summary(verdict=v, routing=routing, ledger=ledger.get(cid, []), cluster=clusters[cid], snapshot_at=snapshot_at,
                             policy=policies.get(family) if family else None, playbook=playbooks.get(family or "generic"),
                             alerts=alerts)  # fmt: skip

    rows: list[dict[str, Any]] = []
    failures: list[dict[str, str]] = []
    summaries: dict[str, dict[str, Any]] = {}
    by_cluster = {v["cluster_id"]: v for v in verdicts}
    for v in verdicts:
        cid, family = v["cluster_id"], v.get("family")
        pred = predictions[cid]
        try:
            s = build(v)
        except (SummaryContractError, ValueError, KeyError) as exc:
            failures.append({"cluster_id": cid, "error": f"{type(exc).__name__}: {str(exc)[:200]}"})
            continue
        summaries[cid] = s
        claim_sources = [src for g in s["evidence_assessment"].values() for c in g for src in c["sources"]]
        refs = {src["doc_id"] for src in claim_sources if src["index"].startswith(INDEX_PREFIX)}  # cmdb / ti không phải alert
        non_alert = len({(src["index"], src["doc_id"]) for src in claim_sources if not src["index"].startswith(INDEX_PREFIX)})
        refs |= {i["doc_id"] for i in s["timeline"]["items"]}
        refs |= {d for st in s["what_happened"] for d in st["refs"]["doc_ids"]}
        md = render_markdown(s)
        ne = v.get("ne_reason") or {}
        rows.append({
            "cluster_id": cid, "family": family, "label": v["label"], "ne_code": ne.get("code"),
            "warnings": s["warnings"], "unresolved": [u["reason"] for u in s["unresolved"]],
            "unresolved_keys": [f"{family or 'out_of_family'}|{u['slot']}|{u['reason']}" for u in s["unresolved"]],
            "next_check_ids": [c["check_id"] for c in s["next_checks"]], "ne_key": f"{family or 'out_of_family'}|{ne.get('code')}|{','.join(ne.get('slots') or [])}",
            "claims": Counter(c["claim_type"] for g in s["evidence_assessment"].values() for c in g),
            "neutral": len(s["evidence_assessment"]["neutral"]), "next_checks": len(s["next_checks"]),
            "refs": len(refs), "refs_missing": len([d for d in refs if d not in alerts]), "non_alert_sources": non_alert,
            "timeline_null_ts": sum(1 for i in s["timeline"]["items"] if i["event_ts"] is None),
            "json_bytes": len(canonical_json(s).encode("utf-8")), "md_lines": md.count("\n"),
            "label_matches_prediction": v["label"] == pred["label"] and v.get("priority") == pred.get("priority"),
        })  # fmt: skip

    reject_policy_version_mismatch(rows)
    sample = sample_ids(rows, a.sample, a.seed)
    deterministic = all(canonical_json(summaries[cid]) == canonical_json(build(by_cluster[cid])) for cid in sample)
    ne_rows = [r for r in rows if r["label"] == "NEEDS_EVIDENCE"]
    stats = {
        "run_id": run["run_id"], "git_sha": run.get("git_sha"), "builder_version": BUILDER_VERSION, **_repo_state(), "split": a.split, "verdicts": len(verdicts), "built": len(rows),
        "failed": len(failures), "failures": failures[:20],
        "labels": dict(Counter(r["label"] for r in rows)), "families": dict(Counter(r["family"] or "out_of_family" for r in rows)),
        "ne_codes": dict(Counter(r["ne_code"] for r in ne_rows)),
        "warnings": dict(Counter(w for r in rows for w in r["warnings"])),
        "unresolved_reasons": dict(Counter(u for r in rows for u in r["unresolved"])),
        "claim_types": dict(sum((r["claims"] for r in rows), Counter())),
        "ne_with_unresolved": sum(1 for r in ne_rows if r["unresolved"]), "ne_total": len(ne_rows),
        "unresolved_by_family_slot_reason": dict(Counter(k for r in rows for k in r["unresolved_keys"]).most_common()),
        "ne_by_family_code_slots": dict(Counter(r["ne_key"] for r in ne_rows).most_common()),
        "ne_without_next_check": dict(Counter(r["ne_key"] for r in ne_rows if not r["next_checks"]).most_common()),
        "next_checks_used": dict(Counter(i for r in rows for i in r["next_check_ids"]).most_common()),
        "ne_with_next_check": sum(1 for r in ne_rows if r["next_checks"]),
        "neutral_claims": distribution([r["neutral"] for r in rows]), "json_bytes": distribution([r["json_bytes"] for r in rows]),
        "md_lines": distribution([r["md_lines"] for r in rows]),
        "refs_total": sum(r["refs"] for r in rows), "non_alert_sources_in_claims": sum(r["non_alert_sources"] for r in rows),
        "refs_missing_in_normalized": sum(r["refs_missing"] for r in rows),
        "timeline_items_without_ts": sum(r["timeline_null_ts"] for r in rows),
        "label_priority_equals_predictions": sum(r["label_matches_prediction"] for r in rows),
        "deterministic_on_sample": deterministic, "sample": sample,
        "inputs": {
            "predictions": _sha256(a.predictions), "verdicts": _sha256(a.run_dir / "verdicts.jsonl"),
            "ledger": _sha256(a.run_dir / "ledger.jsonl"), "run": _sha256(a.run_dir / "run.json"), "clusters": _sha256(a.clusters),
            "policies": {f: _sha256(a.policies_dir / f"{f}.yaml") for f in sorted(families)},
            "playbooks": {f: _sha256(a.playbooks_dir / f"{f}.yaml") for f in sorted(families | {"generic"}) if (a.playbooks_dir / f"{f}.yaml").exists()},
        },
    }  # fmt: skip
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "summary.json").write_text(json.dumps(stats, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    samples_dir = a.out / "samples"
    samples_dir.mkdir(exist_ok=True)
    for cid in sample:
        (samples_dir / f"{cid}.json").write_text(json.dumps(summaries[cid], ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
        (samples_dir / f"{cid}.md").write_text(render_markdown(summaries[cid]), encoding="utf-8", newline="\n")
    return stats


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.analysis.summary_feasibility", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)  # fmt: skip
    ap.add_argument("--split", default="dev", choices=("dev",), help="chỉ dev: val chỉ dùng đo metric, test bị cấm")
    ap.add_argument("--run-dir", required=True, type=Path, help="thư mục run (run.json, verdicts.jsonl, ledger.jsonl)")
    ap.add_argument("--predictions", required=True, type=Path, help="predictions.jsonl của lượt R0 (route, rule_applied)")
    ap.add_argument("--clusters", type=Path, default=Path("clusters/dev.jsonl"))
    ap.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    ap.add_argument("--policies-dir", type=Path, default=Path("policies"))
    ap.add_argument("--playbooks-dir", type=Path, default=Path("playbooks"))
    ap.add_argument("--sample", type=int, default=20)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args(argv)
    stats = audit(a)
    print(f"built {stats['built']}/{stats['verdicts']} (failed {stats['failed']}); out={a.out}")
    return 1 if stats["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
