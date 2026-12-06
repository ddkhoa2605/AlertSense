"""So sánh model–model theo cụm trên các lần chạy cùng một tập (docs/eval_protocol.md).

python -m src.evaluation compare-models --run haiku=result/D-dev@aaa --run luna=result/D-dev@bbb [--run local=result/...] --out result/compare_models [--split dev]

Mỗi `--run label=thư_mục` là một lần chạy đã có `predictions.jsonl` (+ `extractor.json`, `run/*/verdicts.jsonl` nếu có). Chỉ ĐỌC kết quả đã chạy; không gọi LLM.
Ghi `compare_models.md` và `compare_models.jsonl` (một dòng mỗi cụm có khác biệt). `--split dev|val` thêm chấm nhãn để thấy tấn công bị gợi ý đóng nhầm theo model;
test bị khóa (cùng quy tắc `check_split_allowed` của harness). Bản tóm tắt điều tra (Investigation Summary) là hàm TẤT ĐỊNH: nó chỉ khác giữa các model khi nhãn,
slot, bằng chứng hay ne_reason khác nhau, nên script báo `summary_inputs_differ` thay vì sinh lại summary.
"""

from __future__ import annotations

import itertools
import json
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.evaluation.harness import Prediction, check_split_allowed, load_truth, score

PRED_FIELDS = ("label", "priority", "close_suggestion", "route", "family", "verifier", "downgraded_from")
MAX_LISTED = 40


class CompareModelsError(ValueError):
    pass


@dataclass
class Run:
    label: str
    path: Path
    predictions: dict[str, Prediction]
    extractor: dict[str, Any]
    verdicts: dict[str, dict[str, Any]] = field(default_factory=dict)


def parse_run_arg(text: str) -> tuple[str, Path]:
    if "=" not in text:
        raise CompareModelsError(f"--run phải có dạng nhãn=thư_mục, nhận {text!r}")
    label, path = text.split("=", 1)
    if not label.strip() or not path.strip():
        raise CompareModelsError(f"--run thiếu nhãn hoặc thư mục: {text!r}")
    return label.strip(), Path(path.strip())


def load_run(label: str, path: Path) -> Run:
    pred_file = path / "predictions.jsonl"
    if not pred_file.exists():
        raise CompareModelsError(f"{label}: không có {pred_file}")
    predictions: dict[str, Prediction] = {}
    for line in pred_file.read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            predictions[row["cluster_id"]] = Prediction(**row)
    extractor_file = path / "extractor.json"
    extractor = json.loads(extractor_file.read_text(encoding="utf-8")) if extractor_file.exists() else {}
    verdicts: dict[str, dict[str, Any]] = {}
    for vf in sorted((path / "run").glob("*/verdicts.jsonl")):
        for line in vf.read_text(encoding="utf-8").splitlines():
            if line.strip():
                v = json.loads(line)
                verdicts[v["cluster_id"]] = v  # run mới nhất thắng
    return Run(label, path, predictions, extractor, verdicts)


def _slot_values(pred: Prediction) -> dict[str, str]:
    return dict(pred.slots or {})


def _digest(run: Run, cluster_id: str) -> dict[str, Any]:
    """Phần đầu vào của Investigation Summary có thể khác theo model: nhãn, slot (giá trị + bằng chứng), ne_reason, câu trả lời."""
    v = run.verdicts.get(cluster_id)
    pred = run.predictions[cluster_id]
    if v is None:
        return {"label": pred.label, "slots": _slot_values(pred)}
    slots = {k: {"value": s.get("value"), "evidence": sorted(s.get("evidence") or [])} for k, s in (v.get("fact_slots") or {}).items()}
    return {"label": v.get("label"), "slots": slots, "ne_reason": v.get("ne_reason"), "evidence_refs": sorted(v.get("evidence_refs") or [])}


def _diff_fields(a: Prediction, b: Prediction) -> dict[str, tuple[Any, Any]]:
    out = {f: (getattr(a, f), getattr(b, f)) for f in PRED_FIELDS if getattr(a, f) != getattr(b, f)}
    sa, sb = _slot_values(a), _slot_values(b)
    slot_diff = {k: (sa.get(k), sb.get(k)) for k in sorted(set(sa) | set(sb)) if sa.get(k) != sb.get(k)}
    if slot_diff:
        out["slots"] = slot_diff  # type: ignore[assignment]
    return out


def run_info(run: Run) -> dict[str, Any]:
    ex = run.extractor
    classifier = ex.get("classifier") or {}
    preds = list(run.predictions.values())
    return {
        "label": run.label,
        "clusters": len(preds),
        "extractor_mode": ex.get("mode"),
        "provider": ex.get("provider"),
        "model": ex.get("model"),
        "classifier": classifier.get("mode"),
        "classifier_model": classifier.get("model"),
        "llm_calls": ex.get("llm_calls"),
        "failed_calls": ex.get("failed_calls"),
        "disagreements": ex.get("disagreements"),
        "cost_usd": round(sum(p.cost_usd or 0.0 for p in preds), 6),
        "latency_ms_total": sum(p.latency_ms or 0 for p in preds),
        "seconds": ex.get("seconds"),
        "uses_llm": bool(ex.get("provider")) or bool(classifier.get("enabled")),
    }


def compare(runs: list[Run], split: str | None = None) -> dict[str, Any]:
    if len(runs) < 2:
        raise CompareModelsError("cần ít nhất hai lần chạy")
    labels = [r.label for r in runs]
    if len(set(labels)) != len(labels):
        raise CompareModelsError(f"nhãn lần chạy trùng: {labels}")
    common = set.intersection(*(set(r.predictions) for r in runs))
    union = set.union(*(set(r.predictions) for r in runs))
    truth = None
    if split is not None:
        check_split_allowed(split)  # test bị khóa
        truth = load_truth(split)
    per_run: list[dict[str, Any]] = []
    for r in runs:
        info = run_info(r)
        preds = [r.predictions[c] for c in sorted(common)]
        info["labels"] = dict(Counter(p.label for p in preds))
        info["close_suggestions"] = sum(p.close_suggestion for p in preds)
        info["routes"] = dict(Counter(p.route for p in preds))
        if truth is not None:
            s = score(preds, truth)
            info["safety"] = {"recall_tp": s["recall_tp"], "not_missed": s["not_missed"], "fn_attack_closed_as_FP_or_BTP": len(s["fn"]),
                              "fp_reduction": s["fp_reduction"], "close_precision": s["close_precision"], "needs_evidence": s["needs_evidence"],
                              "false_alarm": s["false_alarm"]}
            attack_closed = sorted(p.cluster_id for p in preds if p.close_suggestion and truth.get(p.cluster_id) and truth[p.cluster_id].label == "MALICIOUS")
            info["attack_suggested_closed"] = attack_closed
        per_run.append(info)
    pairs = []
    diffs: dict[str, dict[str, Any]] = {}
    for a, b in itertools.combinations(runs, 2):
        same_label = same_close = same_all = same_summary = 0
        transitions: Counter[tuple[str, str]] = Counter()
        for c in sorted(common):
            pa, pb = a.predictions[c], b.predictions[c]
            d = _diff_fields(pa, pb)
            same_label += pa.label == pb.label
            same_close += pa.close_suggestion == pb.close_suggestion
            same_all += not d
            summary_differs = _digest(a, c) != _digest(b, c)
            same_summary += not summary_differs
            if pa.label != pb.label:
                transitions[(pa.label, pb.label)] += 1
            if d or summary_differs:
                entry = diffs.setdefault(c, {"cluster_id": c, "rule_id": pa.rule_id, "pairs": {}})
                entry["pairs"][f"{a.label} vs {b.label}"] = {"fields": d, "summary_inputs_differ": summary_differs}
        n = len(common) or 1
        pairs.append({"a": a.label, "b": b.label, "clusters": len(common), "agree_label": same_label, "agree_close": same_close, "agree_all": same_all,
                      "summary_inputs_same": same_summary, "agree_label_pct": round(100 * same_label / n, 2),
                      "label_transitions": {f"{x}->{y}": k for (x, y), k in sorted(transitions.items())}})
    risky = []
    for c in sorted(common):
        closes = {r.label: r.predictions[c].close_suggestion for r in runs}
        if len(set(closes.values())) > 1:
            risky.append({"cluster_id": c, "close_suggestion_by_model": closes, **({"truth": truth[c].label} if truth and c in truth else {})})
    return {"runs": per_run, "pairs": pairs, "common_clusters": len(common), "only_in_some": len(union - common), "differences": list(diffs.values()),
            "close_disagreements": risky, "split": split}


def _pct(a: int, b: int) -> str:
    return f"{a}/{b} ({100 * a / b:.1f}%)" if b else f"{a}/0"


def render(result: Mapping[str, Any]) -> str:
    lines = ["# So sánh model–model theo cụm", "", f"Cụm chung: **{result['common_clusters']}**; chỉ có ở một vài lần chạy: {result['only_in_some']} (không so). Tập chấm nhãn: {result['split'] or 'không'}.", ""]
    if not any(r["uses_llm"] for r in result["runs"]):
        lines += ["> **Không lần chạy nào gọi LLM** (extractor tất định, classifier off): khác biệt giữa các lần chạy không đến từ model.", ""]
    lines += ["## Cấu hình từng lần chạy", "", "| Nhãn | Extractor | Provider | Model | Classifier | Lời gọi | Lỗi | Bất đồng với tất định | USD | Giây |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in result["runs"]:
        lines.append(f"| {r['label']} | {r['extractor_mode']} | {r['provider']} | {r['model']} | {r['classifier']} ({r['classifier_model']}) | {r['llm_calls']} | {r['failed_calls']} | {r['disagreements']} | {r['cost_usd']} | {r['seconds']} |")
    lines += ["", "## Phân bố nhãn và gợi ý đóng (trên cụm chung)", "", "| Nhãn | TP | FP | BTP | NEEDS_EVIDENCE | Gợi ý đóng |", "|---|---|---|---|---|---|"]
    for r in result["runs"]:
        c = r["labels"]
        lines.append(f"| {r['label']} | {c.get('TP', 0)} | {c.get('FP', 0)} | {c.get('BTP', 0)} | {c.get('NEEDS_EVIDENCE', 0)} | {r['close_suggestions']} |")
    if result["split"]:
        lines += ["", "## An toàn theo nhãn", "", "| Nhãn | Recall TP | Không bỏ sót | Tấn công bị gợi ý đóng | FP reduction | Độ chính xác đóng | Báo động nhầm |", "|---|---|---|---|---|---|---|"]
        for r in result["runs"]:
            s = r["safety"]
            lines.append(f"| {r['label']} | {_pct(*s['recall_tp'])} | {_pct(*s['not_missed'])} | **{len(r['attack_suggested_closed'])}** | {_pct(*s['fp_reduction'])} | {_pct(*s['close_precision'])} | {_pct(*s['false_alarm'])} |")
    lines += ["", "## Đồng thuận từng cặp", "", "| Cặp | Cụm | Cùng nhãn | Cùng gợi ý đóng | Giống hoàn toàn | Summary cùng đầu vào |", "|---|---|---|---|---|---|"]
    for p in result["pairs"]:
        n = p["clusters"]
        lines.append(f"| {p['a']} vs {p['b']} | {n} | {_pct(p['agree_label'], n)} | {_pct(p['agree_close'], n)} | {_pct(p['agree_all'], n)} | {_pct(p['summary_inputs_same'], n)} |")
    for p in result["pairs"]:
        if p["label_transitions"]:
            lines += ["", f"Chuyển nhãn {p['a']} → {p['b']}: " + ", ".join(f"{k}: {v}" for k, v in p["label_transitions"].items())]
    lines += ["", f"## Cụm mà các model bất đồng về gợi ý đóng ({len(result['close_disagreements'])})", ""]
    for row in result["close_disagreements"][:MAX_LISTED]:
        lines.append(f"- `{row['cluster_id']}` {row['close_suggestion_by_model']}" + (f" (nhãn: {row['truth']})" if "truth" in row else ""))
    if len(result["close_disagreements"]) > MAX_LISTED:
        lines.append(f"- ... và {len(result['close_disagreements']) - MAX_LISTED} cụm nữa trong compare_models.jsonl")
    lines += ["", f"## Cụm có khác biệt ({len(result['differences'])})", "", "Chi tiết từng cụm (trường khác, slot khác, `summary_inputs_differ`) trong `compare_models.jsonl`.", ""]
    for d in result["differences"][:MAX_LISTED]:
        for pair, info in d["pairs"].items():
            lines.append(f"- `{d['cluster_id']}` ({pair}): {', '.join(info['fields']) or 'chỉ khác đầu vào summary'}" + ("; summary khác" if info["summary_inputs_differ"] else ""))
    lines += ["", "> Investigation Summary là hàm tất định: summary chỉ khác khi nhãn, slot, bằng chứng hoặc ne_reason khác (`summary_inputs_differ`). Không nội dung nào trong summary do LLM viết."]
    return "\n".join(lines) + "\n"


def run_compare_models(run_args: list[str], out_dir: Path, split: str | None = None) -> tuple[Path, dict[str, Any]]:
    runs = [load_run(*parse_run_arg(a)) for a in run_args]
    result = compare(runs, split)
    out_dir.mkdir(parents=True, exist_ok=True)
    md = out_dir / "compare_models.md"
    md.write_text(render(result), encoding="utf-8", newline="\n")
    with (out_dir / "compare_models.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for d in result["differences"]:
            fh.write(json.dumps(d, ensure_ascii=False, sort_keys=True, default=list) + "\n")
    (out_dir / "compare_models.json").write_text(json.dumps({k: v for k, v in result.items() if k != "differences"}, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return md, result
