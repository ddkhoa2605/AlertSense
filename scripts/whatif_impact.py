"""Tác động THEO CỤM của chế độ what-if: so lần chạy legacy với lần chạy `--registry-mode whatif` trên cùng tập (cùng dữ liệu, cùng commit).

python scripts/whatif_impact.py <legacy_dir> <whatif_dir> [--split dev|val] [--out dir]

Ghi `whatif_impact.md` / `.jsonl`: số cụm đổi nhãn và gợi ý đóng, NEEDS_EVIDENCE trước/sau, chuyển nhãn, theo family, và (có --split) an toàn theo nhãn: tấn công bị gợi ý
đóng, recall TP, FP reduction. Mọi số đều là CẬN TRÊN GIẢ ĐỊNH (Registry duyệt giả lập), không phải kết quả vận hành. Test bị khóa như harness.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.evaluation.harness import Prediction, check_split_allowed, load_truth, score  # noqa: E402

BANNER = "> **CẬN TRÊN GIẢ ĐỊNH (CONTEXT_APPROVAL_WHAT_IF): Registry duyệt giả lập, không phải kết quả vận hành.**"


class WhatIfError(ValueError):
    pass


def load(path: Path) -> dict[str, Prediction]:
    f = path / "predictions.jsonl"
    if not f.exists():
        raise WhatIfError(f"không có {f}")
    return {r["cluster_id"]: Prediction(**r) for r in (json.loads(x) for x in f.read_text(encoding="utf-8").splitlines() if x.strip())}


def check_whatif_dir(path: Path) -> dict[str, Any]:
    mode = path / "context_mode.json"
    if not mode.exists():
        raise WhatIfError(f"{path} không có context_mode.json: không phải lần chạy --registry-mode whatif")
    info = json.loads(mode.read_text(encoding="utf-8"))
    if not info.get("verdicts_changed_by_registry") or info.get("mode") != "CONTEXT_APPROVAL_WHAT_IF":
        raise WhatIfError(f"{path} không phải chế độ whatif (verdicts_changed_by_registry != true)")
    return info


def analyze(legacy: dict[str, Prediction], whatif: dict[str, Prediction], split: str | None = None) -> dict[str, Any]:
    common = sorted(set(legacy) & set(whatif))
    if not common:
        raise WhatIfError("hai lần chạy không có cụm chung")
    changed: list[dict[str, Any]] = []
    transitions: Counter[str] = Counter()
    slot_flips: Counter[tuple[str, str, str, str]] = Counter()
    slot_changed_clusters = 0
    by_family: dict[str, Counter[str]] = {}
    for cid in common:
        a, b = legacy[cid], whatif[cid]
        fam = by_family.setdefault(a.family or "(ngoài family)", Counter())
        fam["clusters"] += 1
        flipped = False
        for slot in sorted(set(a.slots or {}) | set(b.slots or {})):
            va, vb = (a.slots or {}).get(slot), (b.slots or {}).get(slot)
            if va != vb:
                slot_flips[(a.family or "(ngoài family)", slot, str(va), str(vb))] += 1
                flipped = True
        slot_changed_clusters += flipped
        fam["slot_changed"] += flipped
        if (a.label, a.close_suggestion, a.priority) != (b.label, b.close_suggestion, b.priority):
            changed.append({"cluster_id": cid, "family": a.family, "rule_id": a.rule_id, "legacy": {"label": a.label, "priority": a.priority, "close": a.close_suggestion, "route": a.route},
                            "whatif": {"label": b.label, "priority": b.priority, "close": b.close_suggestion, "route": b.route}})
            transitions[f"{a.label}->{b.label}" + (" +đóng" if b.close_suggestion and not a.close_suggestion else "") + (" -đóng" if a.close_suggestion and not b.close_suggestion else "")] += 1
            fam["changed"] += 1
    result: dict[str, Any] = {
        "banner": BANNER, "clusters": len(common), "changed": len(changed), "transitions": dict(sorted(transitions.items())),
        "needs_evidence": {"legacy": sum(legacy[c].label == "NEEDS_EVIDENCE" for c in common), "whatif": sum(whatif[c].label == "NEEDS_EVIDENCE" for c in common)},
        "close_suggestions": {"legacy": sum(legacy[c].close_suggestion for c in common), "whatif": sum(whatif[c].close_suggestion for c in common)},
        "by_family": {k: dict(v) for k, v in sorted(by_family.items())}, "changed_clusters": changed,
        "slot_changed_clusters": slot_changed_clusters,
        "slot_flips": [{"family": f, "slot": sl, "from": x, "to": y, "clusters": n} for (f, sl, x, y), n in sorted(slot_flips.items(), key=lambda kv: (-kv[1], kv[0]))],
    }
    if split is not None:
        check_split_allowed(split)
        truth = load_truth(split)
        for name, preds in (("legacy", legacy), ("whatif", whatif)):
            rows = [preds[c] for c in common]
            s = score(rows, truth)
            mal_closed = sorted(p.cluster_id for p in rows if p.close_suggestion and p.cluster_id in truth and truth[p.cluster_id].label == "MALICIOUS")
            result.setdefault("safety", {})[name] = {
                "recall_tp": s["recall_tp"], "fn": len(s["fn"]), "attack_suggested_closed": mal_closed, "fp_reduction": s["fp_reduction"],
                "close_precision": s["close_precision"], "needs_evidence": s["needs_evidence"],
            }
    return result


def _pct(a: int, b: int) -> str:
    return f"{a}/{b} ({100 * a / b:.1f}%)" if b else f"{a}/0"


def render(r: dict[str, Any]) -> str:
    ne, cl = r["needs_evidence"], r["close_suggestions"]
    lines = ["# Tác động what-if theo cụm", "", r["banner"], "", f"Cụm chung: **{r['clusters']}**; cụm đổi nhãn, ưu tiên hoặc gợi ý đóng: **{r['changed']}**; cụm có slot đổi giá trị: **{r['slot_changed_clusters']}**.", "",
             f"- NEEDS_EVIDENCE: {ne['legacy']} → {ne['whatif']} ({ne['whatif'] - ne['legacy']:+d})", f"- Gợi ý đóng: {cl['legacy']} → {cl['whatif']} ({cl['whatif'] - cl['legacy']:+d})", ""]
    if r["transitions"]:
        lines += ["## Chuyển trạng thái", "", "| Chuyển | Cụm |", "|---|---|"] + [f"| {k} | {v} |" for k, v in r["transitions"].items()] + [""]
    if r["slot_flips"]:
        lines += ["## Slot đổi giá trị (context đổi bằng chứng nhưng nhãn có thể chưa đổi vì còn blocker khác, ví dụ coverage)", "", "| Family | Slot | Từ | Sang | Cụm |", "|---|---|---|---|---|"]
        lines += [f"| {f['family']} | {f['slot']} | {f['from']} | {f['to']} | {f['clusters']} |" for f in r["slot_flips"][:30]] + [""]
    lines += ["## Theo family", "", "| Family | Cụm | Đổi nhãn/đóng | Đổi slot |", "|---|---|---|---|"] + [f"| {k} | {v['clusters']} | {v.get('changed', 0)} | {v.get('slot_changed', 0)} |" for k, v in r["by_family"].items()] + [""]
    if "safety" in r:
        lines += ["## An toàn theo nhãn", "", "| | Recall TP | FN (tấn công ra FP/BTP) | Tấn công bị gợi ý đóng | FP reduction | Độ chính xác đóng | NEEDS_EVIDENCE |", "|---|---|---|---|---|---|---|"]
        for name in ("legacy", "whatif"):
            s = r["safety"][name]
            lines.append(f"| {name} | {_pct(*s['recall_tp'])} | {s['fn']} | **{len(s['attack_suggested_closed'])}** | {_pct(*s['fp_reduction'])} | {_pct(*s['close_precision'])} | {_pct(*s['needs_evidence'])} |")
        bad = r["safety"]["whatif"]["attack_suggested_closed"]
        lines += ["", f"**Tấn công bị gợi ý đóng ở what-if: {len(bad)}**" + (" (PHẢI là 0): " + ", ".join(f"`{c}`" for c in bad[:20]) if bad else " (đạt)")]
    lines += ["", "Chi tiết từng cụm đổi: `whatif_impact.jsonl`.", "", r["banner"]]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("legacy", type=Path)
    ap.add_argument("whatif", type=Path)
    ap.add_argument("--split", choices=["dev", "val", "test"])
    ap.add_argument("--out", type=Path, default=None, help="mặc định: thư mục whatif")
    a = ap.parse_args(argv)
    check_whatif_dir(a.whatif)
    result = analyze(load(a.legacy), load(a.whatif), a.split)
    out = a.out or a.whatif
    out.mkdir(parents=True, exist_ok=True)
    (out / "whatif_impact.md").write_text(render(result), encoding="utf-8", newline="\n")
    with (out / "whatif_impact.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for c in result["changed_clusters"]:
            fh.write(json.dumps(c, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.write(render(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
