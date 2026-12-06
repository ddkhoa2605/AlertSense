"""So hai predictions.jsonl về các trường quyết định (label, close_suggestion, route, priority, slot cũ...), bỏ qua latency, cost và metadata mới.

python scripts/compare_registry_equivalence.py <baseline_dir> <candidate_dir>   # exit 0 nếu không đổi, 1 nếu có cụm khác
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

FIELDS = ("rule_id", "label", "priority", "close_suggestion", "route", "rule_applied", "verifier", "downgraded_from", "family", "has_template", "slots", "alert_count")


def load(path: Path) -> dict[str, dict]:
    rows = [json.loads(line) for line in (path / "predictions.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    return {r["cluster_id"]: {k: r.get(k) for k in FIELDS} for r in rows}


def main(argv: list[str]) -> int:
    base, cand = load(Path(argv[1])), load(Path(argv[2]))
    only_base, only_cand = sorted(set(base) - set(cand)), sorted(set(cand) - set(base))
    changed = sorted(c for c in set(base) & set(cand) if base[c] != cand[c])
    print(f"baseline {len(base)} cụm, candidate {len(cand)} cụm; chỉ có ở baseline {len(only_base)}, chỉ có ở candidate {len(only_cand)}, khác nhau {len(changed)}")
    for c in changed[:20]:
        diff = {k: (base[c][k], cand[c][k]) for k in FIELDS if base[c][k] != cand[c][k]}
        print(" ", c, diff)
    return 0 if not (only_base or only_cand or changed) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
