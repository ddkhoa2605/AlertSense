"""Gom cụm thành sự cố (D2.1) cho một tập, ghi incidents/<split>.jsonl và báo cáo.

    python -m src.correlation --split dev
    python -m src.correlation --split val      # chỉ để đo; không dùng để chỉnh bảng tactic

Báo cáo (reports/d2.1_incidents_<split>.md) liệt kê kỹ thuật MITRE gặp trong dữ liệu mà bảng chưa có, để bổ sung.
Không chạy tập test (chống leakage) trừ eval cuối với --allow-test.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from src.correlation.engine import correlate
from src.correlation.tactics import TACTIC_NAME


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.correlation", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)  # fmt: skip
    ap.add_argument("--split", choices=["dev", "val", "test"], required=True)
    ap.add_argument("--clusters", type=Path, help="mặc định clusters/<split>.jsonl")
    ap.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    ap.add_argument("--out", type=Path, help="mặc định incidents/<split>.jsonl")
    ap.add_argument("--report", type=Path, help="mặc định reports/d2.1_incidents_<split>.md")
    ap.add_argument("--allow-test", action="store_true")
    ap.add_argument("--db", action="store_true", help="nạp sự cố vào Postgres (DATABASE_URL trong .env)")
    a = ap.parse_args(argv)
    if a.split == "test" and not a.allow_test:
        sys.exit("tập test chỉ cho eval cuối (--allow-test)")

    from src.tools.store import NormalizedStore

    clusters_path = a.clusters or Path(f"clusters/{a.split}.jsonl")
    store = NormalizedStore(a.norm_dir, clusters_path, allow_test=a.allow_test)
    clusters = [store.cluster(cid) for cid in store.cluster_ids()]
    result = correlate(clusters, store.alerts_in_cluster)

    out = a.out or Path(f"incidents/{a.split}.jsonl")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="\n") as f:
        f.writelines(json.dumps(inc.to_record(), ensure_ascii=False) + "\n" for inc in result.incidents)

    multi = [i for i in result.incidents if len(i.tactics) >= 2]
    in_incident = sum(len(i.cluster_ids) for i in result.incidents)
    lines = [
        f"# Sự cố (D2.1) — tập {a.split}",
        "",
        f"{len(clusters):,} cụm → {len(result.incidents)} sự cố; {in_incident:,} cụm thuộc một sự cố "
        f"({sum(len(i.signal_clusters) for i in result.incidents)} cụm có tín hiệu, phần còn lại gắn kèm). "
        f"**{len(multi)} sự cố có ≥ 2 tactic** (routing quy tắc 2 đưa Tier-2), gồm "
        f"{sum(len(i.cluster_ids) for i in multi):,} cụm.",
        "",
        "| Sự cố | Kịch bản | Bắt đầu | Kết thúc | Tactic (kill-chain) | Cụm tín hiệu | Cụm gắn |",
        "| --- | --- | --- | --- | --- | ---: | ---: |",
    ]
    for inc in sorted(result.incidents, key=lambda i: (-len(i.tactics), -len(i.cluster_ids))):
        tactics = " → ".join(TACTIC_NAME.get(t, t) for t in inc.tactics)
        lines.append(
            f"| {inc.incident_id} | {inc.scenario} | {inc.to_record()['first_ts']} | {inc.to_record()['last_ts']} | "
            f"{tactics} | {len(inc.signal_clusters)} | {len(inc.attached_clusters)} |"
        )
    tactic_count = Counter(t for i in result.incidents for t in i.tactics)
    lines += ["", "## Tactic theo số sự cố", "", "| Tactic | Số sự cố |", "| --- | ---: |"]
    lines += [f"| {TACTIC_NAME.get(t, t)} ({t}) | {n} |" for t, n in tactic_count.most_common()]
    lines += ["", "## Kỹ thuật MITRE chưa có trong bảng (`src/correlation/tactics.py`)", ""]
    lines.append(", ".join(sorted(result.unknown_techniques)) or "Không có.")
    report = a.report or Path(f"reports/d2.1_incidents_{a.split}.md")
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{len(result.incidents)} sự cố ({len(multi)} có ≥ 2 tactic) -> {out}; báo cáo {report}")
    if a.db:
        from src.api.core import db
        from src.config import get_settings
        from src.correlation.db import save_incidents

        with db.connect(get_settings().database_url) as conn:
            n = save_incidents(conn, result.incidents, {c["cluster_id"]: c for c in clusters},
                               {c["scenario"] for c in clusters})  # fmt: skip
        print(f"Đã nạp {n} sự cố vào Postgres")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
