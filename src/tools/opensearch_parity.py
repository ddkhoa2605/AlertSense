"""Kiểm `OpenSearchStore` cho kết quả GIỐNG HỆT `NormalizedStore` trên cùng dữ liệu.

Với mỗi cụm: `alerts_in_cluster`, và `alerts_on_host` / `alerts_from_source` / `alerts_to_destination` cho host của cụm và mọi IP
của cụm, trên các cửa sổ mà tool thật dùng (±10 phút, ±60 phút, ±6 giờ quanh cụm, và một cửa sổ cắt ngang giữa cụm để thử biên
`[start, end)` ở mức micro giây). Thêm `collected_window` của từng kịch bản. So danh sách `doc_id` theo đúng thứ tự, và so toàn
bộ bản ghi của `alerts_in_cluster`.

Dùng (sau `python -m src.ingest.load_opensearch --split dev`):
    python -m src.tools.opensearch_parity --split dev
    python -m src.tools.opensearch_parity --split dev --limit 200   # thử nhanh
"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path

from src.tools.base import parse_ts
from src.tools.opensearch_store import DEFAULT_URL, OpenSearchStore
from src.tools.store import NormalizedStore

MARGINS = (timedelta(minutes=10), timedelta(hours=1), timedelta(hours=6))


def _ids(alerts) -> list[str]:
    return [a["doc_id"] for a in alerts]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--split", choices=["dev", "val"], default="dev")
    ap.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    ap.add_argument("--clusters", type=Path, help="mặc định clusters/<split>.jsonl")
    ap.add_argument("--opensearch-url", default=DEFAULT_URL)
    ap.add_argument("--limit", type=int, help="chỉ kiểm N cụm đầu")
    a = ap.parse_args(argv)

    clusters_path = a.clusters or Path(f"clusters/{a.split}.jsonl")
    file_store = NormalizedStore(a.norm_dir, clusters_path)
    os_store = OpenSearchStore(clusters_path, url=a.opensearch_url)
    cluster_ids = file_store.cluster_ids()[: a.limit] if a.limit else file_store.cluster_ids()

    mismatches: list[str] = []
    checks = 0
    for scenario in sorted({file_store.cluster(c)["scenario"] for c in cluster_ids}):
        checks += 1
        if file_store.collected_window(scenario) != os_store.collected_window(scenario):
            mismatches.append(f"collected_window {scenario}: {file_store.collected_window(scenario)} != {os_store.collected_window(scenario)}")

    for n, cid in enumerate(cluster_ids, 1):
        cluster = file_store.cluster(cid)
        scenario = cluster["scenario"]
        own_file, own_os = file_store.alerts_in_cluster(cid), os_store.alerts_in_cluster(cid)
        checks += 1
        if list(own_file) != list(own_os):
            mismatches.append(f"alerts_in_cluster {cid}")
        first, last = parse_ts(cluster["first_ts"]), parse_ts(cluster["last_ts"])
        windows = [(first - m, last + m) for m in MARGINS] + [(first, first + (last - first) / 2)]
        ips = sorted({a[f] for a in own_file for f in ("src_ip", "dst_ip") if a.get(f)})
        queries = [("alerts_on_host", cluster["key"]["host"])]
        queries += [(q, ip) for ip in ips for q in ("alerts_from_source", "alerts_to_destination")]
        for method, value in queries:
            for start, end in windows:
                checks += 1
                got_file = _ids(getattr(file_store, method)(scenario, value, start, end))
                got_os = _ids(getattr(os_store, method)(scenario, value, start, end))
                if got_file != got_os:
                    mismatches.append(f"{method} {cid} {value} [{start.isoformat()}, {end.isoformat()}): "
                                      f"file {len(got_file)} / opensearch {len(got_os)}")
        if n % 500 == 0:
            print(f"  {n}/{len(cluster_ids)} cụm, {checks:,} phép so, {len(mismatches)} lệch", file=sys.stderr)

    print(f"{len(cluster_ids)} cụm, {checks:,} phép so, {len(mismatches)} lệch")
    for m in mismatches[:20]:
        print("  LỆCH", m)
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
