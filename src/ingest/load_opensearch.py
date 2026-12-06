"""Nạp `data/normalized/<scenario>.jsonl.gz` (đã qua guard) vào OpenSearch, index `alerts-<split>-<scenario>`.

Khác `load_ait`: KHÔNG đọc dữ liệu thô và KHÔNG chuẩn hóa lại. Alert vào OpenSearch là đúng bản ghi mà `clusters/<split>.jsonl` và
`NormalizedStore` đang dùng, nên token giả danh trùng nhau và `OpenSearchStore` cho kết quả giống hệt (kiểm bằng
`python -m src.tools.opensearch_parity`). Dùng chung index template `alerts` với `load_ait` (mapping strict).

Dùng (sau `docker compose up -d opensearch`):
    python -m src.ingest.load_opensearch --split dev        # russellmitchell, shaw
    python -m src.ingest.load_opensearch --split val        # santos
    python -m src.ingest.load_opensearch --scenario shaw

Tập test bị từ chối trừ khi có `--allow-test` (chỉ eval cuối).
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

from src.ingest.load_ait import OpenSearch
from src.ingest.normalize import SPLIT_OF
from src.tools.opensearch_store import DEFAULT_URL

BATCH = 2000


def load_scenario(client: OpenSearch, scenario: str, norm_dir: Path) -> tuple[str, int]:
    path = norm_dir / f"{scenario}.jsonl.gz"
    if not path.exists():
        raise FileNotFoundError(f"không có {path} (chạy python -m src.ingest.load_ait --scenario {scenario} --no-opensearch)")
    index = f"alerts-{SPLIT_OF[scenario]}-{scenario}"
    client.recreate(index)
    batch: list[dict] = []
    seen: set[str] = set()
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            alert = json.loads(line)
            if alert.get("pseudonymized") is not True:
                raise ValueError(f"{path}: alert {alert.get('doc_id')} chưa qua guard (pseudonymized != true)")
            if alert["doc_id"] in seen:
                raise ValueError(f"{path}: doc_id trùng {alert['doc_id']}")
            seen.add(alert["doc_id"])
            batch.append(alert)
            if len(batch) >= BATCH:
                client.bulk(index, batch)
                batch = []
    if batch:
        client.bulk(index, batch)
    count = client.finish(index)
    if count != len(seen):
        raise RuntimeError(f"{index}: OpenSearch có {count} document, file có {len(seen)} alert")
    return index, count


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--split", choices=["dev", "val", "test"])
    group.add_argument("--scenario", choices=sorted(SPLIT_OF))
    ap.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    ap.add_argument("--opensearch-url", default=DEFAULT_URL)
    ap.add_argument("--allow-test", action="store_true", help="cho nạp tập test (chỉ eval cuối)")
    a = ap.parse_args(argv)

    scenarios = [a.scenario] if a.scenario else sorted(s for s, split in SPLIT_OF.items() if split == a.split)
    if any(SPLIT_OF[s] == "test" for s in scenarios) and not a.allow_test:
        sys.exit("tập test chỉ được nạp cho eval cuối: thêm --allow-test")
    client = OpenSearch(a.opensearch_url)
    try:
        client.ensure_template()
    except Exception as e:  # noqa: BLE001 - báo lỗi kết nối thân thiện
        sys.exit(f"Không kết nối được OpenSearch ({a.opensearch_url}): {e}\nĐã chạy `docker compose up -d opensearch` chưa?")
    for scenario in scenarios:
        index, count = load_scenario(client, scenario, a.norm_dir)
        print(f"{index}: {count:,} alert")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
