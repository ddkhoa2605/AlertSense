"""Dấu vân tay dữ liệu đã chuẩn hóa: kiểm hai máy có cùng dữ liệu mà không phải gửi file.

    python -m src.ingest.fingerprint                    # mọi file trong data/normalized
    python -m src.ingest.fingerprint --clusters clusters/dev.jsonl clusters/val.jsonl

Cùng file AIT-ADS + cùng code guard + cùng ALERTSENSE_PSEUDONYM_KEY thì in ra cùng dòng. Khác dòng nghĩa là
lệch token (khác khoá hoặc khác phiên bản guard) hoặc lệch dữ liệu; so số alert trước để biết là loại nào.
Băm trên các trường đã giả danh (doc_id, host, user, src_user, dst_user, src_ip), nên in ra không lộ gì.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from collections.abc import Iterable
from pathlib import Path

FIELDS = ("doc_id", "host", "user", "src_user", "dst_user", "src_ip")


def _digest(rows: Iterable[str]) -> str:
    h = hashlib.sha256()
    for row in sorted(rows):
        h.update(row.encode("utf-8") + b"\n")
    return h.hexdigest()[:16]


def normalized_fingerprint(path: Path) -> tuple[int, str]:
    with gzip.open(path, "rt", encoding="utf-8") as f:
        rows = [json.dumps([json.loads(line).get(k) for k in FIELDS], ensure_ascii=False) for line in f]
    return len(rows), _digest(rows)


def clusters_fingerprint(path: Path) -> tuple[int, str]:
    with path.open(encoding="utf-8") as f:
        clusters = [json.loads(line) for line in f if line.strip()]
    rows = [json.dumps([c["cluster_id"], c["key"], c["doc_ids"]], ensure_ascii=False, sort_keys=True) for c in clusters]
    return len(rows), _digest(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    ap.add_argument("--clusters", type=Path, nargs="*", default=[])
    a = ap.parse_args(argv)
    for path in sorted(a.norm_dir.glob("*.jsonl.gz")):
        n, digest = normalized_fingerprint(path)
        print(f"{path.name:<32} {n:>8,} alert  {digest}")
    for path in a.clusters:
        n, digest = clusters_fingerprint(path)
        print(f"{path.name:<32} {n:>8,} cụm    {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
