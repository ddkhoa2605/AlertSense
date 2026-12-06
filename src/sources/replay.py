"""B1.7 — Phát lại AIT-ADS qua AlertSource (đặc tả MVP 6.1: chế độ replay, tăng tốc x10–x100).

Đọc data/normalized/<scenario>.jsonl.gz (đầu ra của B1.3, đã chuẩn hoá và ẩn danh), trả NormalizedAlert
theo thứ tự (@timestamp, doc_id).

Tốc độ:
  - speed=None: phát nhanh nhất có thể (dùng cho eval, xử lý theo lô).
  - speed=k: thời gian giữa hai alert = khoảng cách thời gian thật / k (k=100: 1 giờ dữ liệu ≈ 36 giây).
  - max_gap: trần khoảng cách giữa hai alert liên tiếp (giây, theo giờ dữ liệu), để bỏ qua các quãng im
    lặng dài (ban đêm) khi demo. None = không giới hạn.

Bộ nhớ: lượt 1 chỉ đọc thời gian để kiểm thứ tự. File đã đúng thứ tự thì lượt 2 đọc tuần tự, gần như không
tốn bộ nhớ. File lệch thứ tự thì nạp các dòng (nén zlib) vào bộ nhớ rồi sắp xếp.

Dùng:
    python -m src.sources.replay --scenario shaw --limit 5                    # in 5 alert đầu (JSON lines)
    python -m src.sources.replay --scenario shaw --speed 100 --max-gap 60     # mô phỏng real-time
    python -m src.sources.replay --split dev --out out/replay_dev.jsonl       # cả tập, ghi ra file
    python -m src.sources.replay --scenario shaw --summary --validate         # chỉ đếm và kiểm hợp đồng
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
import time
import zlib
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path

from src.ingest.normalize import SPLIT_OF
from src.pretriage.cluster import parse_ts
from src.sources.alert_source import AlertSource, SequentialSource

DEFAULT_NORM_DIR = Path("data/normalized")
_TS = re.compile(r'"@timestamp":\s*"([^"]+)"')
_DOC = re.compile(r'"doc_id":\s*"([^"]+)"')


def _line_key(line: str) -> tuple[datetime, str]:
    """(@timestamp, doc_id) của một dòng JSON, không cần parse cả dòng."""
    ts, doc = _TS.search(line), _DOC.search(line)
    if ts and doc:
        return parse_ts(ts.group(1)), doc.group(1)
    obj = json.loads(line)
    return parse_ts(obj["@timestamp"]), str(obj["doc_id"])


class ReplaySource(AlertSource):
    """Phát lại một kịch bản AIT-ADS đã chuẩn hoá."""

    def __init__(
        self,
        scenario: str,
        norm_dir: Path = DEFAULT_NORM_DIR,
        speed: float | None = None,
        max_gap: float | None = None,
        limit: int | None = None,
        since: str | None = None,
        until: str | None = None,
        validate: bool = False,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        if scenario not in SPLIT_OF:
            raise ValueError(f"Kịch bản không có trong AIT-ADS: {scenario!r}. Chọn một trong {sorted(SPLIT_OF)}")
        if speed is not None and speed <= 0:
            raise ValueError("speed phải > 0 (hoặc None để phát nhanh nhất)")
        if max_gap is not None and max_gap < 0:
            raise ValueError("max_gap phải >= 0")
        self.scenario = scenario
        self.name = f"replay:{scenario}"
        self.path = Path(norm_dir) / f"{scenario}.jsonl.gz"
        self.speed, self.max_gap, self.limit = speed, max_gap, limit
        self.since = parse_ts(since) if since else None
        self.until = parse_ts(until) if until else None
        self.validate = validate
        self._clock, self._sleep = clock, sleep
        self.out_of_order = 0  # số dòng lệch thứ tự trong file, điền sau lượt 1

    # --- đọc file ---

    def _lines(self) -> Iterator[str]:
        if not self.path.exists():
            raise FileNotFoundError(
                f"Không thấy {self.path}. Chạy B1.3 trước: python -m src.ingest.load_ait --scenario {self.scenario}"
            )
        with gzip.open(self.path, "rt", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    yield line

    def _in_range(self, ts: datetime) -> bool:
        return (self.since is None or ts >= self.since) and (self.until is None or ts <= self.until)

    def _ordered_lines(self) -> Iterator[str]:
        """Các dòng trong khoảng [since, until] theo thứ tự (@timestamp, doc_id)."""
        prev, out_of_order = None, 0
        for line in self._lines():  # lượt 1: chỉ kiểm thứ tự
            key = _line_key(line)
            if prev is not None and key < prev:
                out_of_order += 1
            prev = key
        self.out_of_order = out_of_order

        if out_of_order == 0:
            for line in self._lines():
                if self._in_range(_line_key(line)[0]):
                    yield line
            return

        buffered = []
        for line in self._lines():
            key = _line_key(line)
            if self._in_range(key[0]):
                buffered.append((key, zlib.compress(line.encode("utf-8"))))
        buffered.sort(key=lambda item: item[0])
        for _, blob in buffered:
            yield zlib.decompress(blob).decode("utf-8")

    # --- phát ---

    def _check(self, alert: dict) -> None:
        from src.agents.triage.contracts import validate

        errors = validate(alert, "normalized_alert")
        if errors:
            raise ValueError(f"{self.name}: alert {alert.get('doc_id')} sai hợp đồng normalized_alert: {errors[:3]}")

    def alerts(self) -> Iterator[dict]:
        start_wall = self._clock()
        virtual = 0.0  # giây dữ liệu đã trôi qua (sau khi cắt bằng max_gap)
        prev_ts: datetime | None = None
        for count, line in enumerate(self._ordered_lines()):
            if self.limit is not None and count >= self.limit:
                return
            alert = json.loads(line)
            if self.validate:
                self._check(alert)
            ts = parse_ts(alert["@timestamp"])
            if self.speed is not None:
                if prev_ts is not None:
                    gap = (ts - prev_ts).total_seconds()
                    virtual += gap if self.max_gap is None else min(gap, self.max_gap)
                wait = start_wall + virtual / self.speed - self._clock()
                if wait > 0:
                    self._sleep(wait)
            prev_ts = ts
            yield alert


def replay_split(split: str, norm_dir: Path = DEFAULT_NORM_DIR, **kwargs) -> SequentialSource:
    """Phát lần lượt các kịch bản của một tập (dev, val, test), theo thứ tự tên kịch bản.

    limit (nếu có) áp cho từng kịch bản.
    """
    scenarios = sorted(s for s, sp in SPLIT_OF.items() if sp == split)
    if not scenarios:
        raise ValueError(f"Tập không hợp lệ: {split!r}. Chọn dev, val hoặc test")
    return SequentialSource([ReplaySource(s, norm_dir, **kwargs) for s in scenarios], name=f"replay:{split}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Phát lại AIT-ADS đã chuẩn hoá (B1.7)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--split", choices=["dev", "val", "test"])
    g.add_argument("--scenario", choices=sorted(SPLIT_OF))
    ap.add_argument("--norm-dir", type=Path, default=DEFAULT_NORM_DIR)
    ap.add_argument(
        "--speed", type=float, default=None, help="hệ số tăng tốc, ví dụ 10 hoặc 100; bỏ trống = nhanh nhất"
    )
    ap.add_argument("--max-gap", type=float, default=None, help="trần khoảng lặng giữa hai alert (giây dữ liệu)")
    ap.add_argument("--limit", type=int, default=None, help="số alert tối đa (mỗi kịch bản)")
    ap.add_argument("--since", default=None, help="chỉ phát alert từ thời điểm này (ISO 8601)")
    ap.add_argument("--until", default=None, help="chỉ phát alert tới thời điểm này (ISO 8601)")
    ap.add_argument("--validate", action="store_true", help="kiểm từng alert theo contracts/normalized_alert.json")
    ap.add_argument("--out", type=Path, default=None, help="ghi JSON lines ra file thay vì màn hình")
    ap.add_argument("--summary", action="store_true", help="không in alert, chỉ in thống kê")
    args = ap.parse_args(argv)

    opts = dict(
        speed=args.speed,
        max_gap=args.max_gap,
        limit=args.limit,
        since=args.since,
        until=args.until,
        validate=args.validate,
    )
    source = (
        replay_split(args.split, args.norm_dir, **opts)
        if args.split
        else ReplaySource(args.scenario, args.norm_dir, **opts)
    )

    out = None
    if args.out and not args.summary:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        out = args.out.open("w", encoding="utf-8")
    elif not args.summary:
        out = sys.stdout

    t0, n, first, last = time.monotonic(), 0, None, None
    try:
        with source:
            for alert in source:
                n += 1
                first = first or alert["@timestamp"]
                last = alert["@timestamp"]
                if out:
                    out.write(json.dumps(alert, ensure_ascii=False) + "\n")
    finally:
        if out and out is not sys.stdout:
            out.close()

    parts = source.sources if isinstance(source, SequentialSource) else [source]
    disorder = sum(p.out_of_order for p in parts)
    print(
        f"{source.name}: {n:,} alert, từ {first} tới {last}, {time.monotonic() - t0:.1f}s"
        + (f"; file lệch thứ tự {disorder:,} dòng (đã sắp lại)" if disorder else ""),
        file=sys.stderr,
    )
    if args.out and not args.summary:
        print(f"Đã ghi {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
