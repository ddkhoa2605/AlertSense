"""Sinh `coverage.yaml` what-if từ phép đo THẬT của AIT-LDS (stats.log và eve.json của cảm biến Suricata gốc), cho `--registry-mode whatif --coverage-whatif`.

python scripts/make_coverage_whatif.py --spec spec.json --out coverage_whatif.yaml

`spec.json`: {"scenarios": [{"scenario": "russellmitchell", "lds_json": "...", "ads": "data/ait_ads/..._wazuh.json", "norm": "<norm-dir>/....jsonl.gz",
  "ip_map": "agent_ip -> tên cảm biến (json)", "window": ["2022-01-21T00", "2022-01-25T00"]}]}.
`lds_json` do `scripts/ait_context_study/lds_sensors.py` ghi (PR #227): với mỗi cảm biến có `stats` (first, last, gaps_gt_120s) và `eve.alerts_per_hour`.

Bằng chứng đến từ ĐO ĐẠC:
- operational: khoảng stats.log có nhịp liên tục (cắt tại mỗi khoảng trống > 120 giây), từ bản ghi đầu đến bản ghi cuối.
- data: các GIỜ trong cửa sổ replay mà số alert eve.json của LDS bằng số alert Wazuh ADS của cùng cảm biến, và nằm trong khoảng operational. Giờ lệch thì cắt khoảng.
Phần KHÔNG đo được: khai báo (declared) cảm biến nào CẦN để trả lời câu hỏi đóng. what-if giả định là mọi cảm biến có phép đo; đây là giả định, ghi rõ trong `provenance`.
Nhãn `assurance: AUTHORIZED` là điều kiện của bộ nạp (provenance và evidence bắt buộc), KHÔNG phải phê duyệt của con người: provenance mở đầu bằng `WHAT-IF`.
Chỉ đọc metadata LDS (CC BY-NC-SA 4.0) và alert dev; không đọc nhãn hay dữ liệu test.
"""

from __future__ import annotations

import argparse
import collections
import gzip
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

UTC = timezone.utc  # noqa: UP017
MAX_GAP_S = 120
HOUR = timedelta(hours=1)


class CoverageWhatIfError(ValueError):
    pass


def parse(ts: str) -> datetime:
    value = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def operational_segments(stats: dict[str, Any]) -> list[tuple[datetime, datetime]]:
    """[first, last] cắt tại các khoảng trống > MAX_GAP_S; thiếu stats thì không có khoảng nào (không suy diễn)."""
    if not stats.get("first") or not stats.get("last"):
        return []
    start, end = parse(stats["first"]), parse(stats["last"])
    gaps = sorted((parse(ts), timedelta(seconds=size)) for ts, size in stats.get("gaps_gt_120s", ()))
    if stats.get("n_gaps_gt_120s", len(gaps)) > len(gaps):
        raise CoverageWhatIfError("stats có nhiều khoảng trống hơn danh sách đã lưu (bị cắt ở 30): không thể dựng khoảng operational đáng tin")
    segments: list[tuple[datetime, datetime]] = []
    for gap_start, size in gaps:
        if gap_start > start:
            segments.append((start, gap_start))
        start = max(start, gap_start + size)
    if start < end:
        segments.append((start, end))
    return segments


def _hours(lo: str, hi: str) -> list[datetime]:
    cur, end = parse(lo + ":00:00"), parse(hi + ":00:00")
    out = []
    while cur < end:
        out.append(cur)
        cur += HOUR
    return out


def data_segments(eve_per_hour: dict[str, int], ads_per_hour: dict[str, int], window: tuple[str, str], operational: list[tuple[datetime, datetime]]) -> list[tuple[datetime, datetime]]:
    """Các giờ trong cửa sổ có eve == ADS VÀ nằm trọn trong một khoảng operational; gộp giờ liền kề. Giờ lệch (kể cả 0 so với >0) cắt khoảng."""
    eve = {k[:13]: v for k, v in eve_per_hour.items()}
    ok: list[datetime] = []
    for hour in _hours(*window):
        key = hour.strftime("%Y-%m-%dT%H")
        in_alive = any(a <= hour and hour + HOUR <= b for a, b in operational)
        if in_alive and eve.get(key, 0) == ads_per_hour.get(key, 0):
            ok.append(hour)
    merged: list[tuple[datetime, datetime]] = []
    for hour in ok:
        if merged and merged[-1][1] == hour:
            merged[-1] = (merged[-1][0], hour + HOUR)
        else:
            merged.append((hour, hour + HOUR))
    return merged


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sensor_tokens(ads_path: Path, norm_path: Path, ip_map: dict[str, str]) -> tuple[dict[str, str], dict[str, collections.Counter[str]]]:
    """tên cảm biến -> token `host` của alert (cùng giá trị pipeline dùng), và số alert eve.json của ADS theo giờ."""
    with gzip.open(norm_path, "rt", encoding="utf-8") as fh:
        host_of = {a["doc_id"]: a["host"] for a in map(json.loads, fh)}
    votes: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    per_hour: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    with ads_path.open(encoding="utf-8") as fh:
        for line in fh:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if not str(d.get("location", "")).endswith("eve.json"):
                continue
            sensor = ip_map.get((d.get("agent") or {}).get("ip"))
            if sensor is None:
                continue
            per_hour[sensor][d["@timestamp"][:13]] += 1
            token = host_of.get(d.get("id"))
            if token:
                votes[sensor][token] += 1
    tokens: dict[str, str] = {}
    for sensor, counter in votes.items():
        if len(counter) != 1:
            raise CoverageWhatIfError(f"cảm biến {sensor} khớp nhiều token host: {dict(counter)}")
        tokens[sensor] = next(iter(counter))
    return tokens, per_hour


def build(specs: list[dict[str, Any]]) -> dict[str, Any]:
    inventories: list[dict[str, Any]] = []
    attestations: list[dict[str, Any]] = []
    report: list[dict[str, Any]] = []
    for spec in specs:
        sc = spec["scenario"]
        lds = json.loads(Path(spec["lds_json"]).read_text(encoding="utf-8"))
        ip_map = json.loads(Path(spec["ip_map"]).read_text(encoding="utf-8"))
        tokens, ads_hours = sensor_tokens(Path(spec["ads"]), Path(spec["norm"]), ip_map)
        window = (spec["window"][0], spec["window"][1])
        measured = sorted(s for s in lds if s in tokens)
        skipped = sorted(s for s in lds if s not in tokens)
        if not measured:
            raise CoverageWhatIfError(f"{sc}: không cảm biến nào vừa có phép đo LDS vừa có alert ADS")
        inventories.append({
            "id": f"whatif_{sc}_sources", "scenario": sc, "sources": [tokens[s] for s in measured], "assurance": "AUTHORIZED",
            "provenance": "WHAT-IF (KHÔNG phải phê duyệt của con người): giả định mọi cảm biến Suricata có phép đo LDS đều cần để trả lời câu hỏi đóng",
            "evidence": f"AIT-LDS {sc}: stats.log và eve.json của {', '.join(measured)}",
        })
        for sensor in measured:
            ops = operational_segments(lds[sensor]["stats"])
            data = data_segments(lds[sensor]["eve"]["alerts_per_hour"], dict(ads_hours.get(sensor, {})), window, ops)
            for layer, segs, how in (
                ("operational", ops, f"stats.log liên tục, khoảng trống tối đa ≤ {MAX_GAP_S}s ({lds[sensor]['stats'].get('max_gap_s')}s)"),
                ("data", data, "số alert eve.json (LDS) bằng số alert Wazuh ADS theo giờ trong cửa sổ replay, và cảm biến đang hoạt động"),
            ):
                for i, (a, b) in enumerate(segs):
                    attestations.append({
                        "id": f"whatif_{sc}_{sensor}_{layer}_{i}", "scenario": sc, "source": tokens[sensor], "layer": layer, "valid_from": _iso(a), "valid_to": _iso(b),
                        "assurance": "AUTHORIZED", "provenance": "WHAT-IF: do phép đo AIT-LDS, không phải khẳng định của người phê duyệt", "evidence": f"{sensor}: {how}",
                    })
            report.append({"scenario": sc, "sensor": sensor, "token": tokens[sensor], "operational": [[_iso(a), _iso(b)] for a, b in ops], "data_segments": len(data),
                           "data_hours": sum(int((b - a) / HOUR) for a, b in data)})
        if skipped:
            report.append({"scenario": sc, "skipped_without_ads_alerts_or_token": skipped})
    return {"inventories": inventories, "attestations": attestations, "_report": report}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--spec", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    result = build(json.loads(a.spec.read_text(encoding="utf-8"))["scenarios"])
    report = result.pop("_report")
    header = "# WHAT-IF coverage từ phép đo AIT-LDS. KHÔNG phải phê duyệt của con người, KHÔNG phải kết quả vận hành. Chỉ dùng với --registry-mode whatif.\n"
    a.out.write_text(header + yaml.safe_dump(result, sort_keys=False, allow_unicode=True, width=200), encoding="utf-8", newline="\n")
    a.out.with_suffix(".report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
