"""B1.4 — Pre-triage: gom alert đã chuẩn hoá thành cụm (đặc tả MVP 6.3, plan mục 3.2).

Cấu hình v1 (chốt 14/11):
  - khoá (rule.id, host, src_ip), host là host đã chuẩn hoá ở B1.3;
  - sắp alert theo thời gian trong từng khoá, mở cụm mới khi hai alert liền nhau cách nhau quá 30 phút;
  - reopen = true khi cụm kéo dài quá 24 giờ tính từ alert đầu (bản offline của "mở lại sau 24 giờ");
  - đại diện cụm: rule.level cao nhất, bằng nhau thì alert sớm nhất;
  - suppression: AUTO_BENIGN_CANDIDATE khi cụm khớp config/suppression.yaml (task 3.3), còn lại null.

Đọc alert đã chuẩn hoá (đầu ra của B1.3) từ data/normalized/<scenario>.jsonl.gz (mặc định) hoặc từ OpenSearch, index
alerts-<split>-<scenario> (`--source opensearch`); ghi clusters/<split>.jsonl và báo cáo nén. Hai nguồn cho cùng một file cụm
khi OpenSearch được nạp từ cùng data/normalized (python -m src.ingest.load_opensearch): cách gom và đánh số cụm không phụ thuộc
thứ tự đọc alert.

Dùng:
    python -m src.pretriage.cluster --split dev
    python -m src.pretriage.cluster --split val
    python -m src.pretriage.cluster --split dev --source opensearch [--opensearch-url http://localhost:9200]
"""

from __future__ import annotations

import argparse
import gzip
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from src.ingest.normalize import SPLIT_OF
from src.pretriage import suppression as sup

SCHEMA_VERSION = "1"
CLUSTER_CONFIG_VERSION = "v1"
GAP = timedelta(minutes=30)
REOPEN_AFTER = timedelta(hours=24)


def parse_ts(value: str) -> datetime:
    """ISO 8601: '2022-01-21T00:02:27.000000Z' (AIT) hoặc '2025-03-05T00:00:34.390+0000' (Wazuh)."""
    text = value.replace("Z", "+00:00")
    if len(text) > 5 and text[-5] in "+-" and text[-3] != ":":
        text = text[:-2] + ":" + text[-2:]
    return datetime.fromisoformat(text)


@dataclass
class _Alert:
    ts: datetime
    ts_raw: str
    doc_id: str
    level: int
    signature: str | None


@dataclass
class _Cluster:
    key: tuple[str, str, str | None]
    alerts: list[_Alert] = field(default_factory=list)


def cluster_alerts(alerts: list[dict], gap: timedelta = GAP) -> list[_Cluster]:
    """Gom danh sách NormalizedAlert thành cụm theo cấu hình v1. Trả về cụm theo thứ tự (first_ts, khoá)."""
    by_key: dict[tuple[str, str, str | None], list[_Alert]] = defaultdict(list)
    for a in alerts:
        key = (a["rule"]["id"], a["host"], a.get("src_ip"))
        by_key[key].append(_Alert(parse_ts(a["@timestamp"]), a["@timestamp"], a["doc_id"],
                                  int(a["rule"]["level"]), a.get("suricata_signature")))
    clusters: list[_Cluster] = []
    for key, items in by_key.items():
        items.sort(key=lambda x: (x.ts, x.doc_id))
        current = _Cluster(key, [items[0]])
        for prev, cur in zip(items, items[1:]):
            if cur.ts - prev.ts > gap:
                clusters.append(current)
                current = _Cluster(key, [])
            current.alerts.append(cur)
        clusters.append(current)
    # Đánh số theo (first_ts, rule.id, doc_id của alert đầu): không dùng host / src_ip vì đó là token ẩn danh,
    # đổi cách tạo token (D1.1) không được làm đổi cluster_id mà phiếu gán nhãn đang dùng.
    clusters.sort(key=lambda c: (c.alerts[0].ts, c.key[0], c.alerts[0].doc_id))
    return clusters


def to_record(c: _Cluster, scenario: str, n: int) -> dict:
    first, last = c.alerts[0], c.alerts[-1]
    rep = max(c.alerts, key=lambda a: (a.level, -a.ts.timestamp()))
    sigs = Counter(a.signature for a in c.alerts if a.signature)
    return {
        "schema_version": SCHEMA_VERSION,
        "cluster_id": f"cl-{scenario}-{n}",
        "cluster_config_version": CLUSTER_CONFIG_VERSION,
        "scenario": scenario,
        "split": SPLIT_OF[scenario],
        "key": {"rule_id": c.key[0], "host": c.key[1], "src_ip": c.key[2]},
        "first_ts": first.ts_raw,
        "last_ts": last.ts_raw,
        "alert_count": len(c.alerts),
        "doc_ids": [a.doc_id for a in c.alerts],
        "representative_doc_id": rep.doc_id,
        "suricata_signatures": [s for s, _ in sigs.most_common()],
        "suppression": None,
        "reopen": last.ts - first.ts > REOPEN_AFTER,
    }


def read_normalized(path: Path) -> list[dict]:
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def apply_suppression(
    records: list[dict], rules: list[dict], ips_of: dict[str, set[str]] | None = None
) -> tuple[Counter, Counter]:
    """Ghi AUTO_BENIGN_CANDIDATE cho cụm khớp danh sách suppression, trừ cụm chạm IP nghi vấn hoặc nằm trên máy nghi
    vấn trong cửa sổ bị quét (rào chắn, src/pretriage/suppression.py).

    `records` là cụm của MỘT kịch bản. `ips_of`: doc_id -> {src_ip, dst_ip} của alert; thiếu thì chỉ xét src_ip của khoá.
    Trả về (số cụm được suppress, số cụm bị rào chắn giữ lại), đếm theo id mục suppression.
    """
    hits: Counter = Counter()
    blocked: Counter = Counter()
    if not rules:
        return hits, blocked
    suspicious = sup.suspicious_ips(records)
    host_windows = sup.suspicious_host_windows(records)
    ips_of = ips_of or {}
    for r in records:
        if (rid := sup.matching_rule(r, rules)) is None:
            continue
        touched = {r["key"]["src_ip"]} | set().union(*(ips_of.get(d, set()) for d in r["doc_ids"]))
        if touched & suspicious or sup.touches_suspicious_host(r, host_windows):
            blocked[rid] += 1
            continue
        r["suppression"] = sup.AUTO_BENIGN
        hits[rid] += 1
    return hits, blocked


def read_opensearch(scenario: str, url: str) -> list[dict]:
    """Mọi alert của kịch bản từ index alerts-<split>-<scenario>, phân trang search_after (không bị cắt ở 10.000)."""
    from src.tools.opensearch_store import OpenSearchClient

    client = OpenSearchClient(url)
    index = f"alerts-{SPLIT_OF[scenario]}-{scenario}"
    if not client.index_exists(index):
        raise FileNotFoundError(f"OpenSearch {url} chưa có index {index}. Nạp trước: python -m src.ingest.load_opensearch --scenario {scenario}")
    return list(client.search_all(index, {"match_all": {}}))


def load_alerts(scenario: str, norm_dir: Path, source: str = "file", opensearch_url: str | None = None) -> list[dict]:
    if source == "opensearch":
        from src.tools.opensearch_store import DEFAULT_URL

        return read_opensearch(scenario, opensearch_url or DEFAULT_URL)
    path = norm_dir / f"{scenario}.jsonl.gz"
    if not path.exists():
        raise FileNotFoundError(f"Không thấy {path}. Chạy B1.3 trước: python -m src.ingest.load_ait --scenario {scenario}")
    return read_normalized(path)


def run_scenario(
    scenario: str, norm_dir: Path, rules: list[dict] | None = None, *, source: str = "file", opensearch_url: str | None = None
) -> tuple[list[dict], dict]:
    alerts = load_alerts(scenario, norm_dir, source, opensearch_url)
    records = [to_record(c, scenario, i) for i, c in enumerate(cluster_alerts(alerts), start=1)]
    ips_of = {a["doc_id"]: {i for i in (a.get("src_ip"), a.get("dst_ip")) if i} for a in alerts}
    suppressed, guarded = apply_suppression(records, rules or [], ips_of)
    suri = [r for r in records if r["key"]["rule_id"] == "86601"]
    stats = {
        "scenario": scenario,
        "alerts": len(alerts),
        "clusters": len(records),
        "reopen": sum(r["reopen"] for r in records),
        "singletons": sum(r["alert_count"] == 1 for r in records),
        "suricata_clusters": len(suri),
        "suricata_mixed": sum(len(r["suricata_signatures"]) > 1 for r in suri),
        "rules": Counter(r["key"]["rule_id"] for r in records),
        "suppressed": suppressed,
        "guarded": guarded,
        "largest": sorted(records, key=lambda r: -r["alert_count"])[:5],
    }
    return records, stats


def write_report(split: str, stats: list[dict], path: Path, suppression_path: Path | None = None) -> None:
    total_a = sum(s["alerts"] for s in stats)
    total_c = sum(s["clusters"] for s in stats)
    lines = [
        f"# Báo cáo gom cụm (B1.4) — tập {split}", "",
        f"Cấu hình `{CLUSTER_CONFIG_VERSION}`: khoá (rule.id, host, src_ip), khoảng lặng 30 phút, "
        "reopen khi cụm kéo dài quá 24 giờ.", "",
        "| Kịch bản | Alert | Cụm | Tỉ lệ nén | Cụm 1 alert | Cụm reopen | Cụm Suricata | Cụm Suricata lẫn chữ ký |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for s in stats:
        lines.append(f"| {s['scenario']} | {s['alerts']:,} | {s['clusters']:,} | "
                     f"{s['alerts'] / max(s['clusters'], 1):.1f}× | {s['singletons']:,} | {s['reopen']:,} | "
                     f"{s['suricata_clusters']:,} | {s['suricata_mixed']:,} |")
    lines.append(f"| **Tổng** | **{total_a:,}** | **{total_c:,}** | **{total_a / max(total_c, 1):.1f}×** | | | | |")
    hits: Counter = sum((s["suppressed"] for s in stats), Counter())
    guarded: Counter = sum((s["guarded"] for s in stats), Counter())
    src = f"`{suppression_path.as_posix()}`" if suppression_path else "không dùng"
    lines += ["", f"Suppression (task 3.3, danh sách {src}): **{sum(hits.values()):,}** cụm ghi "
              f"`{sup.AUTO_BENIGN}`, **{sum(guarded.values()):,}** cụm khớp nhưng bị rào chắn (IP hoặc máy nghi vấn) giữ lại."]
    if hits or guarded:
        lines += ["", "| Mục suppression | Cụm suppress | Cụm bị rào chắn giữ |", "|---|---|---|"]
        lines += [f"| `{k}` | {hits[k]:,} | {guarded[k]:,} |" for k in sorted(set(hits) | set(guarded))]
    for s in stats:
        lines += ["", f"## {s['scenario']}", "", "Rule có nhiều cụm nhất:", "",
                  "| rule.id | số cụm |", "|---|---|"]
        lines += [f"| {r} | {c:,} |" for r, c in s["rules"].most_common(10)]
        lines += ["", "Cụm lớn nhất:", "", "| cluster_id | rule | host | src_ip | alert | reopen |",
                  "|---|---|---|---|---|---|"]
        for r in s["largest"]:
            k = r["key"]
            lines.append(f"| {r['cluster_id']} | {k['rule_id']} | {k['host']} | {k['src_ip']} | "
                         f"{r['alert_count']:,} | {r['reopen']} |")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", choices=["dev", "val", "test"], required=True)
    ap.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    ap.add_argument("--source", choices=["file", "opensearch"], default="file",
                    help="đọc alert từ data/normalized (mặc định) hay từ OpenSearch alerts-<split>-<scenario>")
    ap.add_argument("--opensearch-url", default=None, help="mặc định http://localhost:9200")
    ap.add_argument("--out-dir", type=Path, default=Path("clusters"))
    ap.add_argument("--report", type=Path, default=None, help="mặc định reports/b1.4_clusters_<split>.md")
    ap.add_argument("--suppression", type=Path, default=sup.DEFAULT_PATH,
                    help="danh sách suppression (D1.8); mặc định config/suppression.yaml")
    a = ap.parse_args()
    rules = sup.load_rules(a.suppression)

    scenarios = [s for s, sp in SPLIT_OF.items() if sp == a.split]
    all_records, all_stats = [], []
    for s in scenarios:
        records, stats = run_scenario(s, a.norm_dir, rules, source=a.source, opensearch_url=a.opensearch_url)
        print(f"  {s}: {stats['alerts']:,} alert -> {stats['clusters']:,} cụm", flush=True)
        all_records += records
        all_stats.append(stats)
    a.out_dir.mkdir(parents=True, exist_ok=True)
    out = a.out_dir / f"{a.split}.jsonl"
    with out.open("w", encoding="utf-8") as f:
        for r in all_records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    report = a.report or Path("reports") / f"b1.4_clusters_{a.split}.md"
    write_report(a.split, all_stats, report, a.suppression)
    print(f"Xong. {out} ({len(all_records):,} cụm), báo cáo: {report}")


if __name__ == "__main__":
    main()
