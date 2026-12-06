"""B1.3 — Ingest + normalize + khử trùng lặp AIT-ADS, nạp vào OpenSearch theo tập.

Mỗi kịch bản -> index alerts-<split>-<scenario> (ví dụ alerts-dev-shaw), khớp pattern alerts-{split}-*.
Đồng thời ghi data/normalized/<scenario>.jsonl.gz để B1.4 (gom cụm) đọc lại mà không cần OpenSearch.
Báo cáo: out/ingest_report.md.

Dùng (chạy từ thư mục gốc repo, sau `make up`):
    python -m src.ingest.load_ait --split dev            # russellmitchell, shaw
    python -m src.ingest.load_ait --split val            # santos
    python -m src.ingest.load_ait --scenario fox         # một kịch bản
    python -m src.ingest.load_ait --split dev --no-opensearch   # chỉ chuẩn hoá, không nạp

Tham số --raw-dir mặc định data/ait_ads (chứa <scenario>_wazuh.json).
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

from dotenv import load_dotenv

from src.agents.triage.guard import EncryptedMappingStore, PrivacyInjectionGuard
from src.ingest.normalize import (
    SPLIT_OF,
    HostResolver,
    is_duplicate,
    is_skipped_line,
    normalize,
)

INDEX_TEMPLATE = {
    "index_patterns": ["alerts-*"],
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "dynamic": "strict",
            "properties": {
                "schema_version": {"type": "keyword"},
                "doc_id": {"type": "keyword"},
                "scenario": {"type": "keyword"},
                "split": {"type": "keyword"},
                "@timestamp": {"type": "date"},
                "rule": {
                    "properties": {
                        "id": {"type": "keyword"},
                        "level": {"type": "integer"},
                        "groups": {"type": "keyword"},
                        "mitre": {"type": "keyword"},
                        "description": {"type": "keyword"},
                    }
                },
                "suricata_signature": {"type": "keyword"},
                "host": {"type": "keyword"},
                "location": {"type": "keyword"},
                # Chuỗi, không phải kiểu ip: sau pseudonymize có dạng NET_EXT.45
                "src_ip": {"type": "keyword"},
                "dst_ip": {"type": "keyword"},
                "user": {"type": "keyword"},
                "src_user": {"type": "keyword"},
                "dst_user": {"type": "keyword"},
                "url": {"type": "keyword", "ignore_above": 2048},
                "user_agent": {"type": "keyword", "ignore_above": 1024},
                "process": {"type": "keyword"},
                "command_line": {"type": "text"},
                "full_log": {"type": "text"},
                # B1.3b (#126)
                "remote_ip": {"type": "keyword"},
                "auth_session": {"type": "keyword"},
                "auth_attempts": {"type": "integer"},
                "http_hostname": {"type": "keyword", "ignore_above": 512},
                "dns_query": {"type": "keyword", "ignore_above": 512},
                "dns_rrtype": {"type": "keyword"},
                # A1d (R46)
                "src_port": {"type": "integer"},
                "dst_port": {"type": "integer"},
                "flow_id": {"type": "keyword"},
                "tls_sni": {"type": "keyword", "ignore_above": 512},
                "tls_version": {"type": "keyword"},
                "tls_ja3": {"type": "keyword", "ignore_above": 1024},
                # B1.3c (#180). ignore_above: tên > 512 ký tự vẫn nằm trong _source nhưng không được index / tìm được;
                # tên miền hợp lệ tối đa 253 ký tự nên chỉ bỏ sót tên bất thường (tool đọc _source, không tìm theo trường).
                "dns_queries": {"type": "keyword", "ignore_above": 512},
                "dns_rrtypes": {"type": "keyword"},
                "dns_queries_status": {"type": "keyword"},  # R48
                "untrusted_fields": {"type": "keyword"},
                "injection_suspect": {"type": "boolean"},
                "pseudonymized": {"type": "boolean"},
            },
        },
    },
}


def read_alerts(path: Path):
    with path.open(encoding="utf-8") as f:
        for line in f:
            if is_skipped_line(line) or not line.strip():
                continue
            yield json.loads(line)


class OpenSearch:
    """Client tối giản qua HTTP (thư viện chuẩn), đủ cho template, tạo index, bulk, count."""

    def __init__(self, url: str) -> None:
        self.url = url.rstrip("/")

    def _req(self, method: str, path: str, body: bytes | dict | None = None,
             content_type: str = "application/json", ok_404: bool = False) -> dict:
        data = json.dumps(body).encode("utf-8") if isinstance(body, dict) else body
        req = urllib.request.Request(self.url + path, data=data, method=method,
                                     headers={"Content-Type": content_type})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            if ok_404 and e.code == 404:
                return {}
            raise RuntimeError(f"OpenSearch {method} {path}: {e.code} {e.read()[:500]!r}") from e
        return json.loads(raw) if raw else {}

    def ensure_template(self) -> None:
        self._req("PUT", "/_index_template/alerts", INDEX_TEMPLATE)

    def recreate(self, index: str) -> None:
        self._req("DELETE", f"/{index}", ok_404=True)
        self._req("PUT", f"/{index}", {"settings": {"refresh_interval": "-1"}})

    def bulk(self, index: str, docs: list[dict]) -> None:
        lines = []
        for d in docs:
            lines.append(json.dumps({"index": {"_index": index, "_id": d["doc_id"]}}))
            lines.append(json.dumps(d, ensure_ascii=False))
        body = ("\n".join(lines) + "\n").encode("utf-8")
        result = self._req("POST", "/_bulk", body, content_type="application/x-ndjson")
        if result.get("errors"):
            first = next(i for i in result["items"] if "error" in i["index"])
            raise RuntimeError(f"Lỗi khi nạp vào {index}: {first['index']['error']}")

    def finish(self, index: str) -> int:
        self._req("PUT", f"/{index}/_settings", {"index": {"refresh_interval": "1s"}})
        self._req("POST", f"/{index}/_refresh")
        return int(self._req("GET", f"/{index}/_count")["count"])


def ingest_scenario(scenario: str, raw_dir: Path, norm_dir: Path, os_client: OpenSearch | None,
                    batch: int, guard: PrivacyInjectionGuard) -> dict:
    path = raw_dir / f"{scenario}_wazuh.json"
    if not path.exists():
        raise FileNotFoundError(f"Không thấy {path}")
    t0 = time.time()

    # Lượt 1: học bảng agent.ip -> hostname
    resolver = HostResolver()
    for alert in read_alerts(path):
        resolver.observe(alert)
    resolver.finalize()

    # Lượt 2: chuẩn hoá, bỏ bản sao, ghi file + nạp OpenSearch
    index = f"alerts-{SPLIT_OF[scenario]}-{scenario}"
    if os_client:
        os_client.recreate(index)
    total = dup = 0
    host_sources: Counter = Counter()
    seen_ids: set[str] = set()
    dup_ids = 0
    injection_suspect = 0
    # Alert không xác định được host (agent-<ip>): đếm theo (location, rule) để biết đó là máy gì,
    # không ghi IP hay tên máy vào báo cáo (quy ước ẩn danh của D1.1).
    fallback_kinds: Counter = Counter()
    buf: list[dict] = []
    norm_dir.mkdir(parents=True, exist_ok=True)
    out_path = norm_dir / f"{scenario}.jsonl.gz"
    with gzip.open(out_path, "wt", encoding="utf-8") as out:
        for alert in read_alerts(path):
            total += 1
            if is_duplicate(alert):
                dup += 1
                continue
            doc, source = normalize(alert, scenario, resolver)
            doc = guard.process(doc).alert
            if doc["doc_id"] in seen_ids:
                dup_ids += 1
                continue
            seen_ids.add(doc["doc_id"])
            injection_suspect += int(doc["injection_suspect"])
            host_sources[source] += 1
            if source == "agent_ip_fallback":
                fallback_kinds[(doc["location"], doc["rule"]["id"])] += 1
            out.write(json.dumps(doc, ensure_ascii=False) + "\n")
            if os_client:
                buf.append(doc)
                if len(buf) >= batch:
                    os_client.bulk(index, buf)
                    buf = []
    if os_client and buf:
        os_client.bulk(index, buf)
    indexed = os_client.finish(index) if os_client else None

    kept = total - dup - dup_ids
    print(f"  {scenario}: {total:,} alert, bỏ {dup:,} bản sao -> {kept:,}"
          + (f", OpenSearch {index} = {indexed:,}" if os_client else "")
          + f" ({time.time() - t0:.0f}s)", flush=True)
    return {
        "scenario": scenario, "split": SPLIT_OF[scenario], "index": index, "total": total,
        "dup": dup, "dup_ids": dup_ids, "kept": kept, "indexed": indexed,
        "host_sources": host_sources, "injection_suspect": injection_suspect, "fallback_kinds": fallback_kinds,
        "mapped_hosts": len(resolver.mapping), "ambiguous_hosts": len(resolver.ambiguous),
    }


def write_report(results: list[dict], path: Path) -> None:
    lines = ["# Báo cáo ingest AIT-ADS (B1.3)", "",
             "| Kịch bản | Tập | Index | Alert gốc | Bỏ bản sao | Trùng doc_id | Còn lại | Injection suspect | Trong OpenSearch |",
             "|---|---|---|---|---|---|---|---|---|"]
    for r in results:
        idx = f"{r['indexed']:,}" if r["indexed"] is not None else "(không nạp)"
        lines.append(f"| {r['scenario']} | {r['split']} | `{r['index']}` | {r['total']:,} | {r['dup']:,} "
                     f"| {r['dup_ids']:,} | {r['kept']:,} | {r['injection_suspect']:,} | {idx} |")
    lines += ["", "## Nguồn host (chỉ số tổng hợp)", "",
              "| Kịch bản | predecoder | tra theo agent.ip | fallback | host đã ánh xạ | host mơ hồ |",
              "|---|---|---|---|---|---|"]
    for r in results:
        s = r["host_sources"]
        lines.append(f"| {r['scenario']} | {s['predecoder']:,} | {s['agent_ip_map']:,} "
                     f"| {s['agent_ip_fallback']:,} | {r['mapped_hosts']:,} | {r['ambiguous_hosts']:,} |")
    lines += ["", "## Alert dùng host fallback `agent-<ip>`: nguồn log và rule", "",
              "Nếu gần như toàn bộ là `/var/log/suricata/eve.json` + rule 86601 thì các agent đó là cảm biến Suricata "
              "(xem docs/data_notes.md).", "",
              "| Kịch bản | location | rule.id | số alert |", "|---|---|---|---|"]
    for r in results:
        for (loc, rule), n in r["fallback_kinds"].most_common(8):
            lines.append(f"| {r['scenario']} | `{loc}` | {rule} | {n:,} |")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    load_dotenv()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--split", choices=["dev", "val", "test"])
    g.add_argument("--scenario", choices=sorted(SPLIT_OF))
    ap.add_argument("--raw-dir", type=Path, default=Path("data/ait_ads"))
    ap.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    ap.add_argument("--report", type=Path, default=Path("out/ingest_report.md"))
    ap.add_argument("--opensearch-url", default="http://localhost:9200")
    ap.add_argument("--no-opensearch", action="store_true", help="chỉ chuẩn hoá, không nạp")
    ap.add_argument("--batch", type=int, default=2000)
    a = ap.parse_args()

    scenarios = [a.scenario] if a.scenario else [s for s, sp in SPLIT_OF.items() if sp == a.split]
    guard = PrivacyInjectionGuard(EncryptedMappingStore())
    os_client = None
    if not a.no_opensearch:
        os_client = OpenSearch(a.opensearch_url)
        try:
            os_client.ensure_template()
        except (OSError, RuntimeError) as e:
            sys.exit(f"Không kết nối được OpenSearch ({a.opensearch_url}): {e}\nĐã chạy `make up` chưa?")

    print(f"Nạp {', '.join(scenarios)} ...", flush=True)
    results = [ingest_scenario(s, a.raw_dir, a.norm_dir, os_client, a.batch, guard) for s in scenarios]
    write_report(results, a.report)
    print(f"Xong. Báo cáo: {a.report}")


if __name__ == "__main__":
    main()
