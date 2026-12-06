"""Khảo sát cấu trúc file *_wazuh.json của AIT-ADS trước khi viết bước normalize (B1.2 / B1.3).

Trả lời các câu hỏi cần chốt cho hợp đồng NormalizedAlert và cho câu hỏi của A
(docs/label_definitions.md mục 7):
  - Trường nào có mặt bao nhiêu % (id, timestamp, predecoder.hostname, data.srcip / src_ip ...)?
  - Alert Suricata (rule 86601) lấy "host" từ đâu được: predecoder? location? agent?
  - Có bao nhiêu alert thuộc fast.log / mail.info (sẽ bị bỏ khi khử trùng lặp)?

Không cần OpenSearch, không cần thư viện ngoài. Ghi kết quả ra một file Markdown để gửi nhóm.

Dùng:
    python -m src.ingest.inspect_raw data/ait_ads/russellmitchell_wazuh.json data/ait_ads/shaw_wazuh.json \
        --out out/inspect_dev.md
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

DUP_LOCATIONS = {"/var/log/suricata/fast.log", "/var/log/mail.info"}
SURICATA_RULE = "86601"

# Các đường dẫn trường cần biết có mặt hay không (theo đặc tả 6.1 và plan 3.1)
FIELDS = [
    "id",
    "timestamp",
    "@timestamp",
    "location",
    "full_log",
    "agent.name",
    "agent.ip",
    "manager.name",
    "predecoder.hostname",
    "predecoder.program_name",
    "decoder.name",
    "rule.id",
    "rule.level",
    "rule.groups",
    "rule.mitre.id",
    "rule.description",
    "data.srcip",
    "data.dstip",
    "data.src_ip",
    "data.dest_ip",
    "data.srcuser",
    "data.dstuser",
    "data.url",
    "data.id",
    "data.protocol",
    "data.alert.signature",
    "data.alert.signature_id",
    "data.http.hostname",
    "data.http.url",
    "data.http.http_user_agent",
    "data.dns.query",
    "data.flow_id",
    "data.in_iface",
    "data.host",
    "data.hostname",
]


def get(obj: dict, path: str):
    cur = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def short(value, n: int = 60) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return text if len(text) <= n else text[: n - 1] + "…"


def inspect_file(path: Path) -> dict:
    total = skipped = 0
    present = Counter()
    present_suri = Counter()
    locations = Counter()
    rules = Counter()
    suri_host_candidates = defaultdict(Counter)  # field -> giá trị -> số lần
    examples: dict[str, dict] = {}

    with path.open(encoding="utf-8") as f:
        for line in f:
            if "The average number" in line:  # dòng thống kê, build_wazuh_table.py cũng bỏ
                skipped += 1
                continue
            try:
                j = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue
            total += 1
            rid = str(get(j, "rule.id"))
            loc = j.get("location", "")
            rules[rid] += 1
            locations[loc] += 1
            is_suri = rid == SURICATA_RULE
            for field in FIELDS:
                if get(j, field) not in (None, "", []):
                    present[field] += 1
                    if is_suri:
                        present_suri[field] += 1
            if is_suri and loc not in DUP_LOCATIONS:
                for field in ("location", "agent.name", "agent.ip", "predecoder.hostname",
                              "data.in_iface", "data.host", "data.dest_ip"):
                    v = get(j, field)
                    if v not in (None, ""):
                        suri_host_candidates[field][short(v, 40)] += 1
            kind = "suricata" if is_suri else "wazuh"
            if loc in DUP_LOCATIONS:
                kind = "duplicate_" + kind
            examples.setdefault(kind, j)

    return {
        "file": path.name,
        "total": total,
        "skipped": skipped,
        "present": present,
        "present_suri": present_suri,
        "n_suri": rules[SURICATA_RULE],
        "locations": locations,
        "rules": rules,
        "suri_host_candidates": suri_host_candidates,
        "examples": examples,
    }


def render(results: list[dict]) -> str:
    out = ["# Khảo sát *_wazuh.json (B1.2 / B1.3)", ""]
    for r in results:
        n, ns = r["total"], max(r["n_suri"], 1)
        dup = sum(c for loc, c in r["locations"].items() if loc in DUP_LOCATIONS)
        out += [
            f"## {r['file']}",
            "",
            f"- Số alert: **{n:,}** (bỏ qua {r['skipped']} dòng thống kê / lỗi)",
            f"- Alert Suricata (rule {SURICATA_RULE}): {r['n_suri']:,}",
            f"- Alert trùng lặp sẽ bị bỏ (fast.log + mail.info): {dup:,} ({dup / max(n, 1):.1%})",
            f"- Còn lại sau khử trùng lặp: **{n - dup:,}**",
            "",
            "### Trường có mặt",
            "",
            "| Trường | Mọi alert | Chỉ Suricata |",
            "|---|---|---|",
        ]
        for field in FIELDS:
            out.append(f"| `{field}` | {r['present'][field] / max(n, 1):.1%} | "
                       f"{r['present_suri'][field] / ns:.1%} |")
        out += ["", "### Location (top 25)", "", "| location | số alert |", "|---|---|"]
        for loc, c in r["locations"].most_common(25):
            out.append(f"| `{loc}` | {c:,} |")
        out += ["", "### Rule (top 20)", "", "| rule.id | số alert |", "|---|---|"]
        for rid, c in r["rules"].most_common(20):
            out.append(f"| {rid} | {c:,} |")
        out += ["", "### Suricata (eve.json): trường nào phân biệt được cảm biến / máy?", ""]
        for field, counter in r["suri_host_candidates"].items():
            vals = ", ".join(f"`{v}` ({c:,})" for v, c in counter.most_common(8))
            out.append(f"- `{field}`: {len(counter)} giá trị khác nhau — {vals}")
        out += ["", "### Alert mẫu (1 alert mỗi loại, full_log cắt ngắn)", ""]
        for kind, j in r["examples"].items():
            j = json.loads(json.dumps(j))
            if isinstance(j.get("full_log"), str):
                j["full_log"] = short(j["full_log"], 200)
            out += [f"**{kind}**", "", "```json", json.dumps(j, ensure_ascii=False, indent=2)[:4000], "```", ""]
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("--out", type=Path, default=Path("out/inspect_raw.md"))
    a = ap.parse_args()
    results = []
    for p in a.files:
        print(f"Đang đọc {p} ...", flush=True)
        results.append(inspect_file(p))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(render(results), encoding="utf-8")
    print(f"Xong. Kết quả: {a.out}")


if __name__ == "__main__":
    main()
