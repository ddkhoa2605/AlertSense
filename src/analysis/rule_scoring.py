"""A1.4 — Bảng chấm điểm rule trên dev (L4), cùng Dương (D1.5).

Sinh `docs/rule_scoring.csv` từ `labels/dev/l1.csv` (B1.6) và `clusters/dev.jsonl` (B1.4). Một dòng là một nhóm
cụm theo `key.rule_id`; riêng rule 86601 tách theo chữ ký đầu tiên của cụm (chữ ký nhiều alert nhất), vì mọi
alert Suricata dùng chung rule 86601.

Tính theo **cụm**, không theo alert: sản phẩm triage cụm, và tỉ lệ theo alert có thể sai lệch lớn
(31101: 99% alert là tấn công nhưng chỉ 20% cụm là MALICIOUS).

Bốn tiêu chí, mỗi tiêu chí 1–3 điểm (plan A1.4; giải thích và ngưỡng ở docs/rule_scoring.md):
  s_volume   (tự động) số cụm trên dev: ≥ 30 → 3, 5–29 → 2, < 5 → 1
  s_mix      (tự động) nhãn theo cụm: lẫn (có cả MALICIOUS và BENIGN) → 3, chỉ MALICIOUS → 2, chỉ BENIGN → 1
             (MVP 8: ưu tiên rule có nhãn lẫn, vì đó là chỗ điều tra hơn được baseline R)
  question   (người chấm) có câu hỏi quyết định rõ
  tool       (người chấm) tool của D1.3 trả lời được với trường đã có

Chạy lại sau khi L1 hoặc cụm đổi: cột tự động được tính lại, cột của người chấm (A_*, D_*, final_*, family, selected,
note) được giữ theo khoá (rule_id, signature). Chỉ dùng dữ liệu dev.

    python -m src.analysis.rule_scoring                 # cập nhật docs/rule_scoring.csv
    python -m src.analysis.rule_scoring --blank-for D   # bản trống cho Dương chấm độc lập
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

SURICATA = "86601"
AUTO = [
    "rule_id", "signature", "clusters", "alerts", "malicious_clusters", "malicious_russellmitchell",
    "malicious_shaw", "mixed_clusters", "malicious_only_by_fix", "pct_of_dev_benign", "s_volume", "s_mix",
]  # fmt: skip
HUMAN = [
    "A_question", "A_tool", "A_total", "D_question", "D_tool", "D_total",
    "final_question", "final_tool", "final_total", "family", "selected", "note",
]  # fmt: skip
COLUMNS = AUTO + HUMAN


def score_volume(clusters: int) -> int:
    return 3 if clusters >= 30 else 2 if clusters >= 5 else 1


def score_mix(malicious: int, clusters: int) -> int:
    if malicious == 0:
        return 1
    return 2 if malicious == clusters else 3


def group_key(cluster: Mapping[str, Any]) -> tuple[str, str]:
    rule = cluster["key"]["rule_id"]
    sigs = cluster.get("suricata_signatures") or []
    return rule, (sigs[0] if rule == SURICATA and sigs else "")


def auto_rows(clusters: Iterable[Mapping[str, Any]], l1: Mapping[str, Mapping[str, str]]) -> list[dict[str, Any]]:
    """Số liệu tự động theo nhóm cụm. Raise nếu cụm và nhãn L1 lệch nhau (cấu hình gom cụm khác)."""
    clusters = list(clusters)
    ids = {c["cluster_id"] for c in clusters}
    if ids != set(l1):
        raise ValueError(f"clusters và L1 lệch nhau: {len(ids ^ set(l1))} cụm khác biệt; chạy lại B1.6")
    if {c["split"] for c in clusters} != {"dev"}:
        raise ValueError("chỉ chấm trên dev (plan A1.4: không tham chiếu validation / test)")
    benign_total = sum(r["primary_label"] == "BENIGN" for r in l1.values()) or 1
    acc: dict[tuple[str, str], Counter] = defaultdict(Counter)
    for c in clusters:
        lab = l1[c["cluster_id"]]
        a = acc[group_key(c)]
        a["clusters"] += 1
        a["alerts"] += c["alert_count"]
        if lab["primary_label"] == "MALICIOUS":
            a["malicious"] += 1
            a[f"mal_{c['scenario']}"] += 1
            a["mixed"] += lab["mixed"] == "yes"
            a["only_fix"] += bool(lab["fixed_by"]) and lab["event_label_attack"] == "no"
        else:
            a["benign"] += 1
    rows = []
    for (rule, sig), a in acc.items():
        rows.append({
            "rule_id": rule,
            "signature": sig,
            "clusters": a["clusters"],
            "alerts": a["alerts"],
            "malicious_clusters": a["malicious"],
            "malicious_russellmitchell": a["mal_russellmitchell"],
            "malicious_shaw": a["mal_shaw"],
            "mixed_clusters": a["mixed"],
            "malicious_only_by_fix": a["only_fix"],
            "pct_of_dev_benign": round(100 * a["benign"] / benign_total, 1),
            "s_volume": score_volume(a["clusters"]),
            "s_mix": score_mix(a["malicious"], a["clusters"]),
        })  # fmt: skip
    rows.sort(key=lambda r: (-r["malicious_clusters"], -r["clusters"], r["rule_id"], r["signature"]))
    return rows


def _total(row: Mapping[str, Any], who: str) -> str:
    q, t = row.get(f"{who}_question", ""), row.get(f"{who}_tool", "")
    if str(q).strip() == "" or str(t).strip() == "":
        return ""
    for v in (q, t):
        if str(v) not in {"1", "2", "3"}:
            raise ValueError(f"{row['rule_id']} {row['signature']!r}: điểm {who} phải là 1, 2 hoặc 3, đang là {v!r}")
    return str(int(row["s_volume"]) + int(row["s_mix"]) + int(q) + int(t))


def merge(auto: list[dict[str, Any]], existing: Iterable[Mapping[str, str]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Ghép cột người chấm từ bảng cũ vào số liệu mới. Trả (bảng, cảnh báo dòng cũ không còn trong dữ liệu)."""
    old = {(r["rule_id"], r["signature"]): r for r in existing}
    out = []
    for row in auto:
        prev = old.pop((row["rule_id"], row["signature"]), {})
        merged = {**{c: prev.get(c, "") for c in HUMAN}, **row}
        for who in ("A", "D", "final"):
            merged[f"{who}_total"] = _total(merged, who)
        out.append(merged)
    lost = [f"{k[0]} {k[1]!r} có điểm nhưng không còn trong dữ liệu dev" for k, r in old.items()
            if any(r.get(c) for c in HUMAN)]  # fmt: skip
    return out, lost


def read_csv(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def write_csv(path: Path, rows: list[Mapping[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--clusters", type=Path, default=Path("clusters/dev.jsonl"))
    ap.add_argument("--l1", type=Path, default=Path("labels/dev/l1.csv"))
    ap.add_argument("--out", type=Path, default=Path("docs/rule_scoring.csv"))
    ap.add_argument("--blank-for", choices=["D"], help="ghi bản chỉ có số liệu tự động cho người chấm độc lập")
    a = ap.parse_args(argv)

    with a.clusters.open(encoding="utf-8") as f:
        clusters = [json.loads(line) for line in f if line.strip()]
    l1 = {r["cluster_id"]: r for r in read_csv(a.l1)}
    auto = auto_rows(clusters, l1)
    if a.blank_for:
        out = a.out.with_name(f"rule_scoring_{a.blank_for}.csv")
        rows, _ = merge(auto, [])
        write_csv(out, rows)
        print(f"Bản trống cho {a.blank_for}: {out} ({len(rows)} dòng)")
        return 0
    rows, lost = merge(auto, read_csv(a.out))
    write_csv(a.out, rows)
    for w in lost:
        print(f"CẢNH BÁO: {w}")
    print(f"{a.out}: {len(rows)} dòng, {sum(r['malicious_clusters'] for r in rows)} cụm MALICIOUS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
