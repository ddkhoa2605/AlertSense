"""A1a — manifest dữ liệu dev / val: đếm alert qua từng chặng raw -> normalized -> cụm -> nhãn.

Khóa đếm: alert Suricata là `S:<data.alert.signature_id>`, alert khác là `W:<rule.id>`. Đầu ra chỉ có số đếm,
khóa rule / chữ ký và hash; không có IP, tên máy hay tên truy vấn. Từ chối mọi scenario ngoài dev / val trước
khi mở file.

`dnsteal_trace` dùng đúng điều kiện tên miền và máy nguồn của luật nhãn R3 (src/labels/l1.py) nhưng không đọc
nhãn gốc của AIT: nó chỉ cho biết các truy vấn đó còn lại bao nhiêu sau mỗi chặng.

Dùng:
    python -m src.evaluation.manifest --raw-dir data/ait_ads --out docs/manifest_ait.json
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from src.ingest.normalize import DUP_LOCATIONS, SPLIT_OF, SURICATA_RULE, HostResolver, is_skipped_line
from src.labels.l1 import LEGIT_BIZ, _dns_names, is_encoded_biz

ALLOWED_SPLITS = ("dev", "val")
CAPABILITY_FIELDS = ("src_ip", "dst_ip", "src_port", "dst_port", "flow_id", "user", "auth_session", "url",
                     "dns_query", "tls_sni", "tls_ja3")  # fmt: skip
LABELS_OF = {"dev": Path("labels/dev/l1.csv"), "val": Path("labels/val/final.csv")}
_INTERNAL_SHARE = re.compile(r"internal[-_]?share", re.I)  # cùng mẫu với luật R3


def alert_key(alert: dict) -> str:
    rule_id = str((alert.get("rule") or {}).get("id"))
    if rule_id == SURICATA_RULE:
        sid = ((alert.get("data") or {}).get("alert") or {}).get("signature_id")
        if sid is not None:
            return f"S:{sid}"
    return f"W:{rule_id}"


def _sha256(path: Path, *, gunzip: bool = False) -> str:
    digest = hashlib.sha256()
    with (gzip.open if gunzip else open)(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_biz_query(alert: dict) -> bool:
    return str((alert.get("rule") or {}).get("id")) == SURICATA_RULE and any(
        n.endswith(".biz") and not any(n == d or n.endswith("." + d) for d in LEGIT_BIZ) for n in _dns_names(alert)
    )


def _read_raw(path: Path):
    """Một lượt: học agent.ip -> host, đếm theo khóa, nhớ khóa của từng doc_id và các alert cho dnsteal_trace."""
    resolver = HostResolver()
    keys: dict[str, str] = {}
    raw_by_key: Counter = Counter()
    stats = {"alerts": 0, "skipped_lines": 0, "duplicate_location": 0}
    dns: list[tuple[str, str | None, bool, bool]] = []  # doc_id, src_ip, tên khớp R3, bản sao
    with path.open(encoding="utf-8") as f:
        for line in f:
            if is_skipped_line(line):
                stats["skipped_lines"] += 1
                continue
            if not line.strip():
                continue
            alert = json.loads(line)
            resolver.observe(alert)
            duplicate = alert.get("location", "") in DUP_LOCATIONS
            stats["alerts"] += 1
            stats["duplicate_location"] += duplicate
            key = alert_key(alert)
            raw_by_key[key] += 1
            doc_id = str(alert.get("id"))
            if not duplicate:
                keys.setdefault(doc_id, key)
            if _is_biz_query(alert):
                src = (alert.get("data") or {}).get("src_ip")
                dns.append((doc_id, src, any(map(is_encoded_biz, _dns_names(alert))), duplicate))
    resolver.finalize()
    share = {ip for ip, host in resolver.mapping.items() if _INTERNAL_SHARE.search(host)}
    biz = [d for d, _, _, _ in dns]
    r3 = [d for d, src, encoded, _ in dns if encoded and src in share]
    biz_kept = {d for d, _, _, duplicate in dns if not duplicate}
    return stats, raw_by_key, keys, {"biz_query": (biz, biz_kept), "r3_name_pattern": (r3, biz_kept & set(r3))}


def build_scenario(scenario: str, raw_path: Path, norm_path: Path, clusters_path: Path, labels_path: Path) -> dict:
    split = SPLIT_OF.get(scenario)
    if split not in ALLOWED_SPLITS:
        raise ValueError(f"manifest chỉ chạy trên scenario dev / val, không phải {scenario!r}")

    raw_stats, raw_by_key, keys, traced = _read_raw(raw_path)

    norm_ids: set[str] = set()
    norm_by_key: Counter = Counter()
    capability: dict[str, Counter] = {}
    with gzip.open(norm_path, "rt", encoding="utf-8") as f:
        for line in f:
            doc = json.loads(line)
            doc_id = doc["doc_id"]
            key = keys[doc_id]  # KeyError = normalized không sinh từ file raw này
            norm_ids.add(doc_id)
            norm_by_key[key] += 1
            present = capability.setdefault(key, Counter({field: 0 for field in CAPABILITY_FIELDS}))
            present.update(field for field in CAPABILITY_FIELDS if doc.get(field) not in (None, "", []))

    clusters = []
    with clusters_path.open(encoding="utf-8") as f:
        for line in f:
            cluster = json.loads(line)
            if cluster["scenario"] == scenario:
                clusters.append(cluster)
    cluster_of = {d: c["cluster_id"] for c in clusters for d in c["doc_ids"]}
    unknown = set(cluster_of) - norm_ids
    if unknown:
        raise ValueError(f"{scenario}: {len(unknown)} doc_id trong cụm không có trong normalized (dữ liệu lệch nhau)")

    with labels_path.open(encoding="utf-8-sig", newline="") as f:
        own = {c["cluster_id"] for c in clusters}
        labels = {r["cluster_id"]: r for r in csv.DictReader(f) if r["cluster_id"] in own}
    labeled_ids = {d for d, cid in cluster_of.items() if cid in labels}

    clustered_by_key = Counter(keys[d] for d in cluster_of)
    labeled_by_key = Counter(keys[d] for d in labeled_ids)

    trace: dict = {}
    for name, (raw_ids, kept) in traced.items():
        clustered = kept & set(cluster_of)
        trace[name] = {
            "raw": len(raw_ids),
            "normalized": len(kept & norm_ids),
            "clustered": len(clustered),
            "clusters": len({cluster_of[d] for d in clustered}),
            "labeled": len(kept & labeled_ids),
        }
    trace["labeled_clusters_with_dnsteal_step"] = sum("dnsteal" in (r.get("attack_steps") or "") for r in labels.values())

    return {
        "scenario": scenario,
        "split": split,
        "stages": {
            "raw": raw_stats,
            "normalized": {"alerts": len(norm_ids), "filtered_not_in_normalized": len(set(keys) - norm_ids)},
            "clusters": {"clusters": len(clusters), "alerts": len(cluster_of)},
            "labels": {
                "clusters": len(labels),
                "alerts": len(labeled_ids),
                "primary_label": dict(sorted(Counter(r["primary_label"] for r in labels.values()).items())),
            },
        },
        "by_key": {
            key: {"raw": n, "normalized": norm_by_key[key], "clustered": clustered_by_key[key],
                  "labeled": labeled_by_key[key]}
            for key, n in sorted(raw_by_key.items())
        },  # fmt: skip
        "dnsteal_trace": trace,
        "capability": {key: dict(counts) for key, counts in sorted(capability.items())},
        "sha256": {
            "raw": _sha256(raw_path),
            "normalized_content": _sha256(norm_path, gunzip=True),
            "clusters": _sha256(clusters_path),
            "labels": _sha256(labels_path),
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.evaluation.manifest", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)  # fmt: skip
    ap.add_argument("--scenarios", nargs="+", default=[s for s, split in SPLIT_OF.items() if split in ALLOWED_SPLITS])
    ap.add_argument("--raw-dir", type=Path, default=Path("data/ait_ads"))
    ap.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    ap.add_argument("--out", type=Path, default=Path("docs/manifest_ait.json"))
    a = ap.parse_args(argv)
    refused = [s for s in a.scenarios if SPLIT_OF.get(s) not in ALLOWED_SPLITS]
    if refused:
        ap.error(f"chỉ nhận scenario dev / val, bỏ: {', '.join(refused)}")

    results = [
        build_scenario(s, a.raw_dir / f"{s}_wazuh.json", a.norm_dir / f"{s}.jsonl.gz",
                       Path(f"clusters/{SPLIT_OF[s]}.jsonl"), LABELS_OF[SPLIT_OF[s]])
        for s in a.scenarios
    ]  # fmt: skip
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps({"scenarios": results}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8",
                     newline="\n")  # fmt: skip
    for r in results:
        stages = r["stages"]
        print(f"{r['scenario']}: raw {stages['raw']['alerts']:,} -> normalized {stages['normalized']['alerts']:,} "
              f"-> {stages['clusters']['clusters']:,} cụm -> nhãn {stages['labels']['clusters']:,} cụm")  # fmt: skip
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
