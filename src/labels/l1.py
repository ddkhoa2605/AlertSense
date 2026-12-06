"""B1.6 — Nhãn tự động L1 + B1.5 đếm lại cụm tấn công (hướng dẫn gán nhãn mục 5.3, 5.4, 6.1).

L1 = event_label của AIT (ghép theo thứ tự dòng như scripts/build_wazuh_table.py của nhóm, kiểm chéo agent.ip)
     + luật sửa tất định:
  R1 nmap      event_label "-", full_log chứa "nmap" hoặc chữ ký Suricata chứa "Nmap" -> service_scan
               (cùng điều kiện với nmap_mask trong phân tích dữ liệu 12/11, ra con số 43 / 25 / 133).
  R2 ssh_scan  event_label "-", rule 5706 (sshd: không nhận identification string = quét cổng SSH),
               và (IP nguồn là IP kẻ tấn công HOẶC time_label == "service_scans") -> service_scan.
               IP kẻ tấn công = IP nguồn của alert KHÔNG phải Suricata thuộc bước chắc chắn do kẻ tấn công khởi
               phát: event_label wpscan / dirb, hoặc request mang User-Agent "Nmap Scripting Engine".
               Không lấy từ alert Suricata (có thể là chiều máy nạn nhân trả lời) và không lấy từ mọi bước
               trinh sát (máy mail trả lời nmap cũng thành src_ip) — review Khoa 17/11.
  R3 dnsteal   event_label "-", alert Suricata truy vấn DNS tới domain .biz dạng mã hoá, từ máy internal_share,
               kể cả trước giờ tấn công -> dnsteal. Domain .biz hợp lệ (ví dụ neustar.biz) vẫn là benign.

Gộp lên cụm: chỉ cần một alert tấn công là cả cụm MALICIOUS; mixed = yes khi cụm có cả alert tấn công lẫn "-".

Đầu ra (không chứa IP hay tên máy thật):
  labels/<split>/l1.csv              mỗi cụm một dòng
  labels/<split>/l1_alerts.csv.gz    mỗi alert một dòng (doc_id -> nhãn), để suy lại nhãn cụm nếu đổi cách gom
  stats/rules_<split>.csv            mỗi rule (86601 tách theo chữ ký) một dòng, kèm tỉ lệ nhãn
  reports/b1.6_l1_<split>.md         số cụm tấn công trước / sau luật sửa, so với số dự kiến (B1.5)
  out/l1_attacker_ips_<split>.md     IP kẻ tấn công R2 dùng, để người phân xử kiểm (out/ không commit)

⚠️ Gán mù (hướng dẫn gán nhãn 5.1): nhãn L1 của val / test không được để người gán nhìn thấy. Chạy val / test
phải thêm --arbiter (dành cho người phân xử, D); đầu ra val / test bị .gitignore tới khi gán xong (21/11).

Dùng:
    python -m src.labels.l1 --split dev
    python -m src.labels.l1 --split test --arbiter      # chỉ người phân xử
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from src.ingest.normalize import DUP_LOCATIONS, SPLIT_OF, HostResolver, is_skipped_line

EXPECTED_ATTACK_CLUSTERS = {"dev": 43, "val": 25, "test": 133}  # plan / hướng dẫn gán nhãn, sau sửa Nmap
ATTACKER_STEPS = {"wpscan", "dirb"}  # bước chắc chắn do kẻ tấn công khởi phát (R2)
SSH_SCAN_TIME_LABEL = "service_scans"  # time_label của AIT có chữ "s", khác event_label service_scan
BLIND_SPLITS = {"val", "test"}
LEGIT_BIZ = {"neustar.biz"}
_INTERNAL_SHARE = re.compile(r"internal[-_]?share", re.I)
_ENCODED_LABEL = re.compile(r"^[a-z0-9]{16,}$", re.I)
BENIGN = "-"


# ---------------------------------------------------------------- ghép nhãn
def read_labels(path: Path) -> list[dict]:
    """CSV nhãn của AIT, bỏ dòng AMiner (giống build_wazuh_table.py)."""
    with path.open(encoding="utf-8", newline="") as f:
        return [r for r in csv.DictReader(f) if not r.get("name", "").startswith("AMiner")]


def read_raw(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip() and not is_skipped_line(line)]


def join(raw: list[dict], labels: list[dict]) -> list[tuple[dict, dict]]:
    if len(raw) != len(labels):
        raise ValueError(f"lệch số dòng: json={len(raw)} csv={len(labels)}")
    for i, (a, lab) in enumerate(zip(raw, labels)):
        if (a.get("agent") or {}).get("ip") != lab.get("ip"):
            raise ValueError(f"agent.ip không khớp ở dòng {i}: thứ tự JSON và CSV lệch nhau")
    return list(zip(raw, labels))


# ---------------------------------------------------------------- luật sửa
def _signature(a: dict) -> str:
    return ((a.get("data") or {}).get("alert") or {}).get("signature") or ""


def _src_ip(a: dict) -> str | None:
    d = a.get("data") or {}
    return d.get("srcip") or d.get("src_ip")


def _dns_names(a: dict) -> list[str]:
    q = ((a.get("data") or {}).get("dns") or {}).get("query") or []
    q = q if isinstance(q, list) else [q]
    return [x.get("rrname", "").lower().rstrip(".") for x in q if isinstance(x, dict) and x.get("rrname")]


def is_nmap(a: dict) -> bool:
    return "nmap" in (a.get("full_log") or "").lower() or "Nmap" in _signature(a)


def is_encoded_biz(name: str) -> bool:
    if not name.endswith(".biz") or name in LEGIT_BIZ or any(name.endswith("." + d) for d in LEGIT_BIZ):
        return False
    return any(_ENCODED_LABEL.match(label) for label in name.split(".")[:-2] or name.split(".")[:1])


def attacker_ips_of(pairs: list[tuple[dict, dict]]) -> set[str]:
    """IP nguồn của alert không phải Suricata, thuộc wpscan / dirb hoặc mang User-Agent Nmap Scripting Engine."""
    ips = set()
    for a, lab in pairs:
        src = _src_ip(a)
        if not src or str((a.get("rule") or {}).get("id")) == "86601" or a.get("location", "") in DUP_LOCATIONS:
            continue
        if lab.get("event_label") in ATTACKER_STEPS or "nmap scripting engine" in (a.get("full_log") or "").lower():
            ips.add(src)
    return ips


def label_alerts(pairs: list[tuple[dict, dict]]) -> list[dict]:
    """Trả về mỗi alert (đã bỏ bản sao) một bản ghi: doc_id, rule, chữ ký, event_label, l1_step, fix, time_attack."""
    resolver = HostResolver()
    for a, _ in pairs:
        resolver.observe(a)
    resolver.finalize()
    share_ips = {ip for ip, host in resolver.mapping.items() if _INTERNAL_SHARE.search(host)}
    attacker_ips = attacker_ips_of(pairs)

    out = []
    for a, lab in pairs:
        if a.get("location", "") in DUP_LOCATIONS:
            continue
        rule_id = str((a.get("rule") or {}).get("id"))
        ev = lab.get("event_label") or BENIGN
        step, fix = ev, ""
        if ev == BENIGN:
            src = _src_ip(a)
            if is_nmap(a):
                step, fix = "service_scan", "R1_nmap"
            elif rule_id == "5706" and (src in attacker_ips or lab.get("time_label") == SSH_SCAN_TIME_LABEL):
                step, fix = "service_scan", "R2_ssh_scan"
            elif rule_id == "86601" and src in share_ips and any(map(is_encoded_biz, _dns_names(a))):
                step, fix = "dnsteal", "R3_dnsteal"
        out.append({
            "doc_id": str(a["id"]),
            "rule_id": rule_id,
            "signature": _signature(a) if rule_id == "86601" else "",
            "event_label": ev,
            "l1_step": step,
            "fix": fix,
            "time_attack": lab.get("time_label", "false_positive") != "false_positive",
        })
    return out


# ---------------------------------------------------------------- gộp lên cụm
def cluster_labels(clusters: list[dict], alerts: dict[str, dict]) -> list[dict]:
    rows = []
    for c in clusters:
        members = [alerts[d] for d in c["doc_ids"] if d in alerts]
        missing = len(c["doc_ids"]) - len(members)
        if missing:
            raise ValueError(f"{c['cluster_id']}: {missing} doc_id không có trong nhãn (dữ liệu nạp và nhãn lệch nhau)")
        atk = [m for m in members if m["l1_step"] != BENIGN]
        ev_atk = [m for m in members if m["event_label"] != BENIGN]
        steps = Counter(m["l1_step"] for m in atk)
        rows.append({
            "cluster_id": c["cluster_id"],
            "split": c["split"],
            "scenario": c["scenario"],
            "cluster_config_version": c["cluster_config_version"],
            "rule_id": c["key"]["rule_id"],
            "alert_count": c["alert_count"],
            "primary_label": "MALICIOUS" if atk else "BENIGN",
            "mixed": "yes" if atk and len(atk) < len(members) else "no",
            "attack_steps": "|".join(s for s, _ in steps.most_common()),
            "attack_alerts": len(atk),
            "event_label_attack": "yes" if ev_atk else "no",
            "fixed_by": "|".join(sorted({m["fix"] for m in atk if m["fix"]})),
            "time_label_attack_alerts": sum(m["time_attack"] for m in members),
            "label_source": "L1",
        })
    return rows


def rule_stats(clusters: list[dict], alerts: dict[str, dict], cl_rows: list[dict]) -> list[dict]:
    label_of = {r["cluster_id"]: r["primary_label"] for r in cl_rows}
    acc: dict[tuple[str, str], dict] = defaultdict(lambda: {"alerts": 0, "attack_alerts": 0, "clusters": set(),
                                                            "mal_clusters": set(), "steps": Counter()})
    for c in clusters:
        for d in c["doc_ids"]:
            m = alerts[d]
            s = acc[(m["rule_id"], m["signature"])]
            s["alerts"] += 1
            s["clusters"].add(c["cluster_id"])
            if m["l1_step"] != BENIGN:
                s["attack_alerts"] += 1
                s["steps"][m["l1_step"]] += 1
            if label_of[c["cluster_id"]] == "MALICIOUS":
                s["mal_clusters"].add(c["cluster_id"])
    out = []
    for (rule, sig), s in sorted(acc.items(), key=lambda kv: -kv[1]["alerts"]):
        n = len(s["clusters"])
        out.append({"rule_id": rule, "signature": sig, "alerts": s["alerts"], "attack_alerts": s["attack_alerts"],
                    "pct_attack_alerts": round(100 * s["attack_alerts"] / s["alerts"], 1), "clusters": n,
                    "malicious_clusters": len(s["mal_clusters"]),
                    "pct_malicious_clusters": round(100 * len(s["mal_clusters"]) / n, 1),
                    "attack_steps": "|".join(k for k, _ in s["steps"].most_common())})
    return out


# ---------------------------------------------------------------- ghi file
def write_csv(path: Path, rows: list[dict], gz: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    opener = gzip.open if gz else open
    with opener(path, "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]) if rows else ["empty"])
        w.writeheader()
        w.writerows(rows)


def only_by_r2(row: dict) -> bool:
    """Cụm chỉ thành MALICIOUS nhờ luật R2 (không có event_label tấn công, không có R1 / R3)."""
    return row["primary_label"] == "MALICIOUS" and row["event_label_attack"] == "no" and row["fixed_by"] == "R2_ssh_scan"


def write_report(split: str, cl_rows: list[dict], fixes: dict[str, Counter], path: Path) -> None:
    by_sc: dict[str, list[dict]] = defaultdict(list)
    for r in cl_rows:
        by_sc[r["scenario"]].append(r)
    lines = [f"# Nhãn L1 (B1.6) và đếm lại cụm tấn công (B1.5) — tập {split}", "",
             "Cấu hình gom cụm `v1`. Cụm tấn công = cụm MALICIOUS theo L1 (event_label + luật sửa R1–R3).", "",
             "| Kịch bản | Cụm | Cụm tấn công chỉ theo event_label | Cụm tấn công L1 | Cụm chỉ nhờ R2 | Cụm lẫn | "
             "Alert sửa R1 nmap | R2 ssh_scan | R3 dnsteal |", "|---|---|---|---|---|---|---|---|---|"]
    tot_l1 = tot_r2 = 0
    for sc, rows in by_sc.items():
        l1 = sum(r["primary_label"] == "MALICIOUS" for r in rows)
        ev = sum(r["event_label_attack"] == "yes" for r in rows)
        mixed = sum(r["mixed"] == "yes" for r in rows)
        only_r2 = sum(only_by_r2(r) for r in rows)
        f = fixes[sc]
        tot_l1 += l1
        tot_r2 += only_r2
        lines.append(f"| {sc} | {len(rows):,} | {ev} | **{l1}** | {only_r2} | {mixed} | {f['R1_nmap']:,} | "
                     f"{f['R2_ssh_scan']:,} | {f['R3_dnsteal']:,} |")
    exp = EXPECTED_ATTACK_CLUSTERS[split]
    dev = (tot_l1 - exp) / exp
    flag = "⚠️ lệch quá 10%, báo nhóm trước khi gán nhãn" if abs(dev) > 0.10 else "✅ trong ngưỡng 10%"
    lines += ["", "## B1.5: so với số dự kiến", "",
              f"Dự kiến (phân tích 12/11, sau sửa Nmap): **{exp}** cụm tấn công. "
              f"L1 đếm được: **{tot_l1}** ({dev:+.0%}). {flag}", "",
              f"Không tính R2 (luật quét SSH 5706 thêm sau phân tích 12/11, nên số dự kiến chưa có): "
              f"**{tot_l1 - tot_r2}** ({(tot_l1 - tot_r2 - exp) / exp:+.0%}).", "",
              "## Bước tấn công (số cụm MALICIOUS có bước đó)", "", "| Kịch bản | Bước | Số cụm |", "|---|---|---|"]
    for sc, rows in by_sc.items():
        steps = Counter(s for r in rows for s in r["attack_steps"].split("|") if s)
        lines += [f"| {sc} | {s} | {n} |" for s, n in steps.most_common()]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", choices=["dev", "val", "test"], required=True)
    ap.add_argument("--raw-dir", type=Path, default=Path("data/ait_ads"))
    ap.add_argument("--labels-dir", type=Path, default=Path("data/ait_labels/alerts_csv"))
    ap.add_argument("--clusters", type=Path, default=None, help="mặc định clusters/<split>.jsonl")
    ap.add_argument("--arbiter", action="store_true",
                    help="bắt buộc với val / test: xác nhận người chạy là người phân xử, không phải người gán mù")
    a = ap.parse_args()
    blind = a.split in BLIND_SPLITS
    if blind and not a.arbiter:
        ap.error(f"--split {a.split} chứa nhãn mà người gán mù không được thấy. "
                 "Chỉ người phân xử (D) chạy, thêm --arbiter.")

    clusters_path = a.clusters or Path("clusters") / f"{a.split}.jsonl"
    clusters = [json.loads(line) for line in clusters_path.open(encoding="utf-8") if line.strip()]
    alerts: dict[str, dict] = {}
    alert_rows: list[dict] = []
    fixes: dict[str, Counter] = {}
    ip_notes: list[tuple[str, list[str]]] = []
    for sc in [s for s, sp in SPLIT_OF.items() if sp == a.split]:
        pairs = join(read_raw(a.raw_dir / f"{sc}_wazuh.json"), read_labels(a.labels_dir / f"{sc}_alerts.txt"))
        labeled = label_alerts(pairs)
        ip_notes.append((sc, sorted(attacker_ips_of(pairs))))
        fixes[sc] = Counter(r["fix"] for r in labeled if r["fix"])
        for r in labeled:
            alerts[r["doc_id"]] = r
            alert_rows.append({"scenario": sc, **{k: r[k] for k in ("doc_id", "rule_id", "event_label", "l1_step", "fix")}})
        if not blind:
            print(f"  {sc}: {len(labeled):,} alert đã gắn nhãn, sửa {sum(fixes[sc].values()):,} alert", flush=True)

    cl_rows = cluster_labels(clusters, alerts)
    write_csv(Path("labels") / a.split / "l1.csv", cl_rows)
    write_csv(Path("labels") / a.split / "l1_alerts.csv.gz", alert_rows, gz=True)
    write_csv(Path("stats") / f"rules_{a.split}.csv", rule_stats(clusters, alerts, cl_rows))
    report = Path("reports") / f"b1.6_l1_{a.split}.md"
    write_report(a.split, cl_rows, fixes, report)
    ip_file = Path("out") / f"l1_attacker_ips_{a.split}.md"
    ip_file.parent.mkdir(parents=True, exist_ok=True)
    ip_file.write_text("# IP kẻ tấn công dùng cho R2 (để người phân xử kiểm, không commit)\n\n"
                       + "\n".join(f"- {sc}: {', '.join(ips) or '(không có)'}" for sc, ips in ip_notes) + "\n",
                       encoding="utf-8")
    if blind:
        print(f"Xong {a.split}. Không in số cụm để giữ gán mù. Kết quả: labels/{a.split}/, {report}, {ip_file}")
    else:
        mal = sum(r["primary_label"] == "MALICIOUS" for r in cl_rows)
        print(f"Xong. {len(cl_rows):,} cụm, {mal} cụm MALICIOUS. Báo cáo: {report}. IP kẻ tấn công: {ip_file}")


if __name__ == "__main__":
    main()
