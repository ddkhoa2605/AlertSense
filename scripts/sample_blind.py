"""Chọn mẫu gán mù theo hướng dẫn gán nhãn mục 6.2, không in nhãn ra màn hình.

Dành cho người phân xử (hoặc người chạy hộ mà không gán). Đọc L1 và IP kẻ tấn công do
`python -m src.labels.l1 --split <split> --arbiter` sinh ra, chia tầng, rồi gọi `draw_sample`:

  attack             mọi cụm MALICIOUS (gồm cụm lẫn và dnsteal): lấy hết
  benign_priority    cụm BENIGN có alert trong giờ tấn công (cụm "-"), hoặc src_ip của khoá cụm trùng IP kẻ tấn công
                     (không so host, không so IP đích: file cụm không có dst_ip)
  benign_other       phần benign còn lại, chọn xoay vòng theo rule

Ghi `--out` (danh sách ID đã xáo, gửi người gán được) và file tầng + trọng số vào `--arbiter-dir`
(KHÔNG gửi người gán; người phân xử dùng ở bước 1.8). Màn hình chỉ in tổng số cụm đã chọn.

    python scripts/sample_blind.py --split test --out labeling/test_ids.txt --arbiter-dir ~/alertsense_arbiter
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dotenv import load_dotenv  # noqa: E402

from src.agents.triage.guard.mapping_store import EncryptedMappingStore  # noqa: E402
from src.agents.triage.guard.service import pseudonymize_ip  # noqa: E402
from src.labeling.data import load_clusters  # noqa: E402
from src.labeling.sheet import draw_sample, write_strata  # noqa: E402

IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def attacker_tokens(path: Path, mapping: EncryptedMappingStore) -> dict[str, set[str]]:
    """Đọc out/l1_attacker_ips_<split>.md ('- <scenario>: ip, ip') -> {scenario: {ip đã giả danh}}. Thiếu file thì dừng."""
    out: dict[str, set[str]] = {}
    if not path.exists():  # thiếu file mà chạy tiếp thì tầng benign_priority mất phần khớp IP, không ai biết
        raise SystemExit(f"Không thấy {path} (IP kẻ tấn công). Chạy trước: python -m src.labels.l1 --split <split> --arbiter")
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"-\s*(\w+):\s*(.*)", line)
        if m:
            out[m.group(1)] = {pseudonymize_ip(ip, mapping) for ip in IP_RE.findall(m.group(2))}
    return out


def build_strata(clusters: list[dict], l1_path: Path, attackers: dict[str, set[str]]) -> dict[str, str]:
    with l1_path.open(encoding="utf-8", newline="") as fh:
        l1 = {r["cluster_id"]: r for r in csv.DictReader(fh)}
    strata: dict[str, str] = {}
    for c in clusters:
        row = l1[c["cluster_id"]]
        if row["primary_label"] == "MALICIOUS":
            strata[c["cluster_id"]] = "attack"
            continue
        key = c.get("key", {})
        ips = attackers.get(row["scenario"], set())
        in_window = row.get("time_label_attack_alerts", "0") not in ("", "0")
        touches = key.get("src_ip") in ips
        strata[c["cluster_id"]] = "benign_priority" if in_window or touches else "benign_other"
    return strata


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--split", required=True, choices=["dev", "val", "test"])
    ap.add_argument("--n-benign", type=int, default=120)
    ap.add_argument("--max-priority", type=int, default=60, help="trần số cụm benign_priority trong n-benign")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--arbiter-dir", type=Path, required=True, help="nơi ghi file tầng; không gửi người gán")
    ap.add_argument("--seed", type=int, default=20261116)
    a = ap.parse_args(argv)
    load_dotenv()

    clusters = load_clusters(Path(f"clusters/{a.split}.jsonl"))
    attackers = attacker_tokens(Path(f"out/l1_attacker_ips_{a.split}.md"), EncryptedMappingStore())
    strata = build_strata(clusters, Path(f"labels/{a.split}/l1.csv"), attackers)
    pop = {s: sum(v == s for v in strata.values()) for s in ("attack", "benign_priority", "benign_other")}
    priority = min(pop["benign_priority"], a.max_priority, a.n_benign)
    allocation = {"attack": pop["attack"], "benign_priority": priority, "benign_other": a.n_benign - priority}
    sample = draw_sample(clusters, strata=strata, allocation=allocation, seed=a.seed)

    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text("\n".join(sample.ids) + "\n", encoding="utf-8")
    a.arbiter_dir.mkdir(parents=True, exist_ok=True)
    write_strata(sample, a.arbiter_dir / f"{a.out.stem}.strata.csv")
    (a.arbiter_dir / f"{a.out.stem}.allocation.txt").write_text(
        f"population={pop}\nallocation={allocation}\nseed={a.seed}\n", encoding="utf-8"
    )
    print(f"Đã chọn {len(sample.ids)} cụm -> {a.out}. File tầng và phân bổ ở {a.arbiter_dir} (không gửi người gán).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
