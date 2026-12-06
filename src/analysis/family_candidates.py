"""2b.1 — Xếp hạng nhóm rule nên làm family tiếp theo (chỉ dev).

Điểm một nhóm = số cụm CHƯA được phủ × tỉ lệ benign × hệ số tool (plan M2b, bước 2b.1):
hệ số 1 nếu tool hiện có trả lời được câu hỏi chính, 0,5 nếu cần tool mới (`docs/template_tool_requests.md`).

"Chưa được phủ" = không thuộc family trong `docs/families.yaml` và không thuộc suppression đã duyệt (`approved`, D1.8).
Nhóm chỉ được xếp hạng như family khi có thực thể trung tâm (A1.5 điều kiện 1): tỉ lệ cụm có `src_ip` >= ENTITY_MIN.
Nhóm là ứng viên suppression hoặc đi bằng template thì liệt kê riêng, không xếp hạng.

    python -m src.analysis.family_candidates            # in bảng
    python -m src.analysis.family_candidates --write    # ghi stats/family_candidates_dev.md

Chỉ đọc `clusters/dev.jsonl` và `labels/dev/l1.csv`. Không đọc validation hay test.
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from src.analysis.family_coverage import (
    ACTIVE_SUPPRESSION_STATUSES,
    SURICATA,
    load_draft,
    match_family,
    match_suppression,
)

OUT_PATH = Path("stats/family_candidates_dev.md")

# Nhóm cụm chưa phủ. `kind`:
#   family       ứng viên family, được xếp hạng nếu đủ điều kiện thực thể;
#   suppression  quyết định thuộc suppression (D1.8), không xếp hạng như family;
#   template     đi bằng template ngoài family, không xếp hạng như family.
# Hệ số tool: 1 nếu tool hiện có trả lời được câu chính, 0,5 nếu cần tool mới. Mọi nhóm family hiện đều 0,5 nên điểm chỉ là
# 0,5 × số cụm benign: hệ số không phân biệt các nhóm, quyết định thật nằm ở cột "Đủ điều kiện" và "Test TP trên dev".
GROUPS: tuple[dict[str, Any], ...] = (
    {
        "id": "mail_auth_fail",
        "kind": "family",
        "rules": ("9705", "9751", "5503", "5551"),
        "decision": "chốt (điều kiện ở Kết luận)",
        "tool": 0.5,
        "why": "Câu chính là có đăng nhập thành công sau chuỗi thất bại không: cần `login_success_after_fail` (chưa có).",
    },
    {
        "id": "ssh_scan",
        "kind": "family",
        "rules": ("5706",),
        "decision": "không chốt: nhãn từ luật R2 của L1, recall đo ra là vòng tròn",
        "tool": 0.5,
        "why": "Quét sshd. Chỉ q2 của web_scan chạy được (`is_scan_alert` không nhận 5706; q1 / q4 đọc user_agent / url mà "
        "sshd không có). Nhãn 11/11 đến từ luật R2 của L1 nên đo recall trên đó là vòng tròn.",
    },
    {
        "id": "ssh_login_success",
        "kind": "family",
        "rules": ("5715",),
        "decision": "không chốt: 0 cụm tấn công, cần lịch sử đăng nhập",
        "tool": 0.5,
        "why": "Đăng nhập thành công, ngược chiều với `ssh_scan`; cần lịch sử đăng nhập (chưa có). 0 cụm tấn công trên dev.",
    },
    {
        "id": "syslog_auth_failure",
        "kind": "family",
        "rules": ("2501",),
        "decision": "không chốt: không có thực thể trung tâm",
        "tool": 0.5,
        "why": "Không có `src_ip` / `user` nên không có thực thể trung tâm (A1.5 điều kiện 1); chỉ hỏi được theo host.",
    },
    {
        "id": "cms_login",
        "kind": "family",
        "rules": ("31509",),
        "decision": "không chốt: chỉ 3 cụm",
        "tool": 0.5,
        "why": "Đăng nhập CMS; chưa có template riêng; chỉ 3 cụm.",
    },
    {
        "id": "dovecot_login_success",
        "kind": "suppression",
        "rules": ("9701",),
        "tool": 0.5,
        "why": "Ứng viên suppression chờ nhóm quyết (docs/families.md mục 6); ngược chiều `mail_auth_fail`; không có "
        "`src_ip` / `user`.",
    },
    {
        "id": "suricata_mixed",
        "kind": "template",
        "rules": (SURICATA,),
        "tool": 0.5,
        "why": "Sau D1.8 (#149) TLS invalid và APT KHÔNG được suppress nên vào nhóm này. Gộp DNS / SNI, TLS + APT, protocol anomaly, HTTP, port 445: bộ câu hỏi khác nhau nên không đạt A1.5; đã có "
        "template nháp `dns-suricata`, `protocol-anomaly`, `suricata-sensor`, `policy-info`.",
    },
)

ENTITY_MIN = 0.9  # tỉ lệ cụm có src_ip tối thiểu để có thực thể trung tâm (A1.5 điều kiện 1)

def conclusion(rows: Iterable[Mapping[str, Any]]) -> tuple[str, ...]:
    """Kết luận; các số cụm tính từ `rows` để đổi dữ liệu hay suppression thì Kết luận đổi theo."""
    by_id = {r["id"]: r for r in rows}
    mail, dovecot, suricata = by_id["mail_auth_fail"], by_id["dovecot_login_success"], by_id["suricata_mixed"]
    both = mail["clusters"] + dovecot["clusters"]
    return (
        "## Kết luận",
        "",
        f"**Chốt `mail_auth` gồm 4 rule {mail['rules']}** ({mail['clusters']} cụm, {mail['benign']} benign, "
        f"{mail['entity']}% có `src_ip`; đo riêng trên dev: 5503 và 9705 chung 5/5 IP và 5/5 host, số này không sinh tự "
        "động). Độ tin cậy: vừa. Điều kiện:",
        "",
        "1. Dev không có cụm tấn công mail, nên không viết được test TP từ dev (`docs/rule_scoring.md`). Family chỉ chứng minh "
        "không đóng nhầm cụm benign, không đo được recall; test TP phải tự dựng.",
        "2. Cần `related_alerts/login_success_after_fail` (Dương, chưa có). Thiếu tool thì mọi cụm mail ra NEEDS_EVIDENCE.",
        "3. 9701 (Dovecot đăng nhập thành công) KHÔNG vào `mail_auth`: D1.8 không duyệt suppression (thuộc nhóm đăng nhập, "
        f"trái điều kiện 4); nếu nhóm quyết đưa vào `mail_auth` thì số cụm lên {both} và phải xét lại.",
        "",
        "Không chốt: `ssh_scan` (5706; nhãn 11/11 từ luật R2 của L1 nên recall đo ra là vòng tròn; chỉ q2 của `web_scan` chạy "
        "được), `syslog_auth_failure` (2501; không có `src_ip`).",
        "",
        f"**Sau D1.8 (#149), nhóm Suricata chiếm gần hết benign chưa phủ**: `suricata_mixed` {suricata['clusters']:,} cụm "
        f"({suricata['benign']:,} benign, {suricata['malicious']} tấn công). TLS invalid không được duyệt (trượt điều kiện 3) "
        "và APT chưa duyệt, nên các cụm này đi bằng template ngoài family, không phải suppression. Việc xếp hạng family tiếp "
        "theo không đổi, nhưng độ phủ benign của nhóm giờ phụ thuộc phần lớn vào cách xử lý nhóm này.",
        "",
        "Đổi ý nếu: nhóm quyết 9701 vào `mail_auth`; Dương không kịp tool trước 05/12; validation có cụm tấn công mail (chỉ "
        "Dương / Hạnh được biết, phiên này không dùng nhãn validation).",
        "",
    )


def load_clusters(path: Path = Path("clusters/dev.jsonl")) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_l1(path: Path = Path("labels/dev/l1.csv")) -> dict[str, dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as fh:
        return {row["cluster_id"]: row for row in csv.DictReader(fh)}


def uncovered(
    draft: Mapping[str, Any], clusters: Iterable[Mapping[str, Any]], *, include_undecided: bool = False
) -> list[Mapping[str, Any]]:
    """Cụm không thuộc family và không thuộc suppression đã duyệt (tuỳ chọn cả ứng viên chờ nhóm quyết)."""
    active = [
        s
        for s in draft["suppression_candidates"]
        if s["status"] in ACTIVE_SUPPRESSION_STATUSES or (include_undecided and s["status"] == "needs_group_decision")
    ]
    out = []
    for c in clusters:
        if any(match_family(c, f) for f in draft["families"].values()):
            continue
        if any(match_suppression(c, s) for s in active):
            continue
        out.append(c)
    return out


def group_of(cluster: Mapping[str, Any]) -> str | None:
    rid = cluster["key"]["rule_id"]
    for g in GROUPS:
        if rid in g["rules"]:
            return g["id"]
    return None


def score(clusters: int, benign: int, tool: float) -> float:
    """Điểm 2b.1: số cụm × tỉ lệ benign × hệ số tool."""
    return round(clusters * (benign / clusters if clusters else 0.0) * tool, 1)


def rank(rest: Iterable[Mapping[str, Any]], l1: Mapping[str, Mapping[str, str]]) -> list[dict[str, Any]]:
    """Thống kê từng nhóm trên các cụm chưa phủ; nhóm family đủ điều kiện xếp trước, theo điểm."""
    stats: dict[str, Counter] = defaultdict(Counter)
    unmatched: Counter = Counter()
    for c in rest:
        g = group_of(c)
        if g is None:
            unmatched[c["key"]["rule_id"]] += 1
            continue
        mal = l1[c["cluster_id"]]["primary_label"] == "MALICIOUS"
        stats[g]["clusters"] += 1
        stats[g]["malicious" if mal else "benign"] += 1
        stats[g]["with_src_ip"] += bool(c["key"].get("src_ip"))
    if unmatched:
        raise ValueError(f"cụm chưa phủ không thuộc nhóm nào: {dict(unmatched)}")
    rows = []
    for g in GROUPS:
        s = stats[g["id"]]
        entity = s["with_src_ip"] / s["clusters"] if s["clusters"] else 0.0
        rows.append(
            {
                "id": g["id"],
                "kind": g["kind"],
                "rules": ", ".join(g["rules"]),
                "clusters": s["clusters"],
                "benign": s["benign"],
                "malicious": s["malicious"],
                "entity": round(100 * entity),
                "eligible": g["kind"] == "family" and entity >= ENTITY_MIN,
                "tool": g["tool"],
                "score": score(s["clusters"], s["benign"], g["tool"]),
                "why": g["why"],
                "decision": g.get("decision", "-"),
            }
        )
    return sorted(rows, key=lambda r: (not r["eligible"], -r["score"], r["id"]))


def render(rows: list[dict[str, Any]], total: Mapping[str, int], n_uncovered: int, n_mal_uncovered: int) -> str:
    fam = [r for r in rows if r["kind"] == "family"]
    other = [r for r in rows if r["kind"] != "family"]
    pct = round(100 * ENTITY_MIN)
    lines = [
        "# Xếp hạng family tiếp theo trên dev (2b.1)",
        "",
        "Sinh bởi `python -m src.analysis.family_candidates --write`. Chỉ dùng dev (`clusters/dev.jsonl`, `labels/dev/l1.csv`).",
        f"Dev có {total['clusters']:,} cụm ({total['malicious']} tấn công, {total['benign']:,} benign). "
        f"Chưa phủ (không thuộc family, không thuộc suppression đã duyệt: ClamAV, SELinux): {n_uncovered} cụm, {n_mal_uncovered} tấn công.",
        "",
        "Điểm = số cụm chưa phủ × tỉ lệ benign × hệ số tool (1 nếu tool hiện có trả lời được câu chính, 0,5 nếu cần tool mới). "
        "Mọi nhóm hiện đều 0,5 nên điểm chỉ là 0,5 × benign: **hệ số không phân biệt được nhóm nào**. Quyết định dựa vào cột "
        f'"Đủ điều kiện" (có `src_ip` ở ít nhất {pct}% cụm, A1.5 điều kiện 1) và "Test TP trên dev".',
        "",
        *conclusion(rows),
        "## Ứng viên family",
        "",
        "| Hạng | Nhóm | Rule | Cụm | Benign | Tấn công | Có `src_ip` | Đủ điều kiện | Test TP trên dev | Điểm | Quyết định |",
        "| ---: | --- | --- | ---: | ---: | ---: | ---: | --- | --- | ---: | --- |",
    ]
    k = 0
    for r in fam:
        if r["eligible"]:
            k += 1
        lines.append(
            f"| {k if r['eligible'] else '-'} | `{r['id']}` | {r['rules']} | {r['clusters']} | {r['benign']} | "
            f"{r['malicious']} | {r['entity']}% | {'có' if r['eligible'] else 'không'} | "
            f"{'có' if r['malicious'] else 'không'} | {r['score']} | {r['decision']} |"
        )
    lines += [
        "",
        "## Không xếp hạng như family",
        "",
        "| Nhóm | Rule | Cụm | Benign | Tấn công | Đi theo | Lý do |",
        "| --- | --- | ---: | ---: | ---: | --- | --- |",
    ]
    for r in other:
        route = "quyết định suppression (D1.8)" if r["kind"] == "suppression" else "template ngoài family"
        lines.append(
            f"| `{r['id']}` | {r['rules']} | {r['clusters']} | {r['benign']} | {r['malicious']} | {route} | {r['why']} |"
        )
    lines += [
        "",
        "Suppression theo D1.8 (#149, `config/suppression.yaml`): chỉ ClamAV 52507 và SELinux 80730 được duyệt. TLS invalid "
        "(trượt điều kiện 3) không được duyệt, APT chưa duyệt, Dovecot 9701 không duyệt; trạng thái nằm trong "
        "`docs/families.yaml`.",
        "",
        "## Ghi chú từng nhóm family",
        "",
        *[f"- `{r['id']}`: {r['why']}" for r in fam],
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write", action="store_true", help=f"ghi {OUT_PATH}")
    args = ap.parse_args(argv)

    draft = load_draft()
    clusters = load_clusters()
    l1 = load_l1()
    if {c["cluster_id"] for c in clusters} != set(l1):
        raise SystemExit("clusters và L1 lệch nhau; chạy lại B1.6")
    rest = uncovered(draft, clusters)
    mal_rest = sum(l1[c["cluster_id"]]["primary_label"] == "MALICIOUS" for c in rest)
    mal_all = sum(r["primary_label"] == "MALICIOUS" for r in l1.values())
    total = {"clusters": len(clusters), "malicious": mal_all, "benign": len(clusters) - mal_all}
    text = render(rank(rest, l1), total, len(rest), mal_rest)
    if args.write:
        OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        OUT_PATH.write_text(text, encoding="utf-8", newline="\n")
        print(f"đã ghi {OUT_PATH}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
