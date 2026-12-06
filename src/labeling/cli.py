"""Dòng lệnh của công cụ gán nhãn. Chạy từ thư mục gốc repo: python -m src.labeling <lệnh> ...

  cluster  Gom cụm TẠM từ dữ liệu chuẩn hoá (khi chưa có file cụm của B1.4)
  sample   Chọn danh sách cụm cần gán (hiệu chuẩn, gán mù test, gán đôi 20% validation)
  cards    Sinh thẻ cụm HTML
  sheet    Sinh phiếu CSV cho một người gán
  check    Kiểm phiếu đã điền
  compare  So sánh hai phiếu: kappa và danh sách cụm lệch
  form     Sinh trang HTML để điền phiếu (câu hỏi dẫn từng bước, tự bấm giờ, xuất CSV)
  context  Bảng bối cảnh kịch bản dạng token cho người gán (IP kẻ tấn công, host, khung giờ từng bước)

Ví dụ đầy đủ: labeling/README.md.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.ingest.normalize import SPLIT_OF
from src.labeling.cards import write_cards, write_index
from src.labeling.data import (
    AlertIndex,
    interim_clusters,
    load_alerts,
    load_clusters,
    read_cmdb,
    scenario_of,
    write_jsonl,
)
from src.labeling.form import default_out, write_form
from src.labeling.sheet import (
    check_sheet,
    compare_sheets,
    draw_sample,
    make_sheet,
    parse_allocation,
    read_ids,
    read_l1,
    read_strata,
    write_strata,
)


def _scenarios(split: str | None, scenario: str | None) -> list[str]:
    return [scenario] if scenario else [s for s, sp in SPLIT_OF.items() if sp == split]


def _select(clusters: list[dict], ids_file: Path | None) -> list[dict]:
    if ids_file is None:
        return clusters
    ids = read_ids(ids_file)
    by_id = {c["cluster_id"]: c for c in clusters}
    unknown = [i for i in ids if i not in by_id]
    if unknown:
        sys.exit(f"{ids_file}: cluster_id không có trong file cụm: {unknown[:5]}")
    return [by_id[i] for i in ids]


def _indexes(clusters: list[dict], norm_dir: Path, cmdb: Path | None = None) -> dict[str, AlertIndex]:
    ip_to_host = read_cmdb(cmdb) if cmdb else None
    out = {}
    for scenario in sorted({scenario_of(c) for c in clusters}):
        print(f"  đọc alert {scenario} ...", flush=True)
        out[scenario] = AlertIndex(load_alerts(norm_dir, scenario), ip_to_host)
    return out


def cmd_cluster(a: argparse.Namespace) -> None:
    all_clusters = []
    for scenario in _scenarios(a.split, a.scenario):
        clusters = interim_clusters(load_alerts(a.norm_dir, scenario), scenario)
        print(f"  {scenario}: {len(clusters):,} cụm tạm")
        all_clusters += clusters
    write_jsonl(all_clusters, a.out)
    print(f"Đã ghi {len(all_clusters):,} cụm vào {a.out}. Đây là cụm TẠM, chỉ dùng cho hiệu chuẩn.")


def cmd_sample(a: argparse.Namespace) -> None:
    clusters = _select(load_clusters(a.clusters), a.from_ids)
    l1 = read_l1(a.l1, a.l1_column) if a.l1 and not a.strata_column else None
    strata = read_strata(a.strata or a.l1, a.strata_column) if a.strata_column else None
    include = read_ids(a.include) if a.include else []
    try:
        sample = draw_sample(
            clusters,
            n=a.n,
            fraction=a.fraction,
            n_attack=a.n_attack,
            n_benign=a.n_benign,
            l1=l1,
            strata=strata,
            allocation=parse_allocation(a.allocate) if a.allocate else None,
            include=include,
            seed=a.seed,
        )
    except ValueError as e:
        sys.exit(str(e))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text("\n".join(sample.ids) + "\n", encoding="utf-8")
    strata_out = a.strata_out or a.out.with_name(a.out.stem + ".strata.csv")
    write_strata(sample, strata_out)
    print(f"Đã chọn {len(sample.ids)} cụm (seed {a.seed}) -> {a.out} (thứ tự đã xáo, gửi người gán được)")
    print(f"Tầng và trọng số -> {strata_out} (KHÔNG gửi người gán: suy ra được L1)")


def cmd_cards(a: argparse.Namespace) -> None:
    clusters = _select(load_clusters(a.clusters), a.ids)
    indexes = _indexes(clusters, a.norm_dir, a.cmdb)
    for scenario, index in indexes.items():
        write_cards([c for c in clusters if scenario_of(c) == scenario], index, a.out)
    write_index(clusters, a.out)
    print(f"Đã sinh {len(clusters):,} thẻ trong {a.out}/ (mở {a.out}/index.html)")


def cmd_sheet(a: argparse.Namespace) -> None:
    clusters = load_clusters(a.clusters)
    ids = read_ids(a.ids)
    by_id = {c["cluster_id"]: c for c in clusters}
    indexes = None
    if a.norm_dir:
        indexes = _indexes([by_id[i] for i in ids if i in by_id], a.norm_dir)
    try:
        out = make_sheet(
            clusters, ids, a.labeler, a.out, cards_dir=a.cards_dir, index_of=indexes, seed=a.seed, force=a.force
        )
    except (FileExistsError, ValueError) as e:
        sys.exit(str(e))
    print(f"Đã ghi phiếu {len(ids)} cụm cho {a.labeler} -> {out}")


def cmd_check(a: argparse.Namespace) -> None:
    failed = False
    for path in a.sheets:
        rep = check_sheet(path, require_complete=a.complete)
        print(rep.render())
        failed |= not rep.ok
    sys.exit(1 if failed else 0)


def cmd_compare(a: argparse.Namespace) -> None:
    comp = compare_sheets(a.sheet_a, a.sheet_b, a.name_a or a.sheet_a.stem, a.name_b or a.sheet_b.stem)
    text = comp.render()
    if a.report:
        a.report.parent.mkdir(parents=True, exist_ok=True)
        a.report.write_text(text, encoding="utf-8")
        print(f"Đã ghi báo cáo -> {a.report}")
    print(text)


def cmd_form(a: argparse.Namespace) -> None:
    out = a.out or default_out(a.sheet)
    try:
        write_form(a.sheet, out)
    except (FileNotFoundError, ValueError) as e:
        sys.exit(str(e))
    print(f"Đã sinh trang điền phiếu -> {out}")
    print(f"Mở bằng trình duyệt: open {out}   (gán xong bấm 'Xuất phiếu CSV', chép đè vào {a.sheet})")


BLIND_SPLITS = ("val", "test")


def _reveal_ip(store, token: str) -> str:
    """`NET_<hex>.c.d` → IP thật: guard chỉ giả danh /16 (token SUBNET), giữ nguyên hai octet cuối."""
    label, _, tail = token.partition(".")
    if label == "NET_A":
        return f"10.1.{tail}"
    subnet = store.reveal(f"SUBNET_{label.removeprefix('NET_')}", role="TIER2")
    return ".".join(subnet.split("/")[0].split(".")[:2] + tail.split("."))


def cmd_context(a: argparse.Namespace) -> None:
    import csv
    import gzip

    from src.labeling.context import render_markdown, scenario_context

    if a.split in BLIND_SPLITS and not a.arbiter:
        sys.exit(f"--split {a.split}: nhãn L1 của tập này chỉ người phân xử (D) được đọc. Người phân xử thêm --arbiter.")
    if a.reveal and a.split != "dev":
        sys.exit("--reveal chỉ dùng cho dev; bảng val / test chỉ có token")
    l1_path = a.l1_alerts or Path("labels") / a.split / "l1_alerts.csv.gz"
    if not l1_path.exists():
        sys.exit(f"Không thấy {l1_path}. Chạy trước: python -m src.labels.l1 --split {a.split}")
    steps: dict[str, dict[str, str]] = {}
    with gzip.open(l1_path, "rt", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            steps.setdefault(row["scenario"], {})[row["doc_id"]] = row["l1_step"]
    contexts = {}
    for scenario in _scenarios(a.split, None):
        print(f"  đọc alert {scenario} ...", flush=True)
        contexts[scenario] = scenario_context(load_alerts(a.norm_dir, scenario), steps.get(scenario, {}))
    reveal = None
    if a.reveal:
        from src.agents.triage.guard.mapping_store import EncryptedMappingStore

        store = EncryptedMappingStore()
        tokens = {t for ctx in contexts.values() for t in ctx["attacker_ips"]}
        for ctx in contexts.values():
            for s in ctx["steps"]:
                tokens |= set(s["hosts"]) | set(s["sensors"]) | {t for pair in s["ip_pairs"] for t in pair}
        reveal = {}
        for token in tokens - {None}:
            try:
                reveal[token] = _reveal_ip(store, token) if token.startswith("NET_") else store.reveal(token, role="TIER2")
            except KeyError:  # token không có trong map của máy này: giữ token
                continue
    out = a.out or Path("out") / f"context_{a.split}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_markdown(contexts, split=a.split, reveal=reveal), encoding="utf-8")
    print(f"Đã ghi {out} (chứa token phụ thuộc khoá: không commit, gửi trực tiếp cho người gán)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m src.labeling", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    norm = {"type": Path, "default": Path("data/normalized"), "help": "thư mục <scenario>.jsonl.gz (B1.3)"}

    s = sub.add_parser("cluster", help="gom cụm tạm (khi chưa có B1.4)")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--split", choices=["dev", "val", "test"])
    g.add_argument("--scenario", choices=sorted(SPLIT_OF))
    s.add_argument("--norm-dir", **norm)
    s.add_argument("--out", type=Path, required=True)
    s.set_defaults(func=cmd_cluster)

    s = sub.add_parser("sample", help="chọn danh sách cụm cần gán")
    s.add_argument("--clusters", type=Path, required=True)
    s.add_argument("--from-ids", type=Path, help="chỉ chọn trong danh sách này (ví dụ cụm D gán, để lấy 20%%)")
    s.add_argument("--n", type=int)
    s.add_argument("--fraction", type=float)
    s.add_argument("--l1", type=Path, help="CSV nhãn L1 (B1.6), chỉ dùng để chia tầng, không ghi ra phiếu")
    s.add_argument("--l1-column", help="cột nhãn L1; mặc định tự nhận primary_label (B1.6) rồi l1_label")
    s.add_argument("--n-attack", type=int)
    s.add_argument("--n-benign", type=int)
    s.add_argument("--strata", type=Path, help="CSV có cột tầng (mặc định đọc từ --l1); dùng cùng --strata-column")
    s.add_argument("--strata-column", help="cột tên tầng, ví dụ các tầng ưu tiên KHDL 6.2 do B1.6 xuất")
    s.add_argument("--allocate", help="số cụm mỗi tầng, ví dụ attack=133,benign_attack_window=40,benign_other=80")
    s.add_argument("--include", type=Path, help="file cluster_id luôn được chọn (ví dụ các ca biên)")
    s.add_argument("--seed", type=int, default=20261116)
    s.add_argument("--out", type=Path, required=True)
    s.add_argument("--strata-out", type=Path, help="mặc định <out>.strata.csv; file này không gửi người gán")
    s.set_defaults(func=cmd_sample)

    s = sub.add_parser("cards", help="sinh thẻ cụm HTML")
    s.add_argument("--clusters", type=Path, required=True)
    s.add_argument("--ids", type=Path, help="chỉ sinh thẻ cho các cụm trong file này")
    s.add_argument("--norm-dir", **norm)
    s.add_argument("--cmdb", type=Path, help="context/cmdb.csv (D1.2, cột host, ip) cho điều kiện (b) của C12")
    s.add_argument("--out", type=Path, default=Path("labeling/cards"))
    s.set_defaults(func=cmd_cards)

    s = sub.add_parser("sheet", help="sinh phiếu CSV cho một người gán")
    s.add_argument("--clusters", type=Path, required=True)
    s.add_argument("--ids", type=Path, required=True)
    s.add_argument("--labeler", required=True, help="B, C, D hoặc tên người gán")
    s.add_argument("--out", type=Path, required=True)
    s.add_argument("--cards-dir", default="labeling/cards")
    s.add_argument("--norm-dir", type=Path, help="nếu có, điền thêm cột rule_description")
    s.add_argument("--seed", type=int, default=20261116)
    s.add_argument("--force", action="store_true", help="ghi đè phiếu đã có")
    s.set_defaults(func=cmd_sheet)

    s = sub.add_parser("check", help="kiểm phiếu đã điền")
    s.add_argument("sheets", type=Path, nargs="+")
    s.add_argument("--complete", action="store_true", help="báo lỗi nếu còn cụm chưa gán")
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("compare", help="so sánh hai phiếu: kappa, cụm lệch")
    s.add_argument("sheet_a", type=Path)
    s.add_argument("sheet_b", type=Path)
    s.add_argument("--name-a")
    s.add_argument("--name-b")
    s.add_argument("--report", type=Path)
    s.set_defaults(func=cmd_compare)

    s = sub.add_parser("form", help="sinh trang HTML để điền phiếu (dẫn từng bước, xuất CSV)")
    s.add_argument("--sheet", type=Path, required=True, help="phiếu CSV do lệnh sheet sinh")
    s.add_argument("--out", type=Path, help="mặc định labeling/form_<tên phiếu>.html (cùng thư mục cha với cards/)")
    s.set_defaults(func=cmd_form)

    s = sub.add_parser("context", help="bảng bối cảnh kịch bản dạng token cho người gán (KHDL 5.1)")
    s.add_argument("--split", choices=["dev", "val", "test"], required=True)
    s.add_argument("--norm-dir", **norm)
    s.add_argument("--l1-alerts", type=Path, help="mặc định labels/<split>/l1_alerts.csv.gz")
    s.add_argument("--out", type=Path, help="mặc định out/context_<split>.md (out/ không commit)")
    s.add_argument("--reveal", action="store_true", help="chỉ dev: hiện giá trị thật cạnh token (quyền Tier-2)")
    s.add_argument("--arbiter", action="store_true", help="bắt buộc với val / test: người chạy là người phân xử (D)")
    s.set_defaults(func=cmd_context)
    return p


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
