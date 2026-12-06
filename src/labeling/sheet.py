"""Phiếu gán nhãn CSV: chọn mẫu cụm, sinh phiếu riêng cho từng người, kiểm phiếu, so sánh hai người.

Phiếu ghi UTF-8 có BOM để Excel mở đúng tiếng Việt; Google Sheets cũng đọc được.
Thứ tự cụm trong phiếu được xáo khác nhau cho mỗi người gán, phiếu không chứa nhãn L1.
"""

from __future__ import annotations

import csv
import math
import random
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.labeling.cards import alert_title, card_filename
from src.labeling.data import AlertIndex, scenario_of
from src.labeling.schema import (
    COLUMNS,
    CORE_FILL_COLUMNS,
    FILL_COLUMNS,
    PRIMARY_LABELS,
    SHEET_VERSION,
    Row,
    check_row,
    normalize_row,
)

MALICIOUS_L1_VALUES = {"MALICIOUS", "TP", "ATTACK", "1", "TRUE", "YES"}
UNCERTAIN_CAP = 0.03  # C4


# ---------- chọn mẫu ----------


def _diverse_pick(pool: list[dict[str, Any]], k: int, rng: random.Random) -> list[dict[str, Any]]:
    """Chọn k cụm, xoay vòng qua các rule để mẫu phủ được nhiều rule nhất."""
    by_rule: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c in pool:
        by_rule[str(c.get("key", {}).get("rule_id"))].append(c)
    for items in by_rule.values():
        rng.shuffle(items)
    rules = sorted(by_rule)
    rng.shuffle(rules)
    picked: list[dict[str, Any]] = []
    while len(picked) < k and any(by_rule[r] for r in rules):
        for r in rules:
            if by_rule[r] and len(picked) < k:
                picked.append(by_rule[r].pop())
    return picked


def _read_column(path: Path, column: str) -> dict[str, str]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "cluster_id" not in reader.fieldnames or column not in reader.fieldnames:
            raise ValueError(f"{path}: cần cột cluster_id và {column} (có: {reader.fieldnames})")
        return {r["cluster_id"]: (r[column] or "").strip() for r in reader}


# Cột nhãn L1 theo thứ tự thử: `primary_label` là cột của labels/<split>/l1.csv (B1.6), `l1_label` là tên cũ.
L1_COLUMNS = ("primary_label", "l1_label")


def _l1_column(path: Path) -> str:
    with path.open(encoding="utf-8-sig", newline="") as f:
        header = next(csv.reader(f), [])
    for column in L1_COLUMNS:
        if column in header:
            return column
    raise ValueError(f"{path}: không thấy cột nhãn L1 ({' hoặc '.join(L1_COLUMNS)}); có: {header}")


def read_l1(path: Path, column: str | None = None) -> dict[str, bool]:
    """cluster_id -> True nếu nhãn L1 là tấn công. Chỉ dùng để chọn mẫu, không ghi ra phiếu.

    `column` None thì tự nhận cột (L1_COLUMNS)."""
    column = column or _l1_column(path)
    return {cid: v.upper() in MALICIOUS_L1_VALUES for cid, v in _read_column(path, column).items()}


def read_strata(path: Path, column: str) -> dict[str, str]:
    """cluster_id -> tên tầng (ví dụ các tầng ưu tiên của KHDL 6.2 do B1.6 xuất). Không ghi ra phiếu."""
    strata = _read_column(path, column)
    empty = [cid for cid, s in strata.items() if not s]
    if empty:
        raise ValueError(f"{path}: {len(empty)} cụm không có tầng ở cột {column}, ví dụ {empty[:3]}")
    return strata


def parse_allocation(text: str) -> dict[str, int]:
    """'attack=10,benign_attack_window=8' -> {'attack': 10, 'benign_attack_window': 8}."""
    out: dict[str, int] = {}
    for part in filter(None, (p.strip() for p in text.split(","))):
        name, sep, count = part.partition("=")
        if not sep or not count.strip().isdigit():
            raise ValueError(f"--allocate sai dạng ở '{part}': cần tầng=số, ví dụ attack=10")
        out[name.strip()] = int(count)
    return out


@dataclass
class Sample:
    """Kết quả chọn mẫu.

    `ids` đã xáo thứ tự, gửi cho người gán được. `strata` (cluster_id, stratum, weight, included) chứa
    thông tin tầng suy từ L1 nên KHÔNG gửi cho người gán; D1.7 dùng `weight` để tính tỉ lệ sai L1.
    """

    ids: list[str]
    strata: list[dict[str, Any]]


def draw_sample(
    clusters: list[dict[str, Any]],
    *,
    n: int | None = None,
    fraction: float | None = None,
    n_attack: int | None = None,
    n_benign: int | None = None,
    l1: dict[str, bool] | None = None,
    strata: dict[str, str] | None = None,
    allocation: dict[str, int] | None = None,
    include: tuple[str, ...] | list[str] = (),
    seed: int = 0,
) -> Sample:
    """Chọn mẫu phân tầng, trọng số = số cụm của tầng / số cụm được chọn trong tầng.

    Tầng lấy theo thứ tự ưu tiên: `strata` (tầng tùy ý, KHDL 6.2) → `l1` (attack / benign) → một tầng "all".
    Số cụm mỗi tầng: `allocation`, hoặc `n_attack` / `n_benign` (khi có L1), hoặc `n` (một tầng),
    hoặc `fraction` (tỉ lệ như nhau ở mọi tầng, làm tròn lên). Cụm trong `include` luôn được chọn và
    tính vào tầng của nó.
    """
    if strata is not None and l1 is not None:
        raise ValueError("chỉ dùng một trong strata hoặc l1")
    ids_all = [c["cluster_id"] for c in clusters]
    if l1 is not None:
        stratum_of = {cid: ("attack" if l1.get(cid) else "benign") for cid in ids_all if cid in l1}
        if allocation is None and (n_attack is not None or n_benign is not None):
            if n_attack is None or n_benign is None:
                raise ValueError("có L1 thì cần cả n_attack và n_benign (hoặc dùng fraction)")
            allocation = {"attack": n_attack, "benign": n_benign}
        if allocation is None and fraction is None:
            raise ValueError("có L1 thì cần n_attack + n_benign hoặc fraction")
    elif strata is not None:
        stratum_of = {cid: strata[cid] for cid in ids_all if cid in strata}
        if allocation is None and fraction is None:
            raise ValueError("có strata thì cần allocation (tầng=số) hoặc fraction")
    else:
        stratum_of = {cid: "all" for cid in ids_all}
        if allocation is None:
            if (n is None) == (fraction is None):
                raise ValueError("không có L1 thì cần đúng một trong n hoặc fraction")
            if n is not None:
                allocation = {"all": n}

    missing = [cid for cid in ids_all if cid not in stratum_of]
    if missing:
        raise ValueError(f"{len(missing)} cụm không có trong file L1 / strata, ví dụ {missing[:3]}")
    by_id = {c["cluster_id"]: c for c in clusters}
    unknown = [i for i in include if i not in by_id]
    if unknown:
        raise ValueError(f"--include có cluster_id không tồn tại: {unknown}")

    population = Counter(stratum_of.values())
    if allocation is None:  # fraction: phân bổ theo tỉ lệ, mỗi tầng làm tròn lên
        allocation = {s: math.ceil(fraction * size) for s, size in population.items()}
    bad = sorted(set(allocation) - set(population))
    if bad:
        raise ValueError(f"tầng {bad} không có cụm nào (có: {sorted(population)})")

    rng = random.Random(seed)
    included = list(dict.fromkeys(include))
    chosen: dict[str, list[str]] = defaultdict(list)
    for cid in included:
        chosen[stratum_of[cid]].append(cid)
    taken = set(included)
    shortages = []
    for stratum in sorted(allocation):
        need = max(0, allocation[stratum] - len(chosen[stratum]))
        pool = [by_id[cid] for cid in ids_all if stratum_of[cid] == stratum and cid not in taken]
        if need > len(pool):
            shortages.append(f"{stratum}: cần thêm {need}, có {len(pool)}")
            continue
        chosen[stratum] += [c["cluster_id"] for c in _diverse_pick(pool, need, rng)]
    if shortages:
        raise ValueError("không đủ cụm: " + "; ".join(shortages))

    rows = []
    for stratum, members in chosen.items():
        weight = population[stratum] / len(members)
        rows += [
            {"cluster_id": cid, "stratum": stratum, "weight": round(weight, 4), "included": cid in taken}
            for cid in members
        ]
    rows.sort(key=lambda r: r["cluster_id"])
    flat = [cid for members in chosen.values() for cid in members]
    return Sample(ids=_blind_order(flat, seed), strata=rows)


def select_sample(clusters: list[dict[str, Any]], **kwargs: Any) -> list[str]:
    """Như draw_sample nhưng chỉ trả danh sách cluster_id đã xáo."""
    return draw_sample(clusters, **kwargs).ids


def write_strata(sample: Sample, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["cluster_id", "stratum", "weight", "included"])
        w.writeheader()
        w.writerows(sample.strata)
    return path


def _blind_order(ids: list[str], seed: int) -> list[str]:
    """Xáo thứ tự để file ID không lộ tầng chọn (ca biên → tấn công → benign), KHDL 5.1 và 6.1 bước 3.

    Không sắp theo cluster_id: ID đánh số theo first_ts, mà cụm tấn công dồn vào giờ tấn công.
    """
    out = list(ids)
    random.Random(f"order-{seed}").shuffle(out)
    return out


def read_ids(path: Path) -> list[str]:
    ids = [line.split("#", 1)[0].strip() for line in path.read_text(encoding="utf-8").splitlines()]
    return [i for i in ids if i]


# ---------- sinh phiếu ----------


def make_sheet(
    clusters: list[dict[str, Any]],
    ids: list[str],
    labeler: str,
    out: Path,
    *,
    cards_dir: str,
    index_of: dict[str, AlertIndex] | None = None,
    seed: int = 0,
    force: bool = False,
) -> Path:
    """Ghi phiếu cho một người gán. Thứ tự xáo theo (seed, labeler) nên mỗi người một thứ tự.

    Không ghi đè phiếu đã có (có thể đã điền nhãn) trừ khi force=True.
    """
    if out.exists() and not force:
        raise FileExistsError(f"{out} đã tồn tại (có thể đã điền nhãn). Dùng --force nếu chắc chắn muốn ghi đè.")
    by_id = {c["cluster_id"]: c for c in clusters}
    unknown = [i for i in ids if i not in by_id]
    if unknown:
        raise ValueError(f"cluster_id không tồn tại: {unknown[:5]}")
    if len(set(ids)) != len(ids):
        raise ValueError("danh sách cluster_id bị trùng")

    order = list(ids)
    random.Random(f"{seed}-{labeler}").shuffle(order)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for cid in order:
            c = by_id[cid]
            key = c.get("key", {})
            desc = ""
            host, src_ip = key.get("host", ""), key.get("src_ip") or ""
            if index_of is not None:
                idx = index_of.get(scenario_of(c))
                rep = idx.by_doc.get(c.get("representative_doc_id")) if idx else None
                desc = alert_title(rep).split(" · ", 1)[1] if rep else ""
                if rep:  # host / IP theo dữ liệu đang đọc, khớp với thẻ (khóa cụm có thể là token máy khác)
                    host, src_ip = rep["host"], rep.get("src_ip") or ""
            row = {name: "" for name in FILL_COLUMNS}
            row.update(
                cluster_id=cid,
                card=f"{cards_dir.rstrip('/')}/{card_filename(cid)}",
                split=c.get("split", ""),
                scenario=scenario_of(c),
                rule_id=key.get("rule_id", ""),
                rule_description=desc,
                host=host,
                src_ip=src_ip,
                alert_count=c.get("alert_count", len(c.get("doc_ids", []))),
                first_ts=c.get("first_ts", ""),
                last_ts=c.get("last_ts", ""),
                labeler=labeler,
                sheet_version=SHEET_VERSION,
            )
            w.writerow(row)
    return out


# ---------- đọc và kiểm phiếu ----------


def read_sheet(path: Path) -> list[Row]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        # chỉ bắt buộc cột lõi để phiếu bản 1 (trước khi thêm cột KHDL 5.5) vẫn đọc được
        missing = [c for c in ["cluster_id", *CORE_FILL_COLUMNS] if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"{path}: thiếu cột {missing}")
        return [normalize_row(r) for r in reader]


@dataclass
class SheetReport:
    path: Path
    total: int = 0
    labeled: int = 0
    counts: Counter = field(default_factory=Counter)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def render(self) -> str:
        lines = [f"Phiếu {self.path}: đã gán {self.labeled}/{self.total} cụm"]
        if self.counts:
            lines.append("  " + ", ".join(f"{k}: {v}" for k, v in sorted(self.counts.items())))
        lines += [f"  LỖI  {m}" for m in self.errors]
        lines += [f"  CHÚ Ý {m}" for m in self.warnings]
        lines.append("  => " + ("hợp lệ" if self.ok else f"{len(self.errors)} lỗi cần sửa"))
        return "\n".join(lines)


def check_sheet(path: Path, *, require_complete: bool = False) -> SheetReport:
    rows = read_sheet(path)
    rep = SheetReport(path=path, total=len(rows))
    dup = [cid for cid, n in Counter(r.cluster_id for r in rows).items() if n > 1]
    rep.errors += [f"{cid}: cluster_id xuất hiện nhiều lần" for cid in dup]
    for r in rows:
        if not r.cluster_id:
            rep.errors.append("có dòng thiếu cluster_id")
            continue
        result = check_row(r)
        rep.errors += [f"{r.cluster_id}: {m}" for m in result.errors]
        rep.warnings += [f"{r.cluster_id}: {m}" for m in result.warnings]
        if r.labeled:
            rep.labeled += 1
            rep.counts[r.primary_label] += 1
        elif require_complete:
            rep.errors.append(f"{r.cluster_id}: chưa gán")
    uncertain = rep.counts.get("UNCERTAIN", 0)
    if rep.labeled and uncertain / rep.labeled > UNCERTAIN_CAP:
        rep.warnings.append(
            f"UNCERTAIN {uncertain}/{rep.labeled} ({uncertain / rep.labeled:.0%}) vượt trần 3% (C4). "
            "Trần tính trên nhãn cuối sau phân xử; đây là tín hiệu sớm."
        )
    return rep


# ---------- so sánh hai người gán ----------


def cohen_kappa(pairs: list[tuple[str, str]]) -> float | None:
    """Cohen's kappa của hai người trên cùng tập.

    None khi không có cặp nào, hoặc khi kappa không xác định: cả hai người chỉ dùng đúng một nhãn
    (xác suất khớp ngẫu nhiên = 1). Trường hợp này báo "không xác định", không tính là đạt (C13).
    """
    if not pairs:
        return None
    n = len(pairs)
    po = sum(a == b for a, b in pairs) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    if pe == 1:
        return None
    return (po - pe) / (1 - pe)


KAPPA_THRESHOLD = 0.7  # G1, KHDL mục 5


@dataclass
class Comparison:
    name_a: str
    name_b: str
    common: int
    both_labeled: int
    primary_pairs: list[tuple[str, str]]  # nhãn chính 3 giá trị, cả hai dòng hợp lệ (C13)
    binary_pairs: list[tuple[str, str]]  # cả hai cùng kết luận MALICIOUS / BENIGN
    uncertain_rate_a: float | None
    uncertain_rate_b: float | None
    invalid_a: list[tuple[str, list[str]]]
    invalid_b: list[tuple[str, list[str]]]
    disagreements: list[tuple[str, Row, Row]]
    sub_pairs: list[tuple[str, str]]
    priority_pairs: list[tuple[str, str]]
    only_a: list[str]
    only_b: list[str]

    @property
    def kappa(self) -> float | None:
        return cohen_kappa(self.primary_pairs)

    @property
    def kappa_binary(self) -> float | None:
        return cohen_kappa(self.binary_pairs)

    @property
    def passed(self) -> bool:
        return self.kappa is not None and self.kappa >= KAPPA_THRESHOLD

    def render(self) -> str:
        def fmt_k(k: float | None, pairs: list) -> str:
            if not pairs:
                return "— (không có cặp nào)"
            return "không xác định (cả hai chỉ dùng một nhãn)" if k is None else f"{k:.3f}"

        def pct(pairs: list[tuple[str, str]]) -> str:
            if not pairs:
                return "—"
            agree = sum(a == b for a, b in pairs)
            return f"{agree}/{len(pairs)} khớp ({agree / len(pairs):.0%}), kappa {fmt_k(cohen_kappa(pairs), pairs)}"

        def rate(r: float | None) -> str:
            return "—" if r is None else f"{r:.0%}"

        verdict = "ĐẠT" if self.passed else "CHƯA ĐẠT"
        lines = [
            f"# So sánh nhãn: {self.name_a} và {self.name_b}",
            "",
            f"- Cụm chung: {self.common}; cả hai đã gán và hợp lệ: {self.both_labeled}",
            f"- **Kappa nhãn chính MALICIOUS / BENIGN / UNCERTAIN: {fmt_k(self.kappa, self.primary_pairs)}**"
            f" (ngưỡng ≥ {KAPPA_THRESHOLD}: {verdict})",
            f"- Kappa 2 nhãn trên {len(self.binary_pairs)} cặp cùng kết luận MALICIOUS / BENIGN:"
            f" {fmt_k(self.kappa_binary, self.binary_pairs)}",
            f"- Tỉ lệ UNCERTAIN: {self.name_a} {rate(self.uncertain_rate_a)}, {self.name_b} {rate(self.uncertain_rate_b)}",
            f"- Nhãn phụ FP / BTP (cả hai BENIGN, chỉ báo cáo): {pct(self.sub_pairs)}",
            f"- Priority (cả hai MALICIOUS, chỉ báo cáo): {pct(self.priority_pairs)}",
        ]
        if self.only_a or self.only_b:
            lines.append(
                f"- Chỉ có trong {self.name_a}: {len(self.only_a)}; chỉ có trong {self.name_b}: {len(self.only_b)}"
            )
        if self.invalid_a or self.invalid_b:
            lines += ["", "## Dòng sai quy tắc (bị loại khỏi kappa, sửa rồi chạy lại)", ""]
            for name, invalid in ((self.name_a, self.invalid_a), (self.name_b, self.invalid_b)):
                lines += [f"- {name} {cid}: {'; '.join(errs)}" for cid, errs in invalid]
        lines += ["", "## Cụm lệch", ""]
        if not self.disagreements:
            lines.append("Không có.")
        else:
            lines += [
                f"| cluster_id | {self.name_a} | {self.name_b} | note {self.name_a} | note {self.name_b} |",
                "|---|---|---|---|---|",
            ]
            for cid, a, b in self.disagreements:
                lines.append(f"| {cid} | {_short(a)} | {_short(b)} | {_cell(a.note)} | {_cell(b.note)} |")
        return "\n".join(lines) + "\n"


def _short(r: Row) -> str:
    parts = [r.primary_label or "(trống)"]
    if r.sub_label:
        parts.append(r.sub_label)
    if r.priority:
        parts.append(r.priority)
    return " / ".join(parts)


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _valid_rows(rows: list[Row]) -> tuple[dict[str, Row], list[tuple[str, list[str]]]]:
    """Tách dòng hợp lệ và dòng sai quy tắc. Dòng sai (ví dụ 'MALICOUS') không được vào kappa."""
    valid, invalid = {}, []
    for r in rows:
        errs = check_row(r).errors
        if errs:
            invalid.append((r.cluster_id, errs))
        else:
            valid[r.cluster_id] = r
    return valid, invalid


def _uncertain_rate(rows: dict[str, Row], ids: list[str]) -> float | None:
    labeled = [rows[cid] for cid in ids if cid in rows and rows[cid].labeled]
    return sum(r.primary_label == "UNCERTAIN" for r in labeled) / len(labeled) if labeled else None


def compare_sheets(path_a: Path, path_b: Path, name_a: str = "A", name_b: str = "B") -> Comparison:
    rows_a, rows_b = read_sheet(path_a), read_sheet(path_b)
    a, invalid_a = _valid_rows(rows_a)
    b, invalid_b = _valid_rows(rows_b)
    ids_a, ids_b = {r.cluster_id for r in rows_a}, {r.cluster_id for r in rows_b}
    common = sorted(ids_a & ids_b)
    primary, binary, sub, prio, disagreements = [], [], [], [], []
    for cid in common:
        ra, rb = a.get(cid), b.get(cid)
        if not (ra and rb and ra.labeled and rb.labeled):
            continue
        primary.append((ra.primary_label, rb.primary_label))
        if ra.primary_label in PRIMARY_LABELS[:2] and rb.primary_label in PRIMARY_LABELS[:2]:
            binary.append((ra.primary_label, rb.primary_label))
        if ra.primary_label == rb.primary_label == "BENIGN":
            sub.append((ra.sub_label, rb.sub_label))
        if ra.primary_label == rb.primary_label == "MALICIOUS":
            prio.append((ra.priority, rb.priority))
        if (ra.primary_label, ra.sub_label, ra.priority) != (rb.primary_label, rb.sub_label, rb.priority):
            disagreements.append((cid, ra, rb))
    return Comparison(
        name_a=name_a,
        name_b=name_b,
        common=len(common),
        both_labeled=len(primary),
        primary_pairs=primary,
        binary_pairs=binary,
        uncertain_rate_a=_uncertain_rate(a, common),
        uncertain_rate_b=_uncertain_rate(b, common),
        invalid_a=invalid_a,
        invalid_b=invalid_b,
        disagreements=disagreements,
        sub_pairs=sub,
        priority_pairs=prio,
        only_a=sorted(ids_a - ids_b),
        only_b=sorted(ids_b - ids_a),
    )
