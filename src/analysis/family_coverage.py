"""A1.5 — Kiểm docs/families.yaml và đo độ phủ trên dev (B1.6b dùng cùng số liệu).

Kiểm hai lớp:
1. Đúng hợp đồng A1.1: `selectors` theo family_policy.schema.json, mỗi câu hỏi theo `family_question`
   (question_template.json), mỗi slot theo `fact_slot`; chéo: slot nào cũng có câu hỏi, câu hỏi nào cũng trỏ
   tới slot có thật, `absence_values` ⊆ `values`, rule không nằm ở hai nơi.
2. Khớp dữ liệu dev: chạy selector trên clusters/dev.jsonl và nhãn L1, báo số cụm tấn công / benign mà
   family, suppression và nhóm ngoài family phủ.

Thứ tự gán cụm (mỗi cụm đúng một nơi): family > suppression > ngoài family > chưa gán.
Chỉ dùng dev. Điều kiện (2) của D1.8 trên validation do Dương kiểm; script này không đọc validation.

    python -m src.analysis.family_coverage                       # độ phủ, không cần dữ liệu chuẩn hoá
    python -m src.analysis.family_coverage --norm-dir data/normalized   # thêm rào chắn IP kẻ tấn công
    python -m src.analysis.family_coverage --by-path --split dev   # 2b.3: 4 đường xử lý từ cấu hình thật (dev / val)

`--by-path` (2b.3) không đọc docs/families.yaml mà đọc cấu hình pipeline thật: policies/, templates/ đã duyệt,
config/suppression.yaml; ghi stats/coverage_paths_<split>.md. Chỉ dev và val (val chỉ để đo).
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from src.agents.triage.contracts import CONTRACTS_DIR, _registry

DRAFT_PATH = Path("docs/families.yaml")
SURICATA = "86601"
# Trạng thái ứng viên suppression tính là đã suppress. `approved` = D1.8 đã duyệt (config/suppression.yaml);
# `proposed` là trạng thái cũ trước khi D1.8 quyết. `rejected`, `pending`, `needs_group_decision` thì không tính.
ACTIVE_SUPPRESSION_STATUSES = frozenset({"approved", "proposed"})
_BASE = "https://alertsense.local/contracts"
_FMT = Draft202012Validator.FORMAT_CHECKER


def _ref_validator(ref: str) -> Draft202012Validator:
    return Draft202012Validator({"$ref": f"{_BASE}/{ref}"}, registry=_registry(), format_checker=_FMT)


def load_draft(path: Path = DRAFT_PATH) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _errors(validator: Draft202012Validator, instance: Any, where: str) -> list[str]:
    return [
        f"{where}{'/' + '/'.join(map(str, e.absolute_path)) if e.absolute_path else ''}: {e.message}"
        for e in sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
    ]


def validate_draft(draft: Mapping[str, Any]) -> list[str]:
    """Lỗi của bản nháp (rỗng = hợp lệ). Không đọc dữ liệu."""
    errors: list[str] = []
    policy_schema = json.loads((CONTRACTS_DIR / "family_policy.schema.json").read_text(encoding="utf-8"))
    selectors_v = Draft202012Validator(policy_schema["properties"]["selectors"], format_checker=_FMT)
    question_v = _ref_validator("question_template.json#/$defs/family_question")
    slot_v = _ref_validator("family_policy.schema.json#/$defs/fact_slot")
    owner_v = _ref_validator("question_template.json#/$defs/owner_id")

    seen_rule: dict[str, str] = {}
    for name, fam in draft["families"].items():
        where = f"families.{name}"
        errors += _errors(owner_v, name, where)
        sel = fam["selectors"]
        errors += _errors(selectors_v, sel, f"{where}.selectors")
        for rx in sel.get("suricata_signatures", []):
            try:
                re.compile(rx)
            except re.error as exc:
                errors.append(f"{where}.selectors: regex {rx!r} sai: {exc}")
        allowed = set(sel.get("rule_ids", []))
        if sel.get("suricata_signatures"):
            allowed.add(SURICATA)  # rule 86601 chỉ được chọn qua chữ ký
        for rid in sel.get("rule_ids", []):
            if rid in seen_rule:
                errors.append(f"{where}: rule {rid} đã thuộc family {seen_rule[rid]}")
            seen_rule[rid] = name

        slots = fam["slots"]
        for sname, slot in slots.items():
            errors += _errors(slot_v, slot, f"{where}.slots.{sname}")
            if extra := sorted(set(slot.get("absence_values", [])) - set(slot.get("values", []))):
                errors.append(f"{where}.slots.{sname}.absence_values: {extra} không có trong values")
            if extra := sorted(set(slot.get("rule_ids") or []) - allowed):
                errors.append(f"{where}.slots.{sname}.rule_ids: {extra} không có trong selectors")

        asked: set[str] = set()
        ids = [q["id"] for q in fam["questions"]]
        errors += [f"{where}: id câu hỏi trùng {i}" for i in sorted({i for i in ids if ids.count(i) > 1})]
        for q in fam["questions"]:
            qwhere = f"{where}.questions.{q['id']}"
            errors += _errors(question_v, q, qwhere)
            slot = slots.get(q["slot"])
            if slot is None:
                errors.append(f"{qwhere}.slot: {q['slot']} không có trong slots")
                continue
            asked.add(q["slot"])
            if extra := sorted(set(q.get("applies_to_rule_ids") or []) - allowed):
                errors.append(f"{qwhere}.applies_to_rule_ids: {extra} không có trong selectors")
            if bad := sorted(set((q.get("value_map") or {}).values()) - set(slot["values"])):
                errors.append(f"{qwhere}.value_map: {bad} không thuộc values của {q['slot']}")
        errors += [f"{where}.slots.{s}: không có câu hỏi nào điền slot này" for s in sorted(set(slots) - asked)]

    for rid in draft.get("deferred_families", {}).get("mail_auth", {}).get("rule_ids", []):
        if rid in seen_rule:
            errors.append(f"mail_auth hoãn nhưng rule {rid} đang thuộc family {seen_rule[rid]}")
    for cand in draft["suppression_candidates"]:
        for rid in cand["rule_ids"]:
            if rid in seen_rule:
                errors.append(f"suppression {cand['id']}: rule {rid} đang thuộc family {seen_rule[rid]}")
        for rx in cand.get("all_signatures_regex", []):
            try:
                re.compile(rx)
            except re.error as exc:
                errors.append(f"suppression {cand['id']}: regex {rx!r} sai: {exc}")
    return errors


# --- Khớp cụm ---------------------------------------------------------------------


def _sigs(cluster: Mapping[str, Any]) -> list[str]:
    return list(cluster.get("suricata_signatures") or [])


def match_family(cluster: Mapping[str, Any], fam: Mapping[str, Any]) -> bool:
    sel = fam["selectors"]
    rid = cluster["key"]["rule_id"]
    if rid in sel.get("rule_ids", []):
        return True
    if rid == SURICATA:
        return any(re.search(rx, s) for rx in sel.get("suricata_signatures", []) for s in _sigs(cluster))
    return False


def match_suppression(cluster: Mapping[str, Any], cand: Mapping[str, Any]) -> bool:
    if cluster["key"]["rule_id"] not in cand["rule_ids"]:
        return False
    sigs = _sigs(cluster)
    if "all_signatures_in" in cand:
        if not sigs or not set(sigs) <= set(cand["all_signatures_in"]):
            return False
    if "all_signatures_regex" in cand:
        if not sigs or not all(any(re.search(rx, s) for rx in cand["all_signatures_regex"]) for s in sigs):
            return False
    return True


def match_out_of_family(cluster: Mapping[str, Any], entry: Mapping[str, Any]) -> bool:
    if cluster["key"]["rule_id"] != entry["rule_id"]:
        return False
    rx = entry.get("signature_regex")
    return rx is None or any(re.search(rx, s) for s in _sigs(cluster))


def match_deferred(cluster: Mapping[str, Any], draft: Mapping[str, Any]) -> bool:
    return any(cluster["key"]["rule_id"] in f["rule_ids"] for f in draft.get("deferred_families", {}).values())


# --- Độ phủ -----------------------------------------------------------------------


def coverage(
    draft: Mapping[str, Any],
    clusters: Iterable[Mapping[str, Any]],
    l1: Mapping[str, Mapping[str, str]],
    *,
    blocked: set[str] | None = None,
    include_undecided: bool = False,
) -> dict[str, Any]:
    """Phân loại mọi cụm dev vào đúng một nhóm và đếm cụm tấn công / benign.

    `blocked`: cluster_id không được suppress (rào chắn mức cụm, D1.8), ví dụ cụm chạm IP kẻ tấn công.
    `include_undecided`: tính cả ứng viên `needs_group_decision` (Dovecot 9701).
    """
    blocked = blocked or set()
    clusters = list(clusters)
    if {c["cluster_id"] for c in clusters} != set(l1):
        raise ValueError("clusters và L1 lệch nhau; chạy lại B1.6")
    mal = {c["cluster_id"] for c in clusters if l1[c["cluster_id"]]["primary_label"] == "MALICIOUS"}
    overlaps: list[str] = []
    stats: dict[str, Counter] = defaultdict(Counter)

    def put(c: Mapping[str, Any], group: str) -> None:
        cid = c["cluster_id"]
        stats[group]["clusters"] += 1
        stats[group]["malicious" if cid in mal else "benign"] += 1

    active = [
        s
        for s in draft["suppression_candidates"]
        if s["status"] in ACTIVE_SUPPRESSION_STATUSES or (include_undecided and s["status"] == "needs_group_decision")
    ]
    for c in clusters:
        fams = [n for n, f in draft["families"].items() if match_family(c, f)]
        if len(fams) > 1:
            overlaps.append(f"{c['cluster_id']}: thuộc nhiều family {fams}")
        if fams:
            put(c, f"family:{fams[0]}")
            continue
        sup = [s["id"] for s in active if match_suppression(c, s) and c["cluster_id"] not in blocked]
        if len(sup) > 1:
            overlaps.append(f"{c['cluster_id']}: khớp nhiều suppression {sup}")
        if sup:
            put(c, f"suppression:{sup[0]}")
        elif match_deferred(c, draft):
            put(c, "deferred:mail_auth")
        elif any(match_out_of_family(c, e) for e in draft["out_of_family"]):
            put(c, "out_of_family")
        else:
            put(c, "unassigned")
    benign = len(clusters) - len(mal)
    covered_benign = sum(s["benign"] for g, s in stats.items() if g.startswith(("family:", "suppression:")))
    covered_mal = sum(s["malicious"] for g, s in stats.items() if g.startswith("family:"))
    return {
        "clusters": len(clusters),
        "malicious": len(mal),
        "benign": benign,
        "groups": {g: dict(s) for g, s in sorted(stats.items())},
        "covered_benign": covered_benign,
        "covered_benign_pct": round(100 * covered_benign / max(benign, 1), 1),
        "family_only_benign": sum(s["benign"] for g, s in stats.items() if g.startswith("family:")),
        "covered_malicious_by_family": covered_mal,
        "overlaps": overlaps,
    }


def attacker_guard(
    norm_dir: Path, clusters: Iterable[Mapping[str, Any]], l1: Mapping[str, Mapping[str, str]], draft: Mapping[str, Any]
) -> set[str]:
    """Cụm có src / dst IP trùng IP kẻ tấn công (src_ip của cụm tấn công thuộc rule web_scan) trong cùng kịch bản.

    Cần dữ liệu chuẩn hoá (data/normalized/<scenario>.jsonl.gz). Đây là rào chắn mức cụm mà D1.8 định nghĩa.
    """
    clusters = list(clusters)
    web_rules = set(draft["families"]["web_scan"]["selectors"]["rule_ids"])
    attackers = {
        (c["scenario"], c["key"]["src_ip"])
        for c in clusters
        if l1[c["cluster_id"]]["primary_label"] == "MALICIOUS"
        and c["key"]["rule_id"] in web_rules
        and c["key"]["src_ip"]
    }
    ips: dict[str, set[str]] = {}
    for scenario in {c["scenario"] for c in clusters}:
        with gzip.open(norm_dir / f"{scenario}.jsonl.gz", "rt", encoding="utf-8") as f:
            for line in f:
                a = json.loads(line)
                ips[a["doc_id"]] = {i for i in (a.get("src_ip"), a.get("dst_ip")) if i}
    out = set()
    for c in clusters:
        touched = {c["key"]["src_ip"]} | set().union(*(ips.get(d, set()) for d in c["doc_ids"]))
        if any((c["scenario"], i) in attackers for i in touched if i):
            out.add(c["cluster_id"])
    return out


def render(draft: Mapping[str, Any], base: dict[str, Any], variants: Mapping[str, dict[str, Any]]) -> str:
    lines = [
        "# Độ phủ family và suppression trên dev (A1.5, nháp)",
        "",
        f"Nguồn: `docs/families.yaml` ({draft['version']}), `clusters/dev.jsonl`, `labels/dev/l1.csv`. "
        f"Dev có {base['clusters']:,} cụm: {base['malicious']} tấn công, {base['benign']:,} benign.",
        "",
        "| Nhóm | Cụm | Tấn công | Benign |",
        "|---|---:|---:|---:|",
    ]
    for g, s in base["groups"].items():
        lines.append(f"| {g} | {s.get('clusters', 0):,} | {s.get('malicious', 0)} | {s.get('benign', 0):,} |")
    lines += ["", "| Kịch bản | Benign được phủ | Tỉ lệ |", "|---|---:|---:|"]
    lines.append(
        f"| Chỉ family | {base['family_only_benign']:,} | {100 * base['family_only_benign'] / base['benign']:.1f}% |"
    )
    lines.append(f"| Family + suppression đề xuất | {base['covered_benign']:,} | {base['covered_benign_pct']}% |")
    for name, v in variants.items():
        lines.append(f"| {name} | {v['covered_benign']:,} | {v['covered_benign_pct']}% |")
    lines += ["", f"Cụm tấn công do family phủ: {base['covered_malicious_by_family']} / {base['malicious']}."]
    if base["overlaps"]:
        lines += ["", "**Trùng nhóm:** " + "; ".join(base["overlaps"][:10])]
    return "\n".join(lines) + "\n"


# --- 2b.3: độ phủ theo đường xử lý (--by-path) ---------------------------------------------------------------
#
# Đọc cấu hình THẬT mà pipeline dùng (policies/*.yaml, templates/*.json đã duyệt, config/suppression.yaml), không đọc
# docs/families.yaml (nháp). Mỗi cụm đi đúng một đường, cùng thứ tự với harness --scope all (4.1):
# suppression (đóng thẳng) → thuộc family → ngoài family có template → ngoài family không template (NEEDS_EVIDENCE).

SUPPRESSION_CONFIG = Path("config/suppression.yaml")
AUTO_BENIGN = "AUTO_BENIGN_CANDIDATE"
PATH_SPLITS = ("dev", "val")  # test: không đọc (chống leakage)
PATH_LABELS = {"dev": Path("labels/dev/l1.csv"), "val": Path("labels/val/final.csv")}
PATHS = ("suppression", "family", "template", "needs_evidence")
PATH_NAMES = {
    "suppression": "Suppression (đóng thẳng, không qua pipeline)",
    "family": "Thuộc family có policy",
    "template": "Ngoài family, có template đã duyệt",
    "needs_evidence": "Ngoài family, không có template → NEEDS_EVIDENCE",
}
TOP_UNCOVERED = 20


def load_suppression_rules(path: Path = SUPPRESSION_CONFIG) -> list[dict[str, Any]]:
    """Danh sách suppression đã duyệt (D1.8). Cùng định dạng với `suppression_candidates`, nên dùng chung
    match_suppression. Kiểm chặt (khoá lạ, regex 86601 phải neo...) thuộc src/pretriage/suppression.py của 3.3."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    rules = data.get("rules")
    if not isinstance(rules, list) or not all(isinstance(r, Mapping) and r.get("id") and r.get("rule_ids")
                                              for r in rules):  # fmt: skip
        raise ValueError(f"{path}: 'rules' phải là danh sách mục có id, rule_ids")
    return rules


def coverage_by_path(
    clusters: Iterable[Mapping[str, Any]],
    policies: Mapping[str, Mapping[str, Any]],
    templates: Mapping[str, Mapping[str, Any]],
    suppression_rules: list[Mapping[str, Any]],
    labels: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Đếm cụm và alert theo 4 đường xử lý; `labels`: cluster_id → primary_label (tuỳ chọn, val chỉ có một mẫu).

    Suppression theo config/suppression.yaml. Nếu file cụm đã được 3.3 gom lại (có cụm mang `suppression`), cụm khớp
    config mà không được đánh dấu là bị rào chắn giữ lại: đi tiếp đường của nó và đếm vào `guard_blocked`. Cụm được đánh
    dấu mà không khớp config là file cụm cũ hơn config: báo lỗi, phải gom lại.
    """
    from src.agents.triage.policy import select_family
    from src.agents.triage.templates import select_template

    clusters = list(clusters)
    labels = labels or {}
    marked_file = any(c.get("suppression") for c in clusters)
    stale = [c["cluster_id"] for c in clusters
             if c.get("suppression") == AUTO_BENIGN and not any(match_suppression(c, r) for r in suppression_rules)]
    if stale:
        raise ValueError(f"{len(stale)} cụm mang {AUTO_BENIGN} nhưng không khớp config/suppression.yaml "
                         f"(vd {stale[0]}): file cụm cũ hơn config, gom lại bằng src.pretriage.cluster")  # fmt: skip

    paths: dict[str, Counter] = {p: Counter() for p in PATHS}
    detail: dict[str, Counter] = defaultdict(Counter)  # "family:web_scan", "template:generic", "suppression:<id>"
    uncovered: dict[str, Counter] = defaultdict(Counter)
    uncovered_sigs: dict[str, Counter] = defaultdict(Counter)
    guard_blocked = suppressed_in_family = 0

    for c in clusters:
        n = int(c.get("alert_count") or len(c.get("doc_ids") or []))
        rule = next((r for r in suppression_rules if match_suppression(c, r)), None)
        family = select_family(c, policies)
        if rule is not None and marked_file and c.get("suppression") != AUTO_BENIGN:
            guard_blocked += 1
            rule = None
        if rule is not None:
            path, sub = "suppression", f"suppression:{rule['id']}"
            suppressed_in_family += family is not None
        elif family is not None:
            path, sub = "family", f"family:{family['family']}"
        elif (tpl := select_template(c, templates)) is not None:
            path, sub = "template", f"template:{tpl['template_id']}"
        else:
            path, sub = "needs_evidence", None
        label = labels.get(c["cluster_id"])
        for counter in (paths[path], detail[sub] if sub else Counter()):
            counter["clusters"] += 1
            counter["alerts"] += n
            counter[label or "unlabelled"] += 1
        if path == "needs_evidence":
            rid = c["key"]["rule_id"]
            uncovered[rid]["clusters"] += 1
            uncovered[rid]["alerts"] += n
            uncovered[rid][label or "unlabelled"] += 1
            uncovered_sigs[rid].update(c.get("suricata_signatures") or [])

    top = sorted(uncovered.items(), key=lambda kv: (-kv[1]["clusters"], -kv[1]["alerts"], kv[0]))[:TOP_UNCOVERED]
    return {
        "clusters": len(clusters),
        "alerts": sum(p["alerts"] for p in paths.values()),
        "labelled": sum(c["cluster_id"] in labels for c in clusters),
        "paths": {p: dict(s) for p, s in paths.items()},
        "detail": {k: dict(v) for k, v in sorted(detail.items())},
        "uncovered_rules": len(uncovered),
        "top_uncovered": [(rid, dict(s), uncovered_sigs[rid].most_common(1)) for rid, s in top],
        "marked_file": marked_file,
        "guard_blocked": guard_blocked,
        "suppressed_in_family": suppressed_in_family,
        "policies": sorted(policies),
        "templates": sorted(templates),
    }


def _pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}%" if whole else "–"


def render_by_path(r: Mapping[str, Any], split: str, clusters_path: Path, labels_path: Path | None) -> str:
    has_labels = r["labelled"] > 0
    lab_head = " | Tấn công | Benign | Chưa nhãn" if has_labels else ""
    lab_sep = "|---:|---:|---:" if has_labels else ""

    def lab(s: Mapping[str, int]) -> str:
        if not has_labels:
            return ""
        other = s.get("clusters", 0) - s.get("MALICIOUS", 0) - s.get("BENIGN", 0) - s.get("unlabelled", 0)
        tail = f" (+{other} UNCERTAIN)" if other else ""
        return f" | {s.get('MALICIOUS', 0):,} | {s.get('BENIGN', 0):,}{tail} | {s.get('unlabelled', 0):,}"

    lines = [
        f"# Độ phủ theo đường xử lý trên {split} (2b.3)",
        "",
        f"Sinh bởi `python -m src.analysis.family_coverage --by-path --split {split}`. Nguồn: `{clusters_path}`, "
        f"`policies/*.yaml` ({', '.join(r['policies']) or 'không có'}), template đã duyệt trong `templates/` "
        f"({', '.join(r['templates']) or 'không có'}), `config/suppression.yaml`"
        + (f", nhãn `{labels_path.as_posix()}`" if has_labels else "") + ". Không đọc `docs/families.yaml` (nháp).",
        "",
        f"{split.capitalize()} có {r['clusters']:,} cụm, {r['alerts']:,} alert. Mỗi cụm đi đúng một đường, cùng thứ tự "
        "với harness `--scope all`: suppression → family → template → NEEDS_EVIDENCE.",
    ]
    if has_labels and r["labelled"] < r["clusters"]:
        lines += ["", f"> **Nhãn mẫu:** chỉ {r['labelled']:,}/{r['clusters']:,} cụm có nhãn; cột tấn công / benign "
                      "chỉ đếm cụm có nhãn."]  # fmt: skip
    if not r["marked_file"]:
        lines += ["", "> **Chưa áp rào chắn:** file cụm chưa được gom lại với suppression (task 3.3), nên đường "
                      "suppression ở đây là mọi cụm khớp `config/suppression.yaml`, tức mức trần."]  # fmt: skip
    lines += ["", "## Bốn đường xử lý", "", f"| Đường | Cụm | % cụm | Alert | % alert{lab_head} |",
              f"|---|---:|---:|---:|---:{lab_sep}|"]  # fmt: skip
    for p in PATHS:
        s = r["paths"][p]
        lines.append(f"| {PATH_NAMES[p]} | {s.get('clusters', 0):,} | {_pct(s.get('clusters', 0), r['clusters'])} | "
                     f"{s.get('alerts', 0):,} | {_pct(s.get('alerts', 0), r['alerts'])}{lab(s)} |")  # fmt: skip
    lines += ["", "Chi tiết:", "", f"| Nhóm | Cụm | Alert{lab_head} |", f"|---|---:|---:{lab_sep}|"]
    for k, s in r["detail"].items():
        lines.append(f"| `{k}` | {s['clusters']:,} | {s['alerts']:,}{lab(s)} |")
    notes = []
    if not r["templates"]:
        notes.append("Chưa có template nào `status: approved` (bản nháp không được nạp), nên đường template là 0.")
    if r["marked_file"]:
        notes.append(f"Rào chắn (3.3) giữ lại {r['guard_blocked']:,} cụm khớp config: các cụm này đi tiếp đường của mình.")
    if r["suppressed_in_family"]:
        notes.append(f"{r['suppressed_in_family']:,} cụm thuộc family nhưng bị suppression đóng thẳng (tính ở đường "
                     "suppression).")  # fmt: skip
    if notes:
        lines += [""] + [f"- {n}" for n in notes]
    lines += ["", f"## Top {TOP_UNCOVERED} rule chưa được phủ (đường NEEDS_EVIDENCE)", "",
              f"{r['uncovered_rules']} rule có cụm ở đường NEEDS_EVIDENCE; xếp theo số cụm.", "",
              f"| # | Rule | Cụm | Alert{lab_head} | Ghi chú |", f"|---:|---|---:|---:{lab_sep}|---|"]  # fmt: skip
    for i, (rid, s, sig) in enumerate(r["top_uncovered"], 1):
        note = ""
        if rid == SURICATA:
            note = "Suricata không dùng template generic (host là sensor)"
            if sig:
                note += f"; chữ ký hay gặp nhất: {sig[0][0]}"
        lines.append(f"| {i} | {rid} | {s['clusters']:,} | {s['alerts']:,}{lab(s)} | {note} |")
    return "\n".join(lines) + "\n"


def _read_labels(path: Path) -> dict[str, str]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        return {r["cluster_id"]: r["primary_label"] for r in csv.DictReader(f) if r.get("cluster_id")}


def main_by_path(a: argparse.Namespace) -> int:
    from src.agents.triage.policy import load_policies
    from src.agents.triage.templates import load_templates

    if a.split not in PATH_SPLITS:
        raise SystemExit(f"--split {a.split!r}: chỉ dev hoặc val (test không đọc, chống leakage)")
    clusters_path = a.clusters or Path(f"clusters/{a.split}.jsonl")
    if a.split != "test" and "test" in {clusters_path.stem, clusters_path.parent.name}:
        raise SystemExit(f"--clusters {clusters_path} là file của tập test")
    with clusters_path.open(encoding="utf-8") as f:
        clusters = [json.loads(line) for line in f if line.strip()]
    if bad := next((c.get("split") for c in clusters if c.get("split") != a.split), None):
        raise SystemExit(f"{clusters_path} có cụm thuộc tập {bad!r}, không phải {a.split!r}")
    labels_path = a.labels or PATH_LABELS[a.split]
    labels = _read_labels(labels_path) if labels_path.exists() else {}
    report = render_by_path(
        coverage_by_path(clusters, load_policies(), load_templates(), load_suppression_rules(a.suppression), labels),
        a.split, clusters_path, labels_path if labels else None,
    )  # fmt: skip
    print(report)
    out = a.out or Path(f"stats/coverage_paths_{a.split}.md")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report, encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--by-path", action="store_true",
                    help="2b.3: đếm cụm / alert theo 4 đường xử lý từ cấu hình thật, ghi stats/coverage_paths_<split>.md")
    ap.add_argument("--split", default="dev", help="--by-path: dev hoặc val")
    ap.add_argument("--labels", type=Path, help="--by-path: file nhãn (mặc định labels/dev/l1.csv hoặc labels/val/final.csv)")
    ap.add_argument("--suppression", type=Path, default=SUPPRESSION_CONFIG, help="--by-path: danh sách suppression")
    ap.add_argument("--draft", type=Path, default=DRAFT_PATH)
    ap.add_argument("--clusters", type=Path, help="mặc định clusters/<split>.jsonl")
    ap.add_argument("--l1", type=Path, default=Path("labels/dev/l1.csv"))
    ap.add_argument("--norm-dir", type=Path, help="thêm kịch bản có rào chắn IP kẻ tấn công (cần dữ liệu chuẩn hoá)")
    ap.add_argument("--out", type=Path, help="ghi báo cáo markdown")
    a = ap.parse_args(argv)
    if a.by_path:
        return main_by_path(a)
    a.clusters = a.clusters or Path("clusters/dev.jsonl")

    draft = load_draft(a.draft)
    if errs := validate_draft(draft):
        print("\n".join(f"LỖI: {e}" for e in errs))
        return 1
    with a.clusters.open(encoding="utf-8") as f:
        clusters = [json.loads(line) for line in f if line.strip()]
    with a.l1.open(encoding="utf-8", newline="") as f:
        l1 = {r["cluster_id"]: r for r in csv.DictReader(f)}
    base = coverage(draft, clusters, l1)
    variants = {"+ Dovecot 9701 (chờ nhóm quyết)": coverage(draft, clusters, l1, include_undecided=True)}
    if a.norm_dir:
        blocked = attacker_guard(a.norm_dir, clusters, l1, draft)
        variants["Có rào chắn IP kẻ tấn công"] = coverage(draft, clusters, l1, blocked=blocked)
        variants["Rào chắn + Dovecot 9701"] = coverage(draft, clusters, l1, blocked=blocked, include_undecided=True)
    report = render(draft, base, variants)
    print(report)
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(report, encoding="utf-8")
    return 1 if base["overlaps"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
