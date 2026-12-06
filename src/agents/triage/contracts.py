"""Nạp và kiểm các hợp đồng trong contracts/ (A1.1).

Một nguồn sự thật: JSON Schema draft 2020-12 trong `contracts/` (D10). Module này
- validate một instance theo schema (`validate`),
- kiểm các ràng buộc tham chiếu chéo mà JSON Schema không biểu diễn được
  (`check_policy`, `check_template`, `check_template_conflicts`),
- kiểm ràng buộc giữa nhiều bản ghi của một lần chạy (`check_citations` cho D7,
  `check_run_consistency` cho R17). DB (C1.1) cài cùng các quy tắc này; hàm ở đây
  chạy được trên file JSONL, không cần DB (Verifier A1.7, eval của B).

Không gọi LLM. Quyết định thiết kế: docs/contracts_decisions.md.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator, Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

CONTRACTS_DIR = Path(__file__).resolve().parents[3] / "contracts"

ContractName = Literal[
    "question_template",
    "evidence",
    "verdict",
    "family_policy",
    "run",
    "normalized_alert",
    "cluster",
    "tool_result",
    "routing_decision",
    "investigation_summary",
    # Context Registry (docs/context_registry.md)
    "context_item",
    "observation_evidence",
    "coverage_requirement",
    "context_snapshot",
    "context_dependency",
    "context_candidate",
]

_FILES: dict[str, str] = {
    "question_template": "question_template.json",
    "evidence": "evidence.json",
    "verdict": "verdict.json",
    "family_policy": "family_policy.schema.json",
    "run": "run.json",
    # Hợp đồng dữ liệu của B (Hạnh)
    "normalized_alert": "normalized_alert.json",
    "cluster": "cluster.json",
    # Hợp đồng tool (D1.3; giai đoạn demo 21/11 do Quân làm)
    "tool_result": "tool_result.json",
    # Hợp đồng của C (Quân), D9
    "routing_decision": "routing_decision.json",
    # D13: báo cáo điều tra chỉ đọc (Khoa); dựng tất định sau verdict + routing
    "investigation_summary": "investigation_summary.json",
    # Context Registry (Khoa): hợp đồng dữ liệu của lõi Registry; ràng buộc chéo ở src/context_registry/contract.py
    "context_item": "context_item.json",
    "observation_evidence": "observation_evidence.json",
    "coverage_requirement": "coverage_requirement.json",
    "context_snapshot": "context_snapshot.json",
    "context_dependency": "context_dependency.json",
    "context_candidate": "context_candidate.json",
}

# Thứ tự khớp template (D12, mở rộng theo MVP 6.4). generic xét riêng.
MATCH_LEVELS = ("suricata_signatures", "rule_ids", "rule_groups", "mitre_tactics")


@lru_cache(maxsize=1)
def _registry() -> Registry:
    resources = []
    for filename in _FILES.values():
        schema = json.loads((CONTRACTS_DIR / filename).read_text(encoding="utf-8"))
        resources.append((schema["$id"], Resource.from_contents(schema)))
        # $ref tương đối ("run.json#/...") được phân giải theo $id, không theo đường dẫn đĩa.
    return Registry().with_resources(resources)


@lru_cache(maxsize=len(_FILES))
def validator(name: ContractName) -> Draft202012Validator:
    schema = json.loads((CONTRACTS_DIR / _FILES[name]).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(
        schema,
        registry=_registry(),
        format_checker=Draft202012Validator.FORMAT_CHECKER,
    )


def validate(instance: Any, name: ContractName) -> list[str]:
    """Trả danh sách lỗi schema (rỗng = hợp lệ), kèm ràng buộc chéo mà JSON Schema không biểu diễn được. Không raise, để caller tự quyết."""
    errors = sorted(validator(name).iter_errors(instance), key=lambda e: list(e.absolute_path))
    messages = [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in errors]
    if name == "normalized_alert" and isinstance(instance, dict):
        messages += _dns_list_errors(instance)
    if name == "investigation_summary" and isinstance(instance, dict) and not messages:
        messages += _summary_internal_errors(instance)
    return messages


def _dns_list_errors(alert: dict[str, Any]) -> list[str]:
    """R44: `dns_queries` và `dns_rrtypes` (B1.3c) phải đi cặp: cùng null / cùng vắng, hoặc cùng là danh sách CÙNG độ dài. Lệch thì nơi dùng không
    ghép được từng tên với kiểu bản ghi của nó (review #189 của Dương)."""
    names, types = alert.get("dns_queries"), alert.get("dns_rrtypes")
    if names is None and types is None:
        return _dns_status_errors(alert)
    if not isinstance(names, list) or not isinstance(types, list):
        return ["dns_rrtypes: dns_queries và dns_rrtypes phải đi cặp: cùng null hoặc cùng là danh sách"]
    if len(names) != len(types):
        return [f"dns_rrtypes: dns_queries và dns_rrtypes phải đi cặp cùng độ dài ({len(names)} tên, {len(types)} kiểu)"]
    return _dns_status_errors(alert)


def _dns_status_errors(alert: dict[str, Any]) -> list[str]:
    """R48: chỉ `dns_queries_status: COMPLETE` đi cùng danh sách. Vắng trường (normalized cũ) thì không kiểm."""
    if "dns_queries_status" not in alert:
        return []
    names = alert.get("dns_queries")
    if (bool(names) if alert["dns_queries_status"] == "COMPLETE" else names is None):
        return []
    return ["dns_queries_status: COMPLETE đi cùng dns_queries không rỗng (R48); status khác thì dns_queries phải null"]


def _duplicates(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    dup: list[str] = []
    for item in items:
        if item in seen and item not in dup:
            dup.append(item)
        seen.add(item)
    return dup


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def check_template(template: dict[str, Any]) -> list[str]:
    """Ràng buộc chéo của một file template (schema phải pass trước)."""
    return [f"questions: id trùng {d}" for d in _duplicates(q["id"] for q in template["questions"])]


def check_template_conflicts(templates: Iterable[dict[str, Any]]) -> list[str]:
    """D12: hai template (chưa retired) khớp cùng một khóa ở cùng mức là lỗi lúc nạp."""
    errors: list[str] = []
    owners: dict[tuple[str, str], str] = {}
    generic: list[str] = []
    ids: list[str] = []
    for tpl in templates:
        if tpl.get("status") == "retired":
            continue
        ids.append(tpl["template_id"])
        applies = tpl["applies_to"]
        if applies.get("generic"):
            generic.append(tpl["template_id"])
            continue
        for level in MATCH_LEVELS:
            for key in applies.get(level, []):
                other = owners.setdefault((level, key), tpl["template_id"])
                if other != tpl["template_id"]:
                    errors.append(f"{level}={key!r}: khớp cả {other} và {tpl['template_id']}")
    errors += [f"template_id trùng: {d}" for d in _duplicates(ids)]
    if len(generic) > 1:
        errors.append(f"có {len(generic)} template generic: {generic}")
    return errors


def check_policy(policy: dict[str, Any]) -> list[str]:
    """Ràng buộc chéo của FamilyPolicy mà JSON Schema không kiểm được (schema phải pass trước)."""
    errors: list[str] = []
    slots: dict[str, dict[str, Any]] = policy["fact_slots"]
    selector_rules = set(policy["selectors"].get("rule_ids", []))
    if policy["selectors"].get("suricata_companion_signatures") and not policy["selectors"].get("suricata_signatures"):
        errors.append("selectors.suricata_companion_signatures: cần suricata_signatures (chữ ký đi kèm không tự chọn cụm, R24)")
    if policy["selectors"].get("suricata_signatures"):
        # Chữ ký Suricata chọn cụm của rule 86601 mà không liệt kê nó trong rule_ids (liệt kê sẽ kéo MỌI cụm Suricata
        # vào family, xem policy.select_family). Slot, câu hỏi và dòng `when.rule_id` vẫn được nêu rule này.
        selector_rules.add("86601")

    def check_rule_ids(where: str, rule_ids: Iterable[str] | None) -> None:
        if rule_ids and selector_rules:
            extra = sorted(set(rule_ids) - selector_rules)
            if extra:
                errors.append(f"{where}: rule_id {extra} không có trong selectors.rule_ids")

    for name, slot in slots.items():
        extra = sorted(set(slot.get("absence_values", [])) - set(slot["values"]))
        if extra:
            errors.append(f"fact_slots.{name}.absence_values: {extra} không có trong values (D2)")
        check_rule_ids(f"fact_slots.{name}", slot.get("rule_ids"))

    for name in policy["decisive_slots"]:
        if name not in slots:
            errors.append(f"decisive_slots: {name} không có trong fact_slots")

    asked: set[str] = set()
    errors += [f"questions: id trùng {d}" for d in _duplicates(q["id"] for q in policy["questions"])]
    for q in policy["questions"]:
        where = f"questions.{q['id']}"
        if q["slot"] not in slots:
            errors.append(f"{where}.slot: {q['slot']} không có trong fact_slots")
            continue
        asked.add(q["slot"])
        for status, value in (q.get("value_map") or {}).items():
            if value not in slots[q["slot"]]["values"]:
                errors.append(f"{where}.value_map.{status}: {value} không thuộc values của {q['slot']}")
        check_rule_ids(where, q.get("applies_to_rule_ids"))
        check_rule_ids(f"{where}.approved_for_rules", q.get("approved_for_rules"))
    stage1 = [q for q in policy["questions"] if q.get("stage", 1) == 1]
    stage1_slots = {q["slot"] for q in stage1}
    for q in policy["questions"]:
        where = f"questions.{q['id']}"
        ask_when = q.get("ask_when")
        if q.get("stage", 1) == 1:
            if ask_when:
                errors.append(f"{where}.ask_when: chỉ câu stage 2 mới có ask_when")
            continue
        if not ask_when:
            errors.append(f"{where}: câu stage 2 bắt buộc có ask_when (không thì không bao giờ được hỏi)")
            continue
        if q["required"]:
            errors.append(f"{where}.required: câu stage 2 phải required: false (không phải lúc nào cũng được hỏi)")
        if q["slot"] in stage1_slots:
            errors.append(f"{where}.slot: {q['slot']} đã do câu stage 1 điền; lượt 2 không được ghi đè slot của lượt 1")
        rules = set(q.get("applies_to_rule_ids") or selector_rules)  # selector theo nhóm rule thì không biết rule cụ thể: bỏ qua phạm vi
        own_scope = slots.get(q["slot"], {}).get("rule_ids")
        if own_scope:  # planner bỏ câu stage 2 nếu slot đầu ra của nó không áp cho rule: chỉ kiểm các rule mà câu thật sự được hỏi
            rules &= set(own_scope)
        for slot, values in ask_when.items():
            if slot not in stage1_slots:
                errors.append(f"{where}.ask_when.{slot}: phải là slot do câu stage 1 điền")
                continue
            if slot not in slots:  # đã báo ở vòng trên (slot chưa khai báo)
                continue
            bad = sorted(set(values) - set(slots[slot]["values"]) - {"UNRESOLVED"})
            if bad:
                errors.append(f"{where}.ask_when.{slot}: {bad} không thuộc values (UNRESOLVED được phép ở đây)")
            for rule in sorted(rules):
                fed = any(
                    s1["slot"] == slot and (not s1.get("applies_to_rule_ids") or rule in s1["applies_to_rule_ids"]) for s1 in stage1
                )
                in_scope = not slots[slot].get("rule_ids") or rule in slots[slot]["rule_ids"]
                if not (fed and in_scope):
                    errors.append(f"{where}.ask_when.{slot}: không có câu stage 1 điền slot này cho rule {rule}, mà câu stage 2 áp cho rule đó")
    for name in sorted(set(slots) - asked):
        errors.append(f"fact_slots.{name}: không có câu hỏi nào điền slot này")

    rows = policy["entailment"]
    otherwise_at = [i for i, row in enumerate(rows, start=1) if "otherwise" in row]
    if otherwise_at != [len(rows)]:
        errors.append(f"entailment: phải có đúng 1 dòng otherwise và là dòng cuối (đang ở dòng {otherwise_at})")
    for i, row in enumerate(rows, start=1):
        for key, cond in row.get("when", {}).items():
            if key == "rule_id":
                check_rule_ids(f"entailment[{i}].when", _as_list(cond))
            elif key not in slots:
                errors.append(f"entailment[{i}].when.{key}: không có trong fact_slots")
            else:
                bad = sorted(set(_as_list(cond)) - set(slots[key]["values"]))
                if bad:
                    errors.append(f"entailment[{i}].when.{key}: {bad} không thuộc values")
    errors += _check_closing_rows(rows, slots, selector_rules)
    return errors


def _row_rules(row: Mapping[str, Any]) -> set[str] | None:
    """Rule mà dòng bị giới hạn; None = mọi rule của family."""
    rule = row.get("when", {}).get("rule_id")
    return None if rule is None else set(_as_list(rule))


def _check_closing_rows(rows: list[dict[str, Any]], slots: Mapping[str, Any], selector_rules: set[str]) -> list[str]:
    """A2b: dòng gợi ý đóng phải tự đủ. (a) `requires_resolved` chỉ gồm slot có thật và áp cho mọi rule của dòng; (b) với mỗi
    dòng chặn (NEEDS_EVIDENCE) chung rule, đứng trước hay sau, `when` của dòng đóng phải ràng buộc ít nhất một slot của dòng chặn
    bằng giá trị KHÔNG giao với giá trị chặn. Không dựa vào thứ tự dòng, và UNRESOLVED không lọt vì `when` không khớp nó."""
    errors: list[str] = []
    seen_requirement_ids: set[str] = set()
    for i, row in enumerate(rows, start=1):
        for name in row.get("requires_resolved", ()):
            if name not in slots:
                errors.append(f"entailment[{i}].requires_resolved: {name} không có trong fact_slots")
                continue
            scope = slots[name].get("rule_ids")
            missing = sorted((_row_rules(row) or selector_rules) - set(scope)) if scope else []
            if missing:
                errors.append(f"entailment[{i}].requires_resolved: {name} không áp cho rule {missing}")
        errors += _check_coverage_requirements(i, row, slots, seen_requirement_ids)
        if not row.get("close_suggestion"):
            continue
        for j, blocker in enumerate(rows, start=1):
            if blocker.get("verdict") != "NEEDS_EVIDENCE":
                continue
            mine, theirs = _row_rules(row), _row_rules(blocker)
            if mine is not None and theirs is not None and not mine & theirs:
                continue
            excluded = any(
                key in row["when"] and not set(_as_list(row["when"][key])) & set(_as_list(cond))
                for key, cond in blocker["when"].items()
                if key != "rule_id"
            )
            if not excluded:
                errors.append(f"entailment[{i}]: dòng đóng không loại trừ giá trị chặn của entailment[{j}] ngay trong when (A2b)")
    return errors


def _check_coverage_requirements(i: int, row: dict[str, Any], slots: Mapping[str, Any], seen: set[str]) -> list[str]:
    """Context Registry M1: `coverage_requirements` chỉ ở dòng đóng, mỗi yêu cầu nói về một slot có trong `when` của dòng và có id duy nhất trong policy.
    Dòng TP không được mang yêu cầu coverage (coverage không chặn bằng chứng dương), và nguồn rỗng đã bị schema từ chối (minItems)."""
    errors: list[str] = []
    for requirement in row.get("coverage_requirements", ()):
        rid = requirement["id"]
        if row.get("verdict") == "TP" or not row.get("close_suggestion"):
            errors.append(f"entailment[{i}].coverage_requirements[{rid}]: chỉ dòng đóng mới có yêu cầu coverage (dòng TP không phụ thuộc coverage)")
        if rid in seen:
            errors.append(f"entailment[{i}].coverage_requirements[{rid}]: id trùng trong policy")
        seen.add(rid)
        slot = requirement["for_slot"]
        if slot not in slots:
            errors.append(f"entailment[{i}].coverage_requirements[{rid}].for_slot: {slot} không có trong fact_slots")
        elif slot not in row.get("when", {}):
            errors.append(f"entailment[{i}].coverage_requirements[{rid}].for_slot: {slot} không nằm trong when của dòng (yêu cầu phải nói về bằng chứng dòng đó dùng)")
        layers = set(requirement["layers"])
        if set(requirement["proves_any_of"]) != layers:
            errors.append(f"entailment[{i}].coverage_requirements[{rid}].proves_any_of: phải khai đúng các lớp trong layers {sorted(layers)}")
    return errors


# --- Ràng buộc giữa nhiều bản ghi (D7, R17) -----------------------------------

# Trường integer trong schema. JSON Schema coi 1.0 là integer, nhưng DB ép `::integer` thì
# từ chối, nên writer phải ghi số nguyên thật (R17.7).
_INT_FIELDS = {
    "verdict": ("policy_version", "matched_row", "latency_ms"),
    "evidence": ("host_alert_count_in_window",),
    "run": ("repeat_index",),
}


def cited_evidence(verdict: Mapping[str, Any]) -> Iterator[tuple[str, str]]:
    """(vị trí, evidence_id) của mọi trích dẫn trong verdict: evidence_refs, fact_slots[*].evidence, answers[*].evidence.

    Dùng chung cho check_citations (D7) và Citation Verifier (A1.7) để hai nơi đếm cùng một tập trích dẫn.
    """
    for i, ev in enumerate(verdict.get("evidence_refs") or []):
        yield f"evidence_refs[{i}]", ev
    for slot, fill in (verdict.get("fact_slots") or {}).items():
        for ev in fill.get("evidence") or []:
            yield f"fact_slots.{slot}", ev
    for i, ans in enumerate(verdict.get("answers") or []):
        for ev in ans.get("evidence") or []:
            yield f"answers[{i}]", ev


def check_citations(verdict: dict[str, Any], ledger: Iterable[dict[str, Any]]) -> list[str]:
    """D7 (phương án B) / R17.3: mọi trích dẫn phải nằm trong ledger cùng run_id VÀ cùng cluster_id.

    `ledger` có thể chứa entry của nhiều run: evidence_id chỉ duy nhất trong một run,
    nên tra theo (run_id, evidence_id).
    """
    index = {(e["run_id"], e["evidence_id"]): e for e in ledger}
    errors: list[str] = []
    for where, ev in cited_evidence(verdict):
        entry = index.get((verdict["run_id"], ev))
        if entry is None:
            errors.append(f"{verdict['cluster_id']} {where}: {ev} không có trong ledger của {verdict['run_id']}")
        elif entry["cluster_id"] != verdict["cluster_id"]:
            errors.append(
                f"{verdict['cluster_id']} {where}: {ev} thuộc cụm {entry['cluster_id']}, "
                "không được trích evidence của cụm khác (D7)"
            )
    return errors


def _scenario_split(cluster_id: str) -> str | None:
    """cl-<scenario>-<n> -> split, theo bảng chia tập của ingest (B1.3)."""
    from src.ingest.normalize import SPLIT_OF

    parts = cluster_id.split("-")
    return SPLIT_OF.get(parts[1]) if len(parts) >= 3 else None


def _float_ints(kind: str, record: dict[str, Any], label: str) -> list[str]:
    errors = [
        f"{label}.{f}: {record[f]!r} phải ghi dạng số nguyên (R17.7)"
        for f in _INT_FIELDS[kind]
        if isinstance(record.get(f), float)
    ]
    if kind == "run":
        for key in ("policy_versions", "template_versions"):
            errors += [
                f"{label}.{key}.{name}: {v!r} phải ghi dạng số nguyên (R17.7)"
                for name, v in (record.get(key) or {}).items()
                if isinstance(v, float)
            ]
    return errors


def check_run_consistency(
    run: dict[str, Any],
    verdicts: Iterable[dict[str, Any]],
    ledger: Iterable[dict[str, Any]],
    *,
    policies: Mapping[tuple[str, int], dict[str, Any]] | None = None,
    clusters: Mapping[str, dict[str, Any]] | None = None,
) -> list[str]:
    """R17: ràng buộc giữa Run, các Verdict và ledger của một lần chạy (từng bản ghi phải pass schema trước).

    - R17.1: cụm cùng `split` với run (suy từ scenario trong cluster_id, hoặc trường `split`
      trong `clusters`); có `clusters` thì cùng `cluster_config_version`.
    - R17.2: verdict family dùng đúng `run.policy_versions[family]`; có `policies`
      ({(family, version): policy}) thì `matched_row` ≤ số dòng entailment.
    - R17.3: trích dẫn theo D7 (`check_citations`).
    - R17.4: mỗi cụm tối đa một verdict trong một run.
    - R17.5: owner của question_id (template_id hoặc family) có trong version của run.
    - R17.7: trường integer không được ghi dạng 1.0.
    """
    verdicts = list(verdicts)
    ledger = list(ledger)
    run_id = run["run_id"]
    errors = _float_ints("run", run, "run")
    owners = set(run.get("template_versions") or {}) | set(run.get("policy_versions") or {})

    def check_cluster(label: str, cluster_id: str) -> None:
        info = (clusters or {}).get(cluster_id)
        if clusters is not None and info is None:
            errors.append(f"{label}: cụm {cluster_id} không có trong danh sách cluster")
            return
        split = (info or {}).get("split") or _scenario_split(cluster_id)
        if split is None:
            errors.append(f"{label}: không xác định được split của {cluster_id}")
        elif split != run["split"]:
            errors.append(f"{label}: cụm {cluster_id} thuộc tập {split}, run thuộc tập {run['split']} (R17.1)")
        version = (info or {}).get("cluster_config_version")
        if version is not None and version != run["cluster_config_version"]:
            errors.append(
                f"{label}: cluster_config_version {version} khác run ({run['cluster_config_version']}) (R17.1)"
            )

    def check_owner(label: str, question_id: str) -> None:
        owner = question_id.split("#", 1)[0]
        if owner not in owners:
            errors.append(f"{label}: {question_id} không thuộc template / policy nào của run (R17.5)")

    for e in ledger:
        label = f"evidence {e['evidence_id']}"
        if e["run_id"] != run_id:
            errors.append(f"{label}: thuộc {e['run_id']}, không phải {run_id}")
            continue
        check_cluster(label, e["cluster_id"])
        check_owner(label, e["question_id"])
        errors += _float_ints("evidence", e, label)
    errors += [f"evidence_id trùng trong run: {d}" for d in _duplicates(e["evidence_id"] for e in ledger)]

    for v in verdicts:
        label = f"verdict {v['cluster_id']}"
        if v["run_id"] != run_id:
            errors.append(f"{label}: thuộc {v['run_id']}, không phải {run_id}")
            continue
        check_cluster(label, v["cluster_id"])
        errors += _float_ints("verdict", v, label)
        for i, ans in enumerate(v.get("answers") or []):
            check_owner(f"{label} answers[{i}]", ans["question_id"])
        if v["path"] == "family":
            used = (run.get("policy_versions") or {}).get(v["family"])
            if used != v["policy_version"]:
                errors.append(
                    f"{label}: {v['family']}@{v['policy_version']} nhưng run dùng {v['family']}@{used} (R17.2)"
                )
            elif policies is not None:
                policy = policies.get((v["family"], v["policy_version"]))
                if policy is None:
                    errors.append(f"{label}: không có policy {v['family']}@{v['policy_version']} (R17.2)")
                elif v["matched_row"] > len(policy["entailment"]):
                    errors.append(
                        f"{label}: matched_row {v['matched_row']} > {len(policy['entailment'])} dòng entailment (R17.2)"
                    )
        errors += check_citations(v, ledger)
    errors += [
        f"cụm {d}: có nhiều hơn một verdict trong run (R17.4)"
        for d in _duplicates(v["cluster_id"] for v in verdicts if v["run_id"] == run_id)
    ]
    return errors


# --- InvestigationSummary (D13) ---------------------------------------------

_CLOSING_WORDS = re.compile(r"\b(đóng|close|closed|dismiss|bỏ qua)\b", re.IGNORECASE)
_MIN_UNTRUSTED_LEAK_LEN = 4
LOOKUP_TOOLS = frozenset({"asset_lookup", "ti_lookup"})  # tra bảng tĩnh: NONE nghĩa là "không có trong bảng"
_FAILED_STATUS = ("ERROR", "TIMEOUT", "SKIPPED_BUDGET")


def none_complete(entry: Mapping[str, Any]) -> bool:
    """D2: NONE của truy vấn log chỉ là "vắng mặt" khi host có alert trong cửa sổ; tra bảng tĩnh thì luôn đầy đủ."""
    if entry["tool"] in LOOKUP_TOOLS:
        return True
    count = entry.get("host_alert_count_in_window")
    return count is not None and count > 0

_VERDICT_COPY_FIELDS = ("label", "priority", "path", "family", "policy_version", "matched_row", "downgraded_from", "close_suggestion_allowed", "verifier")


def _summary_claims(summary: Mapping[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    for group, claims in summary["evidence_assessment"].items():
        for claim in claims:
            yield f"evidence_assessment.{group}", claim


def _summary_texts(summary: Mapping[str, Any]) -> Iterator[str]:
    yield summary["conclusion"]["text"]
    for st in summary["what_happened"]:
        yield st["text"]
    for _, claim in _summary_claims(summary):
        yield claim["text"]
    for item in summary["unresolved"]:
        yield item["text"]
        yield item["why_it_matters"]
    for item in summary["timeline"]["items"]:
        yield item["label"]
    for check in summary["next_checks"]:
        yield check["text"]
        yield check["data_needed"]
    # Cố ý KHÔNG yield coverage.questions[].question_text: chuỗi này chỉ lấy từ policy / template đã duyệt (không từ ledger), và có thể
    # trùng ngẫu nhiên một giá trị untrusted (policy web_scan liệt kê sẵn đường dò như /sdk, /HNAP1 mà kẻ quét cũng dò). Builder
    # đảm bảo nguồn bằng test, không bằng đối chiếu chuỗi (S1.5 trên dev: 9 cụm web_scan báo lỗi giả khi kiểm cả trường này).


def _summary_internal_errors(summary: dict[str, Any]) -> list[str]:
    """Ràng buộc chéo trong một summary, không cần verdict / ledger (JSON Schema không biểu diễn được)."""
    errors: list[str] = []
    snap = summary["verdict_snapshot"]
    warnings = set(summary["warnings"])
    is_ne = snap["label"] == "NEEDS_EVIDENCE"

    want = "CANNOT_CONCLUDE" if is_ne else "SYSTEM_VERDICT"
    if summary["conclusion"]["status"] != want:
        errors.append(f"conclusion.status: label {snap['label']} phải là {want}")

    ids = [st["statement_id"] for st in summary["what_happened"]]
    ids += [c["statement_id"] for _, c in _summary_claims(summary)]
    ids += [u["statement_id"] for u in summary["unresolved"]]
    errors += [f"statement_id trùng: {i}" for i in _duplicates(ids)]

    for st in summary["what_happened"]:
        if not st["refs"]["doc_ids"] and not st["refs"]["evidence_ids"]:
            errors.append(f"what_happened {st['statement_id']}: thiếu ref (doc_ids hoặc evidence_ids)")

    tl = summary["timeline"]
    if tl["total"] < len(tl["items"]):
        errors.append("timeline.total nhỏ hơn số mục")
    if (tl["total"] > len(tl["items"])) != ("TIMELINE_TRUNCATED" in warnings):
        errors.append("timeline bị cắt (total > số mục) khi và chỉ khi warnings có TIMELINE_TRUNCATED")

    if snap["downgraded_from"] is not None and snap["label"] != "NEEDS_EVIDENCE":
        errors.append("verdict_snapshot.downgraded_from chỉ có khi label là NEEDS_EVIDENCE")

    ea, totals = summary["evidence_assessment"], summary["totals"]
    sizes = {
        "supports_attack": len(ea["supports_attack"]), "against_attack": len(ea["against_attack"]), "neutral": len(ea["neutral"]),
        "unresolved": len(summary["unresolved"]), "coverage_questions": len(summary["coverage"]["questions"]),
    }  # fmt: skip
    errors += [f"totals.{name} nhỏ hơn số mục ({totals[name]} < {n})" for name, n in sizes.items() if totals[name] < n]
    if any(totals[name] > n for name, n in sizes.items()) != ("CLAIMS_TRUNCATED" in warnings):
        errors.append("danh sách bị cắt (total > số mục) khi và chỉ khi warnings có CLAIMS_TRUNCATED")

    interpretations = [c for _, c in _summary_claims(summary) if c["claim_type"] == "INTERPRETATION"]
    prov = summary["provenance"]
    if prov["playbook_reviewed_by"] is None:
        if "PLAYBOOK_UNREVIEWED" not in warnings and prov["playbook_id"] is not None:
            errors.append("playbook chưa review: warnings phải có PLAYBOOK_UNREVIEWED")
        if interpretations:
            errors.append("playbook chưa review: không được có claim INTERPRETATION (supports / against_attack)")
    pid, polid = prov["playbook_id"], prov["policy_id"]
    if pid is not None and polid is not None and pid not in (polid, "generic"):
        if "PLAYBOOK_MISMATCH" not in warnings:
            errors.append("playbook_id khác policy_id: warnings phải có PLAYBOOK_MISMATCH")
        if interpretations:
            errors.append("playbook của family khác: không được có claim INTERPRETATION")
    if snap["path"] == "out_of_family" and (prov["policy_id"] is not None or prov["policy_version_used"] is not None):
        # Verdict ngoài family có policy_version = null và không mang template_id: builder không đọc template, nên policy_id và
        # policy_version_used phải null. Nếu không, POLICY_VERSION_MISMATCH bật với mọi cụm ngoài family (review #221 / #222).
        errors.append("đường ngoài family: provenance.policy_id và policy_version_used phải là null (builder không đọc template)")
    if prov["policy_version_used"] != snap["policy_version"]:
        if "POLICY_VERSION_MISMATCH" not in warnings:
            errors.append("policy_version_used khác verdict_snapshot.policy_version: warnings phải có POLICY_VERSION_MISMATCH")
        if interpretations:
            errors.append("lệch phiên bản policy: không được có claim INTERPRETATION")

    for where, claim in _summary_claims(summary):
        if claim["claim_type"] == "INTERPRETATION":
            want_id = f"{prov['playbook_id']}.{claim['slot']}.{claim['slot_value']}"
            if claim["mapping_id"] != want_id:
                errors.append(f"{where} {claim['statement_id']}: mapping_id phải là <playbook_id>.<slot>.<slot_value> = {want_id}")

    if snap["verifier"] != "pass":
        for where, claim in _summary_claims(summary):
            if claim["attestation"] == "VERDICT_REFERENCED_PASS":
                errors.append(f"{where} {claim['statement_id']}: VERDICT_REFERENCED_PASS đòi verifier = pass")

    if is_ne:
        if snap["close_suggestion_allowed"]:
            errors.append("NEEDS_EVIDENCE không được có close_suggestion_allowed = true")
        for check in summary["next_checks"]:
            for field in ("text", "data_needed"):
                if _CLOSING_WORDS.search(check[field]):
                    errors.append(f"next_checks {check['check_id']}.{field}: NEEDS_EVIDENCE không được gợi ý đóng cụm")
    return errors


def _summary_ref_errors(
    summary: dict[str, Any],
    verdict: Mapping[str, Any] | None,
    ledger: list[dict[str, Any]] | None,
    cluster: Mapping[str, Any] | None,
    routing: Mapping[str, Any] | None,
) -> list[str]:
    errors: list[str] = []
    cid, rid = summary["cluster_id"], summary["run_id"]
    index = {e["evidence_id"]: e for e in (ledger or []) if e["run_id"] == rid and e["cluster_id"] == cid}
    if ledger is not None:
        stray = [e["evidence_id"] for e in ledger if (e["run_id"], e["cluster_id"]) != (rid, cid)]
        if stray:
            errors.append(f"ledger chứa evidence ngoài run / cụm của summary (trộn snapshot): {sorted(stray)}")

    if cluster is not None:
        if cluster["cluster_id"] != cid:
            errors.append(f"cluster {cluster['cluster_id']} khác summary.cluster_id {cid}")
        known_docs = set(cluster["doc_ids"]) | {e["source"]["doc_id"] for e in index.values() if e.get("source")}
    else:
        known_docs = None

    def doc_ok(where: str, doc_id: str) -> None:
        if known_docs is not None and doc_id not in known_docs:
            errors.append(f"{where}: doc_id {doc_id} không thuộc cụm cũng không là source của evidence trong run")

    def ev_ok(where: str, ev: str) -> dict[str, Any] | None:
        if ledger is None:
            return None
        entry = index.get(ev)
        if entry is None:
            errors.append(f"{where}: {ev} không có trong ledger của {rid} / {cid}")
        return entry

    for st in summary["what_happened"]:
        for d in st["refs"]["doc_ids"]:
            doc_ok(f"what_happened {st['statement_id']}", d)
        for ev in st["refs"]["evidence_ids"]:
            ev_ok(f"what_happened {st['statement_id']}", ev)
    for item in summary["timeline"]["items"]:
        doc_ok("timeline", item["doc_id"])
        if item["evidence_id"]:
            entry = ev_ok("timeline", item["evidence_id"])
            if entry and entry.get("source") and entry["source"]["doc_id"] != item["doc_id"]:
                errors.append(f"timeline {item['evidence_id']}: doc_id không khớp source của evidence")

    cited = {ev for _, ev in cited_evidence(verdict)} if verdict is not None else None
    expect = {"OBSERVATION": ("FOUND",), "ABSENCE_IN_SCOPE": ("NONE",), "INTERPRETATION": ("FOUND", "NONE")}
    for where, claim in _summary_claims(summary):
        label = f"{where} {claim['statement_id']}"
        for ev in claim["evidence_ids"]:
            entry = ev_ok(label, ev)
            if entry and entry["status"] not in expect[claim["claim_type"]]:
                errors.append(f"{label}: {claim['claim_type']} đòi evidence {'/'.join(expect[claim['claim_type']])}, {ev} là {entry['status']}")
            if entry and claim["claim_type"] == "ABSENCE_IN_SCOPE" and not none_complete(entry):
                errors.append(f"{label}: ABSENCE_IN_SCOPE đòi truy vấn đầy đủ (tra bảng tĩnh hoặc host có alert trong cửa sổ); {ev} chưa đủ")
            if cited is not None and claim["attestation"] == "VERDICT_REFERENCED_PASS" and ev not in cited:
                errors.append(f"{label}: {ev} không được verdict trích dẫn nên không thể VERDICT_REFERENCED_PASS")
        for src in claim["sources"]:
            if src["evidence_id"] not in claim["evidence_ids"]:
                errors.append(f"{label}: source {src['evidence_id']} không nằm trong evidence_ids")
            entry = ev_ok(label, src["evidence_id"])
            if entry is not None and entry.get("source") != {k: src[k] for k in ("index", "doc_id", "field")}:
                errors.append(f"{label}: source của {src['evidence_id']} không khớp ledger")
            doc_ok(label, src["doc_id"])
    for item in summary["unresolved"]:
        for ev in item["evidence_ids"]:
            entry = ev_ok(f"unresolved {item['statement_id']}", ev)
            if entry and item["reason"] in ("ERROR", "TIMEOUT", "SKIPPED_BUDGET") and entry["status"] != item["reason"]:
                errors.append(f"unresolved {item['statement_id']}: reason {item['reason']} nhưng {ev} là {entry['status']}")

    # Evidence lỗi / hết giờ / bị bỏ phải hiện ở "chưa thể xác định" và coverage (không được lặng lẽ biến mất).
    if ledger is not None and "CLAIMS_TRUNCATED" not in summary["warnings"]:
        statuses: dict[str, set[str]] = {}
        for e in index.values():
            statuses.setdefault(e["question_id"], set()).add(e["status"])
        listed = {u["question_id"] for u in summary["unresolved"]}
        rows = {q["question_id"]: q for q in summary["coverage"]["questions"]}
        for qid, seen in sorted(statuses.items()):
            if seen & set(_FAILED_STATUS) and qid not in listed:
                errors.append(f"unresolved: thiếu mục cho {qid} dù ledger có {sorted(seen & set(_FAILED_STATUS))}")
            row = rows.get(qid)
            if row is None:
                errors.append(f"coverage: thiếu dòng cho {qid} (có trong ledger)")
            elif row["status"] not in seen:
                errors.append(f"coverage {qid}: status {row['status']} không khớp ledger {sorted(seen)}")

    # Không chép giá trị untrusted từ ledger vào bất kỳ text nào (injection / lộ dữ liệu).
    texts = list(_summary_texts(summary))
    for entry in index.values():
        value = entry.get("value")
        if entry.get("untrusted") and isinstance(value, str) and len(value) >= _MIN_UNTRUSTED_LEAK_LEN:
            if any(value in t for t in texts):
                errors.append(f"text chứa giá trị untrusted của {entry['evidence_id']}")

    snap = summary["verdict_snapshot"]
    if verdict is not None:
        if (verdict["run_id"], verdict["cluster_id"]) != (rid, cid):
            errors.append("verdict thuộc run / cụm khác summary")
        for f in _VERDICT_COPY_FIELDS:
            if snap[f] != verdict.get(f):
                errors.append(f"verdict_snapshot.{f} không khớp verdict ({snap[f]!r} != {verdict.get(f)!r})")
        ne = verdict.get("ne_reason")
        want = None if ne is None else {
            "code": ne["code"], "slots": ne.get("slots", []), "attention": ne.get("attention"), "retriage_after": ne.get("retriage_after")}
        if snap["ne_reason"] != want:
            errors.append("verdict_snapshot.ne_reason không khớp verdict")
    if routing is not None:
        if (routing["run_id"], routing["cluster_id"]) != (rid, cid):
            errors.append("routing thuộc run / cụm khác summary (trộn snapshot)")
        for f in ("route", "rule_applied"):
            if snap[f] != routing[f]:
                errors.append(f"verdict_snapshot.{f} không khớp routing")
    return errors


def check_summary(
    summary: dict[str, Any],
    *,
    verdict: Mapping[str, Any] | None = None,
    ledger: Iterable[dict[str, Any]] | None = None,
    cluster: Mapping[str, Any] | None = None,
    routing: Mapping[str, Any] | None = None,
) -> list[str]:
    """D13: schema + ràng buộc chéo của InvestigationSummary; truyền verdict / ledger / cluster / routing của cùng run để đối chiếu ref.

    Không truyền ledger thì bỏ qua kiểm ref tới ledger (snapshot thiếu ledger vẫn là summary hợp lệ, có SNAPSHOT_INCOMPLETE).
    Không raise.
    """
    errors = validate(summary, "investigation_summary")
    if errors:
        return errors
    return _summary_ref_errors(summary, verdict, None if ledger is None else list(ledger), cluster, routing)
