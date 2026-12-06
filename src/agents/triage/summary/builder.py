"""Investigation Summary Builder (D13, S2): hàm thuần dựng báo cáo điều tra từ kết quả triage đã có.

Chỉ đọc, tất định, không gọi LLM, không I/O, không ghi DB. Pipeline triage KHÔNG import module này
(có test kiểm); summary không thể đổi verdict / route / attention / close_suggestion_allowed vì
`verdict_snapshot` chỉ là bản sao.

Đầu vào phải thuộc ĐÚNG MỘT run (lấy từ `latest_for(cluster_id)` + `get_ledger(run_id)`): trộn run là lỗi
(`ValueError`), không âm thầm lọc. Ledger = None nghĩa là snapshot thiếu ledger: summary vẫn hợp lệ,
có `SNAPSHOT_INCOMPLETE`, mục thiếu thành `unresolved`, không dựng dữ kiện.

Văn bản chỉ sinh từ mẫu cố định + enum / số / ID; không bao giờ chép giá trị của trường untrusted. Trước khi trả,
`check_summary` chạy trên chính kết quả: vi phạm hợp đồng thì raise `SummaryContractError`, không phục vụ báo cáo sai.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from src.agents.triage.contracts import check_summary, cited_evidence, none_complete

BUILDER_VERSION = "summary-builder-3"
SCHEMA_VERSION = "1"

ALERT_INDEX_PREFIX = "alerts-"
MAX_TIMELINE = 200
MAX_RETRIEVED_IN_TIMELINE = 100
MAX_CLAIMS = 50
MAX_CLAIM_EVIDENCE = 20  # = maxItems của claim.evidence_ids
MAX_UNRESOLVED = 50
MAX_COVERAGE = 40
MAX_NEXT_CHECKS = 3
MAX_REFS = 50
MAX_TEXT = 400
MAX_RULE_DESC = 100  # mô tả rule Wazuh; cùng câu còn mức rule, khoảng thời gian, tối đa 3 chữ ký

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9._:/@ ()+,'-]{1,120}$")
# Chỉ hiện giá trị của trường mô tả luật (không phải thực thể): IP, host, user, url... không hiện vì cần pseudonymize / có thể do kẻ tấn công kiểm soát.
SHOWN_FIELDS = frozenset({"rule.id", "rule.level", "suricata_signature"})
MAX_SHOWN_VALUES = 5
_MARGIN = re.compile(r"^(\d+)([smhd])$")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_DNS_KEYS = ("COMPLETE", "EMPTY", "ABSENT", "MALFORMED", "TRUNCATED")
# ABSENT chỉ nghĩa alert không có dns.query (bình thường với alert SSH / web); EMPTY là list rỗng. Chỉ MALFORMED / TRUNCATED là
# dữ liệu có nhưng không dùng được. Cả hai vẫn được đếm trong coverage; không bao giờ diễn giải là "không hỏi gì thêm" (R48).
_DNS_GAP = ("MALFORMED", "TRUNCATED")
_NE_CONCLUSION = "Chưa thể kết luận bằng dữ liệu hiện có. Không tự động đóng."
_NE_REASON_TEXT = {  # theo mô tả `ne_reason.code` trong contracts/verdict.json
    "BLOCKING_EVIDENCE": "Lý do: có bằng chứng chặn việc kết luận (slot đã có giá trị cần xem thêm).",
    "MISSING_EVIDENCE": "Lý do: thiếu dữ liệu để phân giải slot cần cho kết luận.",
    "NO_CLOSING_ROW": "Lý do: policy không có dòng cho phép đóng loại cụm này.",
    "BUDGET_EXHAUSTED": "Lý do: hết ngân sách điều tra.",
    "VERIFIER_FAIL": "Lý do: Verifier hạ verdict vì thiếu trích dẫn hợp lệ.",
    "NO_TEMPLATE": "Lý do: không có policy hay template cho cụm này.",
    "OUT_OF_SCOPE": "Lý do: cụm ngoài family, bộ phân loại không kết luận.",
}
_STATUS_ORDER = ("ERROR", "TIMEOUT", "SKIPPED_BUDGET", "FOUND", "NONE")  # trạng thái hiển thị của một câu hỏi: lỗi trước


class SummaryContractError(ValueError):
    """Summary dựng ra vi phạm hợp đồng (bug của builder hoặc đầu vào sai); không phục vụ báo cáo đó."""


def _clean(value: Any, limit: int = 120) -> str:
    text = _CONTROL.sub("?", str(value)).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _text(value: str) -> str:
    text = _CONTROL.sub("?", value)
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 1] + "…"


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt.microsecond == 0 else dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _ts(value: Any) -> str | None:
    dt = _parse_ts(value)
    return None if dt is None else _fmt(dt)


def _window(params: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """Cửa sổ truy vấn khi params khai báo tường minh from / to (+ margin); các dạng khác thì không suy ra."""
    start, end = _parse_ts(params.get("from")), _parse_ts(params.get("to"))
    if start is None or end is None:
        return None, None
    m = _MARGIN.match(str(params.get("margin", "")))
    if m:
        margin = timedelta(seconds=int(m.group(1)) * _UNIT[m.group(2)])
        start, end = start - margin, end + margin
    return _fmt(start), _fmt(end)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


_none_complete = none_complete  # D2: định nghĩa dùng chung với check_summary (contracts.py)


def _failure_reason(entry: Mapping[str, Any]) -> str | None:
    status = entry["status"]
    if status == "ERROR":
        return "TRUNCATED" if entry.get("error_code") == "TOO_MANY_RESULTS" else "ERROR"
    if status in ("TIMEOUT", "SKIPPED_BUDGET"):
        return status
    if status == "NONE" and not _none_complete(entry):
        return "DATA_NOT_AVAILABLE"
    return None


def _truncated(entry: Mapping[str, Any]) -> bool | None:
    """Kết quả bị cắt? FOUND / NONE: không; lỗi TOO_MANY_RESULTS: có; lỗi khác / hết giờ / bỏ: chưa biết (None)."""
    if entry["status"] in ("FOUND", "NONE"):
        return False
    return True if entry.get("error_code") == "TOO_MANY_RESULTS" else None


def _question_info(source: Mapping[str, Any] | None, rule_id: str | None = None) -> dict[str, dict[str, Any]]:
    """question_id đầy đủ -> {slot, tool, required, text}, từ policy (family) hoặc template."""
    if source is None:
        return {}
    prefix = source.get("family") or source.get("template_id") or ""
    info = {}
    for q in source.get("questions") or []:
        applies = q.get("applies_to_rule_ids")
        if applies and rule_id is not None and str(rule_id) not in {str(r) for r in applies}:
            continue  # câu hỏi không áp dụng cho rule của cụm: không liệt kê là "chưa chạy"
        qid = q["id"] if "#" in q["id"] else f"{prefix}#{q['id']}"
        text = " ".join(str(q.get("text") or "").split())  # policy đã duyệt, nhưng vẫn gộp khoảng trắng / cắt như mọi chuỗi vào text
        info[qid] = {"slot": q.get("slot"), "tool": q.get("tool"), "required": bool(q.get("required", False)), "text": _clean(text, MAX_TEXT) if text else None}
    return info


def _source_of(entry: Mapping[str, Any]) -> dict[str, str] | None:
    src = entry.get("source")
    return None if not src else {"index": src["index"], "doc_id": src["doc_id"], "field": src["field"]}


def _link_of(entry: Mapping[str, Any]) -> str:
    params = entry.get("params") or {}
    if "src_ip" in params:
        return "WEAK_SAME_IP_WINDOW"
    if "host" in params:
        return "WEAK_SAME_HOST_WINDOW"
    return "NOT_ASSESSED"


def _shown_values(group: Sequence[Mapping[str, Any]]) -> list[str] | None:
    """Giá trị được phép hiện: trường mô tả luật, không untrusted, ngắn, ký tự an toàn, tối đa MAX_SHOWN_VALUES giá trị khác nhau."""
    if group[0]["source"]["field"] not in SHOWN_FIELDS or any(e.get("untrusted") for e in group):
        return None
    values = {str(e["value"]) for e in group if e.get("value") is not None}
    if not values or len(values) > MAX_SHOWN_VALUES or not all(_SAFE_VALUE.match(v) for v in values):
        return None
    return sorted(values)


def _observation_text(entry: Mapping[str, Any]) -> str:
    src = entry["source"]
    where = f"{_clean(entry['tool'])}/{_clean(entry['query_template'])}"
    values = _shown_values([entry])
    if values:
        return _text(f"Truy vấn {where} trả {_clean(src['field'])} = {values[0]} (alert {_clean(src['doc_id'])}).")
    return _text(
        f"Truy vấn {where} trả bản ghi từ alert {_clean(src['doc_id'])} (trường {_clean(src['field'])}); "
        "giá trị không hiển thị ở đây, xem raw alert."
    )


def _observation_group_text(group: Sequence[Mapping[str, Any]], shown: int) -> str:
    """Một câu hỏi, nhiều bản ghi FOUND: nêu số bản ghi và số alert; không chép giá trị."""
    if len(group) == 1:
        return _observation_text(group[0])
    first = group[0]
    docs = {e["source"]["doc_id"] for e in group}
    where = f"{_clean(first['tool'])}/{_clean(first['query_template'])}"
    values = _shown_values(group)
    field = _clean(first["source"]["field"])
    if values:
        text = f"Truy vấn {where} trả {len(group)} bản ghi (trường {field} = {'; '.join(values)}) từ {len(docs)} alert."
    else:
        text = f"Truy vấn {where} trả {len(group)} bản ghi (trường {field}) từ {len(docs)} alert; giá trị không hiển thị ở đây, xem raw alert."
    return _text(text + (f" Hiển thị {shown}/{len(group)} evidence." if shown < len(group) else ""))


def _absence_text(entry: Mapping[str, Any]) -> str:
    start, end = _window(entry.get("params") or {})
    span = f" trong cửa sổ {start} đến {end}" if start else ""
    return _text(f"Không quan sát thấy bản ghi nào từ truy vấn {_clean(entry['tool'])}/{_clean(entry['query_template'])}{span}.")


def _unresolved_text(reason: str, qid: str | None, slot: str | None, entry: Mapping[str, Any] | None, run_id: str) -> tuple[str, str]:
    q = _clean(qid) if qid else "(không rõ)"
    where = f"{_clean(entry['tool'])}/{_clean(entry['query_template'])}" if entry else "?"
    texts = {
        "ERROR": f"Câu hỏi {q}: truy vấn {where} lỗi ({_clean(entry.get('error_code') or 'OTHER') if entry else '?'}).",
        "TIMEOUT": f"Câu hỏi {q}: truy vấn {where} hết thời gian chờ.",
        "SKIPPED_BUDGET": f"Câu hỏi {q} bị bỏ vì hết ngân sách điều tra.",
        "TRUNCATED": f"Câu hỏi {q}: kết quả truy vấn {where} bị cắt (TOO_MANY_RESULTS).",
        "DATA_NOT_AVAILABLE": (
            f"Câu hỏi {q}: truy vấn {where} không có bản ghi và host không có dữ liệu trong cửa sổ; chưa thể coi là vắng mặt."
        ),
        "REQUIRED_UNANSWERED": f"Câu hỏi bắt buộc {q} chưa có câu trả lời.",
        "UNRESOLVED": f"Slot {_clean(slot) if slot else '?'} chưa phân giải được (UNRESOLVED).",
    }
    why = (
        f"Slot {_clean(slot)} chưa có giá trị đáng tin nên chưa dùng được để kết luận."
        if slot
        else "Chưa có dữ liệu cho câu hỏi này nên không được coi là đã kiểm tra."
    )
    return _text(texts[reason]), _text(why)


def _snapshot(verdict: Mapping[str, Any], routing: Mapping[str, Any]) -> dict[str, Any]:
    ne = verdict.get("ne_reason")
    return {
        "label": verdict["label"],
        "priority": verdict.get("priority"),
        "path": verdict["path"],
        "family": verdict.get("family"),
        "policy_version": verdict.get("policy_version"),
        "matched_row": verdict.get("matched_row"),
        "ne_reason": None if ne is None else {
            "code": ne["code"], "slots": list(ne.get("slots") or []),
            "attention": ne.get("attention"), "retriage_after": ne.get("retriage_after"),
        },
        "downgraded_from": verdict.get("downgraded_from"),
        "close_suggestion_allowed": verdict["close_suggestion_allowed"],
        "verifier": verdict["verifier"],
        "route": routing["route"],
        "rule_applied": routing["rule_applied"],
    }  # fmt: skip


def _conclusion(verdict: Mapping[str, Any], cited: set[str]) -> dict[str, str]:
    if verdict["label"] == "NEEDS_EVIDENCE":
        reason = _NE_REASON_TEXT.get((verdict.get("ne_reason") or {}).get("code", ""))
        return {"status": "CANNOT_CONCLUDE", "text": f"{_NE_CONCLUSION} {reason}" if reason else _NE_CONCLUSION}
    label = verdict["label"] + (f" ({verdict['priority']})" if verdict.get("priority") else "")
    text = f"Verdict hệ thống: {label} dựa trên {len(cited)} evidence được trích dẫn."
    if verdict["close_suggestion_allowed"]:
        text += " Hệ thống gợi ý đóng cụm; analyst phải xác nhận."
    return {"status": "SYSTEM_VERDICT", "text": text + " Analyst quyết định cuối cùng."}


def _rule_info(cluster: Mapping[str, Any], alerts: Mapping[str, Mapping[str, Any]]) -> tuple[int | None, str | None]:
    """`rule.level` và `rule.description` của luật gây cụm, lấy từ alert đại diện (rồi tới alert khác của cụm cùng rule).

    `rule.description` là văn bản của ruleset Wazuh, không nằm trong `untrusted_fields` của alert chuẩn hoá, nhưng vẫn cắt và
    thay ký tự điều khiển như mọi chuỗi vào text. Thiếu alert hoặc thiếu trường thì trả None, không đoán.
    """
    rule_id = str(cluster["key"]["rule_id"])
    first = cluster.get("representative_doc_id")
    for doc_id in [first, *cluster["doc_ids"]]:
        rule = (alerts.get(doc_id) or {}).get("rule") if doc_id else None
        if not isinstance(rule, Mapping) or str(rule.get("id")) != rule_id:
            continue
        level = rule.get("level")
        level = level if isinstance(level, int) and not isinstance(level, bool) and 0 <= level <= 16 else None
        desc = rule.get("description")
        desc = _clean(desc, MAX_RULE_DESC) if isinstance(desc, str) and desc.strip() else None
        if level is not None or desc is not None:
            return level, desc
    return None, None


def _what_happened(cluster: Mapping[str, Any], alerts: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    sigs = [_clean(s, 80) for s in (cluster.get("suricata_signatures") or [])[:3]]
    level, desc = _rule_info(cluster, alerts)
    if sigs:  # rule 86601: mô tả = "Suricata: Alert - <chữ ký của MỘT alert>"; cụm có thể gồm nhiều chữ ký, đã liệt kê bên dưới
        desc = None
    detail = ", ".join(x for x in (f"mức {level}" if level is not None else "", f"“{desc}”" if desc else "") if x)
    text = (
        f"Cụm gồm {cluster['alert_count']} alert rule {_clean(cluster['key']['rule_id'], 20)}"
        + (f" ({detail})" if detail else "")
        + f" từ {_ts(cluster['first_ts'])} đến {_ts(cluster['last_ts'])}"
        + (f", chữ ký {'; '.join(sigs)}" if sigs else "")
        + "."
    )
    return [{"statement_id": "", "text": _text(text), "refs": {"doc_ids": list(cluster["doc_ids"][:MAX_REFS]), "evidence_ids": []}}]


def _timeline(
    cluster: Mapping[str, Any], entries: Sequence[Mapping[str, Any]], alerts: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    in_cluster = set(cluster["doc_ids"])
    items: list[dict[str, Any]] = []
    for doc_id in cluster["doc_ids"]:
        alert = alerts.get(doc_id) or {}
        rule = _clean((alert.get("rule") or {}).get("id") or cluster["key"]["rule_id"], 20)
        items.append({
            "event_ts": _ts(alert.get("@timestamp")), "retrieved_at": None, "membership": "IN_CLUSTER",
            "activity_link": "NOT_ASSESSED", "doc_id": doc_id, "evidence_id": None,
            "label": f"Alert thành viên cụm (rule {rule})",
        })  # fmt: skip
    retrieved: dict[str, dict[str, Any]] = {}
    for entry in entries:
        src = entry.get("source")
        if entry["status"] != "FOUND" or not src or not src["index"].startswith(ALERT_INDEX_PREFIX):
            continue
        doc_id = src["doc_id"]
        if doc_id in in_cluster or doc_id in retrieved:
            continue
        alert = alerts.get(doc_id) or {}
        rule = (alert.get("rule") or {}).get("id")
        label = f"Alert{f' rule {_clean(rule, 20)}' if rule else ''} truy hồi bằng truy vấn {_clean(entry['query_template'])}; chưa xác minh cùng hoạt động"
        retrieved[doc_id] = {
            "event_ts": _ts(alert.get("@timestamp")), "retrieved_at": _ts(entry.get("retrieved_at")),
            "membership": "RETRIEVED_BY_QUERY", "activity_link": _link_of(entry), "doc_id": doc_id,
            "evidence_id": entry["evidence_id"], "label": _text(label),
        }  # fmt: skip
    total = len(items) + len(retrieved)

    def key(it: Mapping[str, Any]) -> tuple[str, str, str]:
        return (it["event_ts"] or "9999", it["doc_id"], it["evidence_id"] or "")

    keep_retrieved = sorted(retrieved.values(), key=key)[:MAX_RETRIEVED_IN_TIMELINE]
    keep = sorted(items, key=key)[: MAX_TIMELINE - len(keep_retrieved)] + keep_retrieved
    return {"total": total, "items": sorted(keep, key=key)}


def _dns_coverage(cluster: Mapping[str, Any], alerts: Mapping[str, Mapping[str, Any]]) -> dict[str, int] | None:
    counts = dict.fromkeys(_DNS_KEYS, 0)
    seen = False
    for doc_id in cluster["doc_ids"]:
        status = (alerts.get(doc_id) or {}).get("dns_queries_status")
        if status in counts:
            counts[status] += 1
            seen = True
    return counts if seen else None


def build_summary(
    *,
    verdict: Mapping[str, Any],
    routing: Mapping[str, Any],
    ledger: Iterable[Mapping[str, Any]] | None,
    cluster: Mapping[str, Any],
    snapshot_at: str,
    policy: Mapping[str, Any] | None = None,
    playbook: Mapping[str, Any] | None = None,
    alerts: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Dựng InvestigationSummary cho một cụm.

    verdict, routing, ledger, cluster phải cùng `run_id` / `cluster_id`. `snapshot_at` = created_at của verdict đã lưu
    (không phải giờ gọi). `policy` là policy của family, ĐÚNG phiên bản verdict dùng
    (khác phiên bản thì không có claim INTERPRETATION và có POLICY_VERSION_MISMATCH). Verdict ngoài family (`path = out_of_family`)
    không có policy_version và không mang template_id: truyền `policy=None`, truyền template là `ValueError` (D13). `alerts`: doc_id -> alert chuẩn hoá
    (@timestamp, rule.id, dns_queries_status) cho cụm và các alert truy hồi; thiếu thì event_ts = null.
    """
    cid, rid = verdict["cluster_id"], verdict["run_id"]
    if (routing["run_id"], routing["cluster_id"], cluster["cluster_id"]) != (rid, cid, cid):
        raise ValueError("verdict, routing và cluster phải cùng run_id / cluster_id (không trộn snapshot)")
    ledger_list = None if ledger is None else sorted(ledger, key=lambda e: e["evidence_id"])
    if ledger_list is not None:
        stray = [e["evidence_id"] for e in ledger_list if (e["run_id"], e["cluster_id"]) != (rid, cid)]
        if stray:
            raise ValueError(f"ledger chứa evidence của run / cụm khác (trộn snapshot): {stray}")
    entries: list[dict[str, Any]] = list(ledger_list or [])
    alerts = alerts or {}
    warnings: set[str] = set()
    if ledger_list is None:
        warnings |= {"SNAPSHOT_INCOMPLETE", "LEDGER_EMPTY"}
    elif not entries:
        warnings.add("LEDGER_EMPTY")

    snap = _snapshot(verdict, routing)
    if snap["path"] == "out_of_family" and policy is not None:
        raise ValueError("verdict ngoài family không có policy_version và không mang template_id: truyền policy=None, không truyền template (D13)")
    fact_slots = verdict.get("fact_slots") or {}
    cited = {ev for _, ev in cited_evidence(verdict)}
    attested = snap["verifier"] == "pass"
    qinfo = _question_info(policy, str(cluster["key"]["rule_id"]))
    for e in entries:
        qinfo.setdefault(e["question_id"], {"slot": None, "tool": e["tool"], "required": False})
    for qid in verdict.get("unanswered_required") or []:
        qinfo.setdefault(qid, {"slot": None, "tool": None, "required": True})
    by_q: dict[str, list[dict[str, Any]]] = {}
    for e in entries:
        by_q.setdefault(e["question_id"], []).append(e)

    # --- Playbook và điều kiện được phép diễn giải ---
    version_used = None if policy is None else policy.get("version")
    if version_used != snap["policy_version"]:
        warnings.add("POLICY_VERSION_MISMATCH")
    if playbook is None:
        warnings.add("NO_PLAYBOOK")
    elif playbook.get("reviewed_by") is None:
        warnings.add("PLAYBOOK_UNREVIEWED")
    policy_id = None if policy is None else (policy.get("family") or policy.get("template_id"))
    if playbook is not None and policy_id is not None and playbook["playbook_id"] not in (policy_id, "generic"):
        warnings.add("PLAYBOOK_MISMATCH")  # playbook của family khác: không được diễn giải
    can_interpret = (
        playbook is not None and playbook.get("reviewed_by") is not None
        and not warnings & {"POLICY_VERSION_MISMATCH", "PLAYBOOK_MISMATCH"}
    )

    def claim_base(statement: str, ctype: str, text: str, qid: str, evs: list[str]) -> dict[str, Any]:
        slot = qinfo.get(qid, {}).get("slot")
        slot_value = (fact_slots.get(slot) or {}).get("value") if slot else None
        ok = attested and all(ev in cited for ev in evs)
        return {
            "statement_id": statement, "claim_type": ctype, "text": text, "slot": slot, "slot_value": slot_value,
            "attestation": "VERDICT_REFERENCED_PASS" if ok else "NOT_ATTESTED", "mapping_id": None,
            "evidence_ids": evs, "sources": [], "scope": None,
        }  # fmt: skip

    supports: list[dict[str, Any]] = []
    against: list[dict[str, Any]] = []
    neutral: list[dict[str, Any]] = []
    consumed: set[str] = set()
    by_id = {e["evidence_id"]: e for e in entries}

    if can_interpret:
        assert playbook is not None
        for m in sorted(playbook.get("interpretations") or [], key=lambda x: x["mapping_id"]):
            slot_fill = fact_slots.get(m["slot"])
            if not slot_fill or slot_fill.get("value") != m["value"]:
                continue
            fields = m.get("evidence_fields")
            chosen = [
                by_id[ev] for ev in sorted(set(slot_fill.get("evidence") or []))
                if ev in by_id and by_id[ev]["status"] in m["status"] and _failure_reason(by_id[ev]) is None
                and (not fields or (by_id[ev].get("source") or {}).get("field") in fields)
            ]  # fmt: skip
            if not chosen:
                continue
            chosen = chosen[:MAX_CLAIM_EVIDENCE]  # schema: tối đa 20 evidence mỗi claim; phần còn lại rơi xuống nhóm trung tính
            evs = [e["evidence_id"] for e in chosen]
            claim = claim_base("", "INTERPRETATION", _text(m["text"]), chosen[0]["question_id"], evs)
            claim["slot"], claim["slot_value"] = m["slot"], m["value"]
            claim["mapping_id"] = m["mapping_id"]
            claim["sources"] = [{"evidence_id": e["evidence_id"], **s} for e in chosen if (s := _source_of(e))]
            (supports if m["direction"] == "supports_attack" else against).append(claim)
            consumed.update(evs)

    usable = [e for e in entries if e["evidence_id"] not in consumed and _failure_reason(e) is None]
    found: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for e in usable:
        if e["status"] == "FOUND":
            found.setdefault((e["question_id"], e["source"]["field"]), []).append(e)
    for qid, _field in sorted(found):  # một claim cho mỗi (câu hỏi, trường): ledger thật có hàng trăm bản ghi FOUND
        group = found[(qid, _field)]
        shown = group[:MAX_CLAIM_EVIDENCE]
        claim = claim_base("", "OBSERVATION", _observation_group_text(group, len(shown)), qid, [e["evidence_id"] for e in shown])
        claim["sources"] = [{"evidence_id": e["evidence_id"], **e["source"]} for e in shown]
        neutral.append(claim)
    for e in usable:
        if e["status"] == "NONE":  # đã đầy đủ (không có failure)
            claim = claim_base("", "ABSENCE_IN_SCOPE", _absence_text(e), e["question_id"], [e["evidence_id"]])
            start, end = _window(e.get("params") or {})
            claim["scope"] = {"tool": e["tool"], "query_template": e["query_template"], "window_from": start, "window_to": end}
            neutral.append(claim)
    neutral.sort(key=lambda c: c["evidence_ids"][0])
    claimed = {ev for c in (*supports, *against, *neutral) for ev in c["evidence_ids"]}
    if any(e.get("untrusted") and e["evidence_id"] in claimed for e in entries):
        warnings.add("UNTRUSTED_FIELDS_OMITTED")

    # --- Chưa thể xác định ---
    unresolved: list[dict[str, Any]] = []
    for qid in sorted(set(qinfo)):
        info = qinfo[qid]
        slot = info["slot"]
        failing = [e for e in by_q.get(qid, []) if _failure_reason(e)]
        if failing:
            entry = failing[0]
            reason, evs = _failure_reason(entry), [e["evidence_id"] for e in failing][:MAX_CLAIM_EVIDENCE]
        elif qid in by_q:
            continue  # có evidence dùng được
        elif ledger_list is None and (qid in (verdict.get("unanswered_required") or []) or (slot and (fact_slots.get(slot) or {}).get("value") == "UNRESOLVED")):
            entry, reason, evs = None, "DATA_NOT_AVAILABLE", []
        elif qid in (verdict.get("unanswered_required") or []):
            entry, reason, evs = None, "REQUIRED_UNANSWERED", []
        elif slot and (fact_slots.get(slot) or {}).get("value") == "UNRESOLVED":
            entry, reason, evs = None, "UNRESOLVED", []
        elif info["required"] and info["tool"] is not None and ledger_list is not None:
            entry, reason, evs = None, "REQUIRED_UNANSWERED", []  # câu hỏi bắt buộc không có evidence nào: không được im lặng
        else:
            continue
        text, why = _unresolved_text(str(reason), qid, slot, entry, rid)
        if ledger_list is None and reason == "DATA_NOT_AVAILABLE":
            text = _text(f"Không có ledger của run {rid} trong snapshot nên chưa biết câu {_clean(qid)} đã chạy hay chưa.")
        unresolved.append({"statement_id": "", "question_id": qid, "slot": slot, "reason": reason, "text": text,
                           "why_it_matters": why, "evidence_ids": evs})  # fmt: skip
    dns = _dns_coverage(cluster, alerts)
    if dns and sum(dns[k] for k in _DNS_GAP):
        gaps = ", ".join(f"{k}={dns[k]}" for k in _DNS_GAP if dns[k])
        unresolved.append({"statement_id": "", "question_id": None, "slot": None, "reason": "DNS_COVERAGE_GAP",
                           "text": _text(f"Một phần alert của cụm có danh sách DNS không dùng được ({gaps})."),
                           "why_it_matters": "Không suy ra được truy vấn DNS bình thường khi coverage không đầy đủ.", "evidence_ids": []})  # fmt: skip

    # --- Coverage ---
    coverage_q: list[dict[str, Any]] = []
    unresolved_by_q = {u["question_id"]: u["reason"] for u in unresolved if u["question_id"]}
    for qid in sorted(qinfo):
        info, qentries = qinfo[qid], by_q.get(qid, [])
        entry = next((e for s in _STATUS_ORDER for e in qentries if e["status"] == s), None)
        if entry is None:
            if info["tool"] is None:
                continue  # không biết công cụ (không có policy): chỉ hiện ở unresolved, không bịa dòng coverage
            status = "UNRESOLVED" if ledger_list is not None and qid in unresolved_by_q else "NOT_RUN"
            coverage_q.append({"question_id": qid, "question_text": info.get("text"), "slot": info["slot"], "tool": info["tool"], "required": info["required"],
                               "status": status, "error_code": None, "window_from": None, "window_to": None,
                               "query_complete": None, "truncated": None, "telemetry_available": "UNKNOWN"})  # fmt: skip
            continue
        start, end = _window(entry.get("params") or {})
        st = entry["status"]
        complete = {"FOUND": True, "NONE": _none_complete(entry), "ERROR": False, "TIMEOUT": False}.get(st)
        coverage_q.append({
            "question_id": qid, "question_text": info.get("text"), "slot": info["slot"], "tool": entry["tool"], "required": info["required"], "status": st,
            "error_code": entry.get("error_code") if st == "ERROR" else None, "window_from": start, "window_to": end,
            "query_complete": complete,
            "truncated": _truncated(entry),
            "telemetry_available": "UNKNOWN",
        })  # fmt: skip

    # --- Bước kiểm tra tiếp theo (tất định theo (slot, reason)) ---
    next_checks: list[dict[str, Any]] = []
    active = [(u["slot"], u["reason"]) for u in unresolved]
    if snap["ne_reason"] is not None:  # NE có bằng chứng chặn (BLOCKING_EVIDENCE) thì unresolved rỗng nhưng vẫn có việc cần xem
        active += [(slot, snap["ne_reason"]["code"]) for slot in snap["ne_reason"]["slots"]] or [(None, snap["ne_reason"]["code"])]
    if playbook is not None:  # gợi ý theo slot đứng trước gợi ý chung, để giới hạn 3 không cắt mất gợi ý cụ thể
        for c in sorted(playbook.get("next_checks") or [], key=lambda x: (x["trigger"].get("slot") is None, x["check_id"])):
            trig = c["trigger"]
            if any(reason == trig["reason"] and trig.get("slot") in (None, slot) for slot, reason in active):
                next_checks.append({"check_id": c["check_id"], "playbook_version": playbook["playbook_version"],
                                    "trigger": {"slot": trig.get("slot"), "reason": trig["reason"]},
                                    "text": c["text"], "data_needed": c["data_needed"],
                                    "available_in_dataset": c["available_in_dataset"]})  # fmt: skip
    next_checks = next_checks[:MAX_NEXT_CHECKS]

    # --- Gắn statement_id, cắt theo giới hạn schema ---
    what = _what_happened(cluster, alerts)
    timeline = _timeline(cluster, entries, alerts)
    if timeline["total"] > len(timeline["items"]):
        warnings.add("TIMELINE_TRUNCATED")
    groups = {"supports_attack": supports, "against_attack": against, "neutral": neutral}
    totals = {name: len(claims) for name, claims in groups.items()} | {"unresolved": len(unresolved), "coverage_questions": len(coverage_q)}
    for name, claims in groups.items():
        if len(claims) > MAX_CLAIMS:
            warnings.add("CLAIMS_TRUNCATED")
            groups[name] = claims[:MAX_CLAIMS]
    if len(unresolved) > MAX_UNRESOLVED:
        warnings.add("CLAIMS_TRUNCATED")
        unresolved = unresolved[:MAX_UNRESOLVED]
    if len(coverage_q) > MAX_COVERAGE:
        warnings.add("CLAIMS_TRUNCATED")
        coverage_q = coverage_q[:MAX_COVERAGE]
    counter = 0
    for item in [*what, *groups["supports_attack"], *groups["against_attack"], *groups["neutral"], *unresolved]:
        counter += 1
        item["statement_id"] = f"st-{counter:03d}"

    used_docs = set(cluster["doc_ids"]) | {(e.get("source") or {}).get("doc_id") for e in entries}
    hash_input = {
        "verdict": verdict, "routing": routing, "ledger": entries, "ledger_present": ledger_list is not None, "cluster": cluster,
        "snapshot_at": snapshot_at, "policy": policy, "playbook": playbook,
        "alerts": {d: alerts[d] for d in sorted(used_docs & set(alerts))}, "builder_version": BUILDER_VERSION,
    }  # fmt: skip
    summary = {
        "schema_version": SCHEMA_VERSION, "cluster_id": cid, "run_id": rid, "snapshot_at": snapshot_at,
        "inputs_hash": hashlib.sha256(canonical_json(hash_input).encode("utf-8")).hexdigest(),
        "builder_version": BUILDER_VERSION, "verdict_snapshot": snap, "conclusion": _conclusion(verdict, cited),
        "what_happened": what, "timeline": timeline, "evidence_assessment": groups, "totals": totals, "unresolved": unresolved,
        "coverage": {"questions": coverage_q, "dns_queries_status": dns}, "next_checks": next_checks,
        "provenance": {
            "policy_id": policy_id,
            "policy_version_used": version_used,
            "playbook_id": None if playbook is None else playbook["playbook_id"],
            "playbook_version": None if playbook is None else playbook["playbook_version"],
            "playbook_reviewed_by": None if playbook is None else playbook.get("reviewed_by"),
        },
        "relation_audit": None, "warnings": sorted(warnings),
    }  # fmt: skip
    errors = check_summary(summary, verdict=verdict, ledger=ledger_list, cluster=cluster, routing=routing)
    if errors:
        raise SummaryContractError("; ".join(errors))
    return summary
