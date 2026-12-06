"""Xuất InvestigationSummary sang Markdown (D13, S2). Chỉ đọc từ summary đã qua hợp đồng; không có raw log.

Mọi chuỗi động được escape ký tự Markdown / HTML để một giá trị lạ (ví dụ tên chữ ký) không tạo link, bảng hay thẻ.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

MAX_TIMELINE_ROWS = 50  # Markdown để đọc / dán; JSON giữ tối đa 200 mục
_ESCAPE = re.compile(r"([\\`*_\[\]<>|])")

ATTESTATION_LABEL = {
    "VERDICT_REFERENCED_PASS": "Được tham chiếu trong verdict đã qua kiểm tra",
    "NOT_ATTESTED": "Chưa được kiểm chứng riêng",
}
CLAIM_TYPE_LABEL = {"OBSERVATION": "Quan sát", "ABSENCE_IN_SCOPE": "Không quan sát thấy (trong phạm vi)", "INTERPRETATION": "Diễn giải theo playbook"}
LINK_LABEL = {"NOT_ASSESSED": "chưa đánh giá", "WEAK_SAME_HOST_WINDOW": "liên hệ yếu (cùng host, cùng cửa sổ)", "WEAK_SAME_IP_WINDOW": "liên hệ yếu (cùng IP, cùng cửa sổ)"}


def esc(value: Any) -> str:
    return _ESCAPE.sub(r"\\\1", str(value)).replace("\n", " ")


def _claims(title: str, claims: list[Mapping[str, Any]]) -> list[str]:
    if not claims:
        return []
    lines = [f"**{title}**", ""]
    for c in claims:
        refs = ", ".join(esc(e) for e in c["evidence_ids"])
        lines.append(f"- {esc(c['text'])} _{esc(CLAIM_TYPE_LABEL[c['claim_type']])}; {esc(ATTESTATION_LABEL[c['attestation']])}; evidence: {refs}_")
    return [*lines, ""]


def _cut_note(summary: Mapping[str, Any]) -> str:
    """Danh sách nào bị cắt theo giới hạn schema: 'hiển thị N/M' từ `totals` (timeline có ghi chú riêng)."""
    ea, totals = summary["evidence_assessment"], summary["totals"]
    shown = {
        "ủng hộ": len(ea["supports_attack"]), "chống": len(ea["against_attack"]), "trung tính": len(ea["neutral"]),
        "chưa thể xác định": len(summary["unresolved"]), "câu hỏi coverage": len(summary["coverage"]["questions"]),
    }  # fmt: skip
    keys = dict(zip(shown, ("supports_attack", "against_attack", "neutral", "unresolved", "coverage_questions"), strict=True))
    parts = [f"{label} {n}/{totals[keys[label]]}" for label, n in shown.items() if totals[keys[label]] > n]
    return f"_Đã cắt theo giới hạn: hiển thị {'; '.join(parts)}._" if parts else ""


def render_markdown(summary: Mapping[str, Any]) -> str:
    snap = summary["verdict_snapshot"]
    out = [f"# Investigation Summary: {esc(summary['cluster_id'])}", ""]
    head = f"**{esc(snap['label'])}**" + (f" · {esc(snap['priority'])}" if snap["priority"] else "") + f" · route {esc(snap['route'])} ({esc(snap['rule_applied'])})"
    out += [head, ""]
    if snap["downgraded_from"]:
        out += [f"Verdict bị hạ từ {esc(snap['downgraded_from'])} xuống NEEDS_EVIDENCE (Verifier không cho qua hoặc slot quyết định chưa xác định).", ""]
    ne = snap["ne_reason"]
    if ne:
        extra = f", attention {esc(ne['attention'])}" if ne["attention"] else ""
        retry = f", triage lại sau {esc(ne['retriage_after'])}" if ne["retriage_after"] else ""
        out += [f"Lý do NEEDS_EVIDENCE: {esc(ne['code'])}{extra}{retry}", ""]
    out += [f"> {esc(summary['conclusion']['text'])}", ""]

    out += ["## Điều gì đã xảy ra", ""]
    out += [f"- {esc(s['text'])}" for s in summary["what_happened"]] + [""]

    tl = summary["timeline"]
    out += ["## Timeline", "", "| Thời điểm | Loại | Liên hệ hoạt động | Alert | Mô tả |", "| --- | --- | --- | --- | --- |"]
    for it in tl["items"][:MAX_TIMELINE_ROWS]:
        member = "thành viên cụm" if it["membership"] == "IN_CLUSTER" else "truy hồi bằng truy vấn"
        out.append(f"| {esc(it['event_ts'] or '?')} | {member} | {esc(LINK_LABEL[it['activity_link']])} | {esc(it['doc_id'])} | {esc(it['label'])} |")
    shown = min(len(tl["items"]), MAX_TIMELINE_ROWS)
    if tl["total"] > shown:
        out.append(f"\n_Đã cắt: hiển thị {shown}/{tl['total']} mục; bản JSON có tối đa {len(tl['items'])}._")
    out += ["", "_Cùng cụm không có nghĩa cùng hoạt động; liên hệ yếu chưa được xác minh._", ""]

    ea = summary["evidence_assessment"]
    body = (
        _claims("Ủng hộ giả thuyết tấn công", ea["supports_attack"])
        + _claims("Chống giả thuyết tấn công", ea["against_attack"])
        + _claims("Đã quan sát (trung tính)", ea["neutral"])
    )
    out += ["## Đánh giá evidence", "", *(body or ["Chưa có evidence dùng được.", ""])]
    cut = _cut_note(summary)
    if cut:
        out += [cut, ""]

    out += ["## Chưa thể xác định", ""]
    if summary["unresolved"]:
        out += [f"- **{esc(u['reason'])}**: {esc(u['text'])} {esc(u['why_it_matters'])}" for u in summary["unresolved"]] + [""]
    else:
        out += ["Không có mục nào.", ""]

    out += ["## Coverage", "", "| Câu hỏi | Nội dung | Công cụ | Trạng thái | Truy vấn hoàn tất | Bắt buộc |", "| --- | --- | --- | --- | --- | --- |"]
    for q in summary["coverage"]["questions"]:
        done = {True: "có", False: "không", None: "-"}[q["query_complete"]]
        out.append(f"| {esc(q['question_id'])} | {esc(q['question_text'] or '-')} | {esc(q['tool'])} | {esc(q['status'])} | {done} | {'có' if q['required'] else 'không'} |")
    dns = summary["coverage"]["dns_queries_status"]
    if dns:
        out.append("\nDNS: " + ", ".join(f"{esc(k)}={v}" for k, v in dns.items()))
    out += ["", "_\"Truy vấn hoàn tất\" chỉ nói truy vấn xong trên dữ liệu hiện có, không nói có đủ telemetry ngoài thực tế._", ""]

    out += ["## Bước kiểm tra tiếp theo", ""]
    if summary["next_checks"]:
        for c in summary["next_checks"]:
            outside = "" if c["available_in_dataset"] else " (cần nguồn ngoài AIT-ADS)"
            out.append(f"- {esc(c['text'])} Cần: {esc(c['data_needed'])}{outside}")
        out.append("")
    else:
        out += ["Không có gợi ý.", ""]

    if summary["warnings"]:
        out += ["## Cảnh báo", "", *[f"- {esc(w)}" for w in summary["warnings"]], ""]
    out.append(f"_snapshot {esc(summary['snapshot_at'])} · run {esc(summary['run_id'])} · inputs {esc(summary['inputs_hash'][:12])} · {esc(summary['builder_version'])}_")
    return "\n".join(out) + "\n"
