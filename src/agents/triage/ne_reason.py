"""Lý do có cấu trúc của verdict NEEDS_EVIDENCE (R36, contracts/verdict.json `ne_reason`).

Tính tất định từ giá trị slot và bảng entailment của policy, không gọi LLM và không đọc log. Cho analyst biết "vì sao chưa kết
luận" và cho harness thống kê NEEDS_EVIDENCE theo lý do. Không đổi verdict: chỉ mô tả nó.

Thứ tự phán đoán (family): dòng NEEDS_EVIDENCE tường minh khớp → BLOCKING_EVIDENCE; policy không có dòng đóng cụm cho rule →
NO_CLOSING_ROW; còn lại: nếu CÓ dòng đóng mà mọi điều kiện chưa thỏa đều UNRESOLVED (lấp thiếu là đóng được) → MISSING_EVIDENCE với
dòng ít điều kiện nhất; không thì BLOCKING_EVIDENCE: dòng đóng "gần" nhất có slot đã có GIÁ TRỊ mà không thỏa (thêm tool cũng không làm
bằng chứng đó biến mất).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from typing import Any

from src.agents.triage.entailment import UNRESOLVED, Decision

CODES = (
    "BLOCKING_EVIDENCE", "MISSING_EVIDENCE", "NO_CLOSING_ROW", "BUDGET_EXHAUSTED", "VERIFIER_FAIL", "NO_TEMPLATE", "OUT_OF_SCOPE",
)


# `blockers_summary` -> mức ưu tiên cho analyst (PR-B1, R40). CHỈ để sắp xếp / lọc, không đổi verdict, không ẩn cụm nào.
ATTENTION_BY_SUMMARY = {"OTHER_PRESENT": "HIGH", "BACKGROUND_ONLY": "ROUTINE", "ALL_EXPLAINED": "ROUTINE"}


# Slot mô tả CHÍNH cụm và giá trị "sạch". q8 loại alert của chính cụm khỏi alert chặn (chúng không nằm quanh cụm), nên chỉ nhìn q8 sẽ xếp ROUTINE
# cho cụm còn alert chưa rõ loại / lẫn chữ ký lạ mà bên ngoài chỉ có nền (Codex PR-B1, MAJOR). Slot nào policy có thì phải đúng giá trị này.
# Giá trị mà mỗi slot "chính cụm" phải có thì cụm mới được xếp ROUTINE; slot nào policy không có thì bỏ qua. R42 thêm ba slot của suricata_mixed: lớp chữ
# ký chỉ BACKGROUND_CANDIDATE (không `.ga`, không bất thường giao thức, không quét), và alert DNS / APT của cụm hoặc không có hoặc đã giải thích hết.
OWN_CLUSTER_CLEAN: dict[str, frozenset[str]] = {
    "cluster_unexplained_alerts": frozenset({"NONE"}),
    "cluster_signatures": frozenset({"TLS_INVALID_ONLY"}),
    "cluster_unverified_noise": frozenset({"NONE"}),
    "cluster_composition": frozenset({"BACKGROUND_CANDIDATE"}),
    "dns_in_cluster_explained": frozenset({"ALL_APPROVED", "NONE_IN_CLUSTER"}),
    "apt_in_cluster_explained": frozenset({"ALL_APPROVED", "NONE_IN_CLUSTER"}),
}


def attention_of(policy: Mapping[str, Any], values: Mapping[str, str]) -> str | None:
    """Mức ưu tiên của cụm NEEDS_EVIDENCE (HIGH = xem ngay, ROUTINE = xem theo lô), None nếu policy không có slot `blockers_summary`.

    MẶC ĐỊNH HIGH (fail-safe): ROUTINE chỉ khi (a) chính cụm sạch (không alert thiếu chữ ký, mọi chữ ký đúng loại cho phép, không nhiễu chưa kiểm)
    VÀ (b) đã hỏi q8 và MỌI loại alert chặn đều thuộc nhóm nền đã duyệt (hoặc đã giải thích). Chưa hỏi q8 (q1 UNRESOLVED, hết ngân sách,
    ask_when không khớp), q8 lỗi, có loại lạ, hay chính cụm còn dữ kiện chưa rõ thì là HIGH: không biết thì phải coi là cần xem."""
    if "blockers_summary" not in policy["fact_slots"]:
        return None
    for slot, clean in OWN_CLUSTER_CLEAN.items():  # chính cụm còn alert chưa rõ loại hay chưa kiểm được: không biết thì HIGH
        if slot in policy["fact_slots"] and values.get(slot, UNRESOLVED) not in clean:
            return "HIGH"
    return ATTENTION_BY_SUMMARY.get(values.get("blockers_summary", UNRESOLVED), "HIGH")


def retriage_after(planned: Sequence[Any], ledger: Sequence[Mapping[str, Any]], slots: Sequence[str]) -> str | None:
    """Mốc thời gian (UTC ISO) cụm MISSING_EVIDENCE đáng được kết luận lại, hoặc None (R43).

    Chỉ khi MỌI slot được liệt kê trong `slots` (các slot của điều kiện đóng chưa thỏa, tức slot ảnh hưởng kết luận; slot chỉ cung cấp ngữ cảnh mà
    không nằm trong danh sách thì KHÔNG được xét) thiếu vì ĐÚNG MỘT loại lý do: câu hỏi của nó chỉ có entry ERROR `WINDOW_OUTSIDE_DATA` kèm
    `window_complete_at` (cửa sổ chỉ vượt CUỐI dữ liệu đã thu). Một slot thiếu vì lý do khác (lỗi trường, quá nhiều kết quả, cửa sổ vượt phía đầu,
    hết ngân sách) thì chờ không đủ: trả None. Trả mốc MUỘN nhất. Chỉ để lên lịch kết luận lại, KHÔNG đổi verdict: lúc đó verdict vẫn
    NEEDS_EVIDENCE và không có dòng đóng nào thay đổi."""
    if not slots:
        return None
    question_of = {q.slot: q.question_id for q in planned}
    marks: list[str] = []
    for slot in slots:
        entries = [e for e in ledger if e["question_id"] == question_of.get(slot)]
        if not entries or any(e["status"] != "ERROR" or e.get("error_code") != "WINDOW_OUTSIDE_DATA" or "window_complete_at" not in e for e in entries):
            return None
        marks += [e["window_complete_at"] for e in entries]
    return max(marks)  # cùng định dạng UTC `...Z` nên so chuỗi = so thời gian


def retriage_due(verdicts: Iterable[Mapping[str, Any]], watermark: str) -> list[str]:
    """`cluster_id` của các verdict NEEDS_EVIDENCE có `ne_reason.retriage_after` <= `watermark` (mốc dữ liệu đã thu, UTC ISO): đến lúc kết luận lại.
    Hàm thuần để API / bộ lập lịch gọi; không tự chạy pipeline."""
    mark = datetime.fromisoformat(watermark.replace("Z", "+00:00"))
    return [
        v["cluster_id"] for v in verdicts
        if (r := v.get("ne_reason")) and r.get("retriage_after")
        and datetime.fromisoformat(r["retriage_after"].replace("Z", "+00:00")) <= mark
    ]


def make_reason(code: str, slots: Sequence[str] = (), rounds: int = 1, attention: str | None = None) -> dict[str, Any]:
    if code not in CODES:
        raise ValueError(f"ne_reason.code {code!r} không hợp lệ")
    reason = {"code": code, "slots": sorted(set(slots)), "rounds": rounds}
    if attention is not None:
        reason["attention"] = attention
    return reason


def _as_list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list | tuple) else [value]


def _closing_rows(policy: Mapping[str, Any], rule_id: str) -> list[Mapping[str, Any]]:
    """Dòng entailment có thể gợi ý đóng cụm (FP / BTP + close_suggestion) và áp cho `rule_id`."""
    rows = []
    for row in policy["entailment"]:
        if "when" not in row or row["verdict"] not in ("FP", "BTP") or not row.get("close_suggestion"):
            continue
        rule = row["when"].get("rule_id")
        if rule is not None and rule_id not in _as_list(rule):
            continue
        rows.append(row)
    return rows


def family_ne_reason(
    policy: Mapping[str, Any], rule_id: str, decision: Decision, values: Mapping[str, str], *, rounds: int = 1
) -> dict[str, Any]:
    """`ne_reason` của một cụm thuộc family có verdict NEEDS_EVIDENCE. `values` = {slot: giá trị hoặc UNRESOLVED}."""
    row = policy["entailment"][decision.matched_row - 1]
    if "when" in row:  # dòng NEEDS_EVIDENCE tường minh (ví dụ nguồn chạm nhiều host): đã có bằng chứng quyết định chặn
        return make_reason("BLOCKING_EVIDENCE", [k for k in row["when"] if k != "rule_id"], rounds)
    closing = _closing_rows(policy, rule_id)
    if not closing:
        return make_reason("NO_CLOSING_ROW", (), rounds)

    def unsatisfied(r: Mapping[str, Any]) -> list[str]:
        unmet = [k for k, cond in r["when"].items() if k != "rule_id" and values.get(k, UNRESOLVED) not in _as_list(cond)]
        required = [k for k in r.get("requires_resolved", ()) if k not in r["when"] and values.get(k, UNRESOLVED) == UNRESOLVED]
        return unmet + required

    unmet = [unsatisfied(r) for r in closing]
    # Có dòng đóng mà mọi điều kiện chưa thỏa đều là UNRESOLVED: thêm bằng chứng vẫn có thể đóng được, nên lý do thật là thiếu bằng chứng,
    # không phải bị chặn (dù dòng đóng khác có một điều kiện sai hẳn).
    reachable = [u for u in unmet if u and all(values.get(k, UNRESOLVED) == UNRESOLVED for k in u)]
    if reachable:
        return make_reason("MISSING_EVIDENCE", min(reachable, key=len), rounds)  # hòa thì dòng đầu
    best = min(unmet, key=len)
    blocking = [k for k in best if values.get(k, UNRESOLVED) != UNRESOLVED]
    return make_reason("BLOCKING_EVIDENCE" if blocking else "MISSING_EVIDENCE", blocking or best, rounds)
