"""Gợi ý sửa policy từ feedback của analyst (A3.2, #57). Đầu vào của màn duyệt policy (C3.2): chỉ gợi ý, không tự áp.

Nguồn là bảng `feedback` (`db/migrations/0001_init.sql`): mỗi dòng có `action` (accept / override / escalate), `human_label`,
`family`, `policy_version`, `matched_row`. Với mỗi dòng entailment của đúng phiên bản policy đang xét, nếu analyst sửa nhãn
đủ nhiều và đủ thường xuyên thì sinh một gợi ý. Chỉ có hai loại gợi ý, đều theo hướng SIẾT (nhiều ca chuyển cho người hơn,
không bao giờ nhiều ca tự đóng hơn):

| Dòng hiện tại | Analyst sửa sang | Gợi ý |
|---|---|---|
| FP / BTP có `close_suggestion` | TP | thôi gợi ý đóng: `close_suggestion = false` |
| TP | FP / BTP | hạ xuống `NEEDS_EVIDENCE` (không còn khẳng định TP) |

Nới policy (cho đóng thêm, đổi TP thành lành tính) không bao giờ do máy gợi ý và `apply_suggestion` từ chối: đó là quyết
định có chủ đích của Khoa, viết bằng tay. `kind` hiện chỉ có `entailment_row`; `allowlist` và `slot_value` của plan T-K7
chưa làm được vì bảng feedback không có `src_ip` / giá trị slot và policy chưa có khái niệm allowlist (xem docs).

`apply_suggestion` trả policy MỚI (`version` + 1, qua schema và `check_policy`); không ghi file. Ghi `policy_versions` và
audit là việc của API (Quân), chỉ sau khi Lead duyệt.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from src.agents.triage.contracts import check_policy, validate

MIN_OVERRIDES = 3  # tối thiểu số lần sửa liên quan tới một dòng
MIN_OVERRIDE_RATE = 0.5  # trong số quyết định cuối (accept + override) trên dòng đó
KINDS = ("entailment_row",)
_TIGHTEN_BENIGN: dict[str, Any] = {"close_suggestion": False}
_TIGHTEN_TP: dict[str, Any] = {"verdict": "NEEDS_EVIDENCE", "close_suggestion": False}


class SuggestionError(ValueError):
    """Gợi ý không áp được: lỗi thời, sai policy, hoặc không phải hướng siết."""


def _plan_for(row: Mapping[str, Any]) -> tuple[frozenset[str], dict[str, Any]] | None:
    """(nhãn người sửa tới làm dòng này đáng ngờ, thay đổi đề xuất); None nếu dòng không có gì để siết."""
    if "otherwise" in row:
        return None
    if row["verdict"] in ("FP", "BTP") and row.get("close_suggestion") is True:
        return frozenset({"TP"}), _TIGHTEN_BENIGN
    if row["verdict"] == "TP":
        return frozenset({"FP", "BTP"}), _TIGHTEN_TP
    return None


def _suggestion_id(family: str, version: int, row: int, proposed: Mapping[str, Any]) -> str:
    canon = json.dumps([family, version, row, proposed], sort_keys=True, separators=(",", ":"))
    return "sg-" + hashlib.sha256(canon.encode("utf-8")).hexdigest()[:12]


def suggest(
    feedback: Sequence[Mapping[str, Any]],
    policy: Mapping[str, Any],
    *,
    min_overrides: int = MIN_OVERRIDES,
    min_override_rate: float = MIN_OVERRIDE_RATE,
) -> list[dict[str, Any]]:
    """Gợi ý cho `policy` từ các dòng feedback (chỉ tính dòng của đúng family và policy_version), theo thứ tự dòng entailment."""
    family, version = policy["family"], policy["version"]
    accepted: dict[int, int] = defaultdict(int)
    overrides: dict[int, list[Mapping[str, Any]]] = defaultdict(list)
    for fb in feedback:
        row = fb.get("matched_row")
        if fb.get("family") != family or fb.get("policy_version") != version or not isinstance(row, int):
            continue
        if fb.get("action") == "accept":
            accepted[row] += 1
        elif fb.get("action") == "override":
            overrides[row].append(fb)  # escalate không tính: người chưa quyết nhãn
    out: list[dict[str, Any]] = []
    for number in sorted(set(accepted) | set(overrides)):
        if not 1 <= number <= len(policy["entailment"]):
            continue
        plan = _plan_for(policy["entailment"][number - 1])
        if plan is None:
            continue
        labels, proposed = plan
        relevant = [fb for fb in overrides[number] if fb.get("human_label") in labels]
        decisions = accepted[number] + len(overrides[number])
        if len(relevant) < min_overrides or len(relevant) / decisions < min_override_rate:
            continue
        out.append({
            "suggestion_id": _suggestion_id(family, version, number, proposed),
            "family": family,
            "policy_version": version,
            "kind": "entailment_row",
            "target": {"row": number},
            "proposed": dict(proposed),
            "evidence_feedback_ids": [fb["id"] for fb in relevant],
            "override_count": len(relevant),
            "decisions": decisions,
        })
    return out


def _check_tightening(proposed: Mapping[str, Any]) -> None:
    allowed = {"verdict", "close_suggestion"}
    if not proposed or set(proposed) - allowed:
        raise SuggestionError(f"chỉ nhận đề xuất siết với các khóa {sorted(allowed)}, có {sorted(proposed)}")
    if "close_suggestion" in proposed and proposed["close_suggestion"] is not False:
        raise SuggestionError("chỉ được siết: không cho phép bật close_suggestion")
    if "verdict" in proposed and proposed["verdict"] != "NEEDS_EVIDENCE":
        raise SuggestionError("chỉ được siết: verdict chỉ được hạ xuống NEEDS_EVIDENCE")


def apply_suggestion(policy: Mapping[str, Any], suggestion: Mapping[str, Any]) -> dict[str, Any]:
    """Policy mới (`version` + 1) sau khi áp một gợi ý đã được duyệt. Không sửa `policy`; raise `SuggestionError` nếu gợi ý lỗi thời,
    thuộc policy khác, không phải hướng siết, hoặc làm policy sai schema."""
    if suggestion.get("kind") not in KINDS:
        raise SuggestionError(f"kind {suggestion.get('kind')!r} chưa hỗ trợ, chỉ có {KINDS}")
    if suggestion.get("family") != policy["family"]:
        raise SuggestionError(f"gợi ý của family {suggestion.get('family')!r}, policy là {policy['family']!r}")
    if suggestion.get("policy_version") != policy["version"]:
        raise SuggestionError(
            f"gợi ý viết cho phiên bản {suggestion.get('policy_version')}, policy đang là {policy['version']}: "
            "gợi ý đã lỗi thời, cần sinh lại từ feedback"
        )
    _check_tightening(suggestion.get("proposed") or {})
    number = (suggestion.get("target") or {}).get("row")
    if not isinstance(number, int) or not 1 <= number <= len(policy["entailment"]):
        raise SuggestionError(f"không có dòng {number!r} trong entailment ({len(policy['entailment'])} dòng)")
    new = copy.deepcopy(dict(policy))
    row = new["entailment"][number - 1]
    if "otherwise" in row:
        raise SuggestionError("dòng otherwise (NEEDS_EVIDENCE) đã là an toàn nhất, không có gì để siết")
    row.update(suggestion["proposed"])
    new["version"] = policy["version"] + 1
    errors = validate(new, "family_policy") or check_policy(new)
    if errors:
        raise SuggestionError("policy mới sai hợp đồng: " + "; ".join(errors[:3]))
    return new
