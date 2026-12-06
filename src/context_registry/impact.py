"""M7: tác động của việc duyệt context, tách hai tầng (docs/context_registry.md mục 6, 10).

Fast estimate: tính trên blocker và `missing_context` ĐÃ LƯU, không chạy lại investigation; chỉ để xếp hạng hàng đợi, luôn mang nhãn 'ước tính, chưa kiểm chứng'.
Verified what-if: chạy lại qua `runner` do bên gọi đưa vào; kết quả luôn `operating_result = False` (không bao giờ là kết quả vận hành).
Mỗi cụm thuộc ĐÚNG MỘT nhóm (không đếm trùng); cụm TP có bằng chứng dương không bị coverage hay context chặn nên không tính vào tác động.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

FAST_LABEL = "ước tính, chưa kiểm chứng"


@dataclass(frozen=True)
class StoredCluster:
    cluster_id: str
    missing: frozenset[tuple[str, str]]  # (kind, claim_natural_key) còn thiếu
    coverage_blocked: bool = False
    positive_tp: bool = False


def fast_estimate(clusters: list[StoredCluster], hypothetical: set[tuple[str, str]]) -> dict[str, Any]:
    ids = [c.cluster_id for c in clusters]
    if len(ids) != len(set(ids)):
        raise ValueError("cluster_id lặp: mỗi cụm phải xuất hiện đúng một lần (không đếm trùng)")
    groups: Counter[str] = Counter()
    for c in clusters:
        if c.positive_tp:
            groups["tp_excluded"] += 1
            continue
        if not c.missing and not c.coverage_blocked:
            groups["already_closable"] += 1
            continue
        remaining = c.missing - hypothetical
        if not remaining and not c.coverage_blocked:
            groups["opened_by_context"] += 1
        elif not remaining:
            groups["only_coverage_missing"] += 1
        elif c.coverage_blocked:
            groups["context_and_coverage_missing"] += 1
        else:
            groups["still_missing_other_context"] += 1
    return {"label": FAST_LABEL, "estimate": True, "groups": dict(groups), "total": len(clusters), "operating_result": False}


def verified_what_if(runner: Callable[[], dict[str, Any]], snapshot_id: str, mode: str) -> dict[str, Any]:
    """Chạy lại bằng `runner` (investigation + policy trên snapshot giả định). Gắn chế độ và snapshot; không bao giờ là kết quả vận hành."""
    return {**runner(), "mode": mode, "context_snapshot_id": snapshot_id, "what_if": True, "operating_result": False, "label": "cận trên trong giả định đã thử; tiềm năng, không phải kết quả vận hành"}
