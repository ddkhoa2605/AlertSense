"""Toolbox giả và dựng ToolResult cho test investigate / pipeline (không cần dữ liệu thật)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

IDX = "alerts-dev-shaw"


def tool_result(tool: str, template: str, params: Mapping[str, Any], status: str = "FOUND",
                records: list[dict[str, Any]] | None = None, count: int | None = 10,
                error: str | None = None) -> dict[str, Any]:
    """ToolResult đúng contracts/tool_result.json."""
    records = records or []
    return {
        "schema_version": "1", "tool": tool, "template_id": template, "params": dict(params), "status": status,
        "records": records, "total_hits": len(records), "truncated": False,
        "host_alert_count_in_window": count, "query_hash": "0123456789abcdef", "error": error, "latency_ms": 3,
    }


def rec(field: str, value: Any, doc: str = "d1", untrusted: bool = False, index: str = IDX) -> dict[str, Any]:
    return {"index": index, "doc_id": doc, "field": field, "value": value, "untrusted": untrusted}


def _one_host(params: Mapping[str, Any]) -> dict[str, Any]:
    """Mặc định cho hosts_touched_by_source (policy v3, 2.2c): nguồn chỉ chạm MỘT host (NARROW), như cụm benign dev."""
    return tool_result("related_alerts", "hosts_touched_by_source", params, records=[rec("host", "HOST_1", "h1")])


def _one_peer(params):
    """Mặc định cho peer_breadth_by_source (A2a): nguồn chỉ chạm một đích (NARROW)."""
    return tool_result("related_alerts", "peer_breadth_by_source", params, records=[rec("dst_ip", "NET_B.1", "h1")])


def _covered(params):
    """Mặc định cho observation_coverage (coverage gate B): cảm biến của cụm có phê duyệt bao phủ. Test về cổng truyền `responses` riêng."""
    return tool_result("related_alerts", "observation_coverage", params, records=[rec("host", "HOST_1", "h1")])


def _quiet(tool: str, template: str):
    """Mặc định cho các template M2b: cửa sổ có quan sát nhưng không có alert nào khớp (NONE có nghĩa).

    Trả đúng `template_id` được gọi: dùng chung một hằng số cho nhiều template làm `run()` báo "tool trả X, hỏi Y"
    (Codex review 27/11)."""
    def answer(params: Mapping[str, Any]) -> dict[str, Any]:
        return tool_result(tool, template, params, status="NONE")
    return answer


def _no_auth_failure(params: Mapping[str, Any]) -> dict[str, Any]:
    """Mặc định cho auth_failures_before_on_host (policy v3): có log trong cửa sổ nhưng không có đăng nhập thất bại (NONE)."""
    return tool_result("related_alerts", "auth_failures_before_on_host", params, status="NONE")


# Câu hỏi v3 mà test cũ không quan tâm: trả kết quả "bình thường" để verdict của các ca cũ không đổi. Test về v3 truyền
# `responses` riêng cho hai template này và ghi đè mặc định.
V3_DEFAULTS: dict[tuple[str, str], Callable[[Mapping[str, Any]], dict[str, Any]]] = {
    ("related_alerts", "hosts_touched_by_source"): _one_host,
    ("related_alerts", "peer_breadth_by_source"): _one_peer,
    ("related_alerts", "observation_coverage"): _covered,
    ("related_alerts", "auth_failures_before_on_host"): _no_auth_failure,
    ("related_alerts", "scan_alerts_from_source"): _quiet("related_alerts", "scan_alerts_from_source"),
    ("related_alerts", "suspicious_alerts_around_cluster"): _quiet("related_alerts", "suspicious_alerts_around_cluster"),
    ("log_search", "alerts_without_signature_in_cluster"): _quiet("log_search", "alerts_without_signature_in_cluster"),
    ("log_search", "alerts_not_known_noise_in_cluster"): _quiet("log_search", "alerts_not_known_noise_in_cluster"),
    # 4.4a (privilege_escalation v4): mặc định "không có gì" (NONE có log). Ca cũ giữ nguyên verdict vì các câu này chỉ nâng TP.
    ("log_search", "service_account_transition_in_cluster"): _quiet("log_search", "service_account_transition_in_cluster"),
    ("log_search", "commands_in_cluster"): _quiet("log_search", "commands_in_cluster"),
    ("related_alerts", "session_origin_scan"): _quiet("related_alerts", "session_origin_scan"),
    ("related_alerts", "host_changes_after_cluster"): _quiet("related_alerts", "host_changes_after_cluster"),
    # 4.4b (recon_scan v2): mặc định "không có gì" (NONE có log).
    ("related_alerts", "ssh_activity_from_source_after"): _quiet("related_alerts", "ssh_activity_from_source_after"),
    ("related_alerts", "auth_failures_from_source"): _quiet("related_alerts", "auth_failures_from_source"),
    ("related_alerts", "auth_success_from_source_after"): _quiet("related_alerts", "auth_success_from_source_after"),
    # 4.4c (web_scan v4): mặc định "nguồn không làm gì tiếp" (NONE có log).
    ("related_alerts", "web_followup_from_source"): _quiet("related_alerts", "web_followup_from_source"),
    # 4.4d (tls_noise v4): q7 mặc định "chưa thấy trước đó". q4 (signatures_in_cluster) CỐ Ý không có mặc định: câu FOUND phải trích
    # một bản ghi mà RecordStore của Verifier tra được, nên test đi qua tls_noise phải tự cho cả phản hồi lẫn bản ghi (Codex review 4.4d
    # vòng 1, MINOR 3). Thiếu thì FakeToolbox báo KeyError ngay, không âm thầm hạ verdict.
    ("related_alerts", "same_signature_pair_before"): _quiet("related_alerts", "same_signature_pair_before"),
}


def _same_urls_as_q4(toolbox_responses):
    """Nếu test cho distinct_urls_in_cluster (q4) mà không cho all_urls_in_cluster (q7), q7 nhận cùng kết quả: hai template cùng đọc url
    của cụm, test cũ không phân biệt. Test về tính đầy đủ của q7 cho riêng all_urls_in_cluster."""
    q4 = toolbox_responses.get(("log_search", "distinct_urls_in_cluster"))
    if q4 is None or ("log_search", "all_urls_in_cluster") in toolbox_responses:
        return {}
    return {("log_search", "all_urls_in_cluster"): lambda p: {**q4(p), "template_id": "all_urls_in_cluster"}}


class FakeToolbox:
    """Trả ToolResult theo (tool, template); ghi lại các lần gọi. Hai template v3 có mặc định (`V3_DEFAULTS`)."""

    def __init__(self, responses: Mapping[tuple[str, str], Callable[[Mapping[str, Any]], dict[str, Any]]]) -> None:
        self.responses, self.calls = {**V3_DEFAULTS, **responses, **_same_urls_as_q4(responses)}, []

    def run(self, tool: str, query_template: str, params: Mapping[str, Any]) -> dict[str, Any]:
        self.calls.append((tool, query_template, dict(params)))
        return self.responses[(tool, query_template)](params)
