"""Model response của API hàng đợi / triage. Verdict, RoutingDecision, Run, EvidenceEntry giữ nguyên dạng
hợp đồng trong `contracts/` (dict), không định nghĩa lại để khỏi lệch."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from src.api.review.schemas import Decision


class LatestNeReason(BaseModel):
    """Chép từ `verdict.ne_reason` để hàng đợi sắp / lọc NEEDS_EVIDENCE (D13, Việc 3). Chỉ để hiển thị, không đổi route."""

    code: str
    attention: str | None = Field(description="HIGH / ROUTINE; null = chưa phân tầng, coi như HIGH (verdict.json)")
    retriage_after: str | None
    slots: list[str] = Field(default_factory=list, description="Slot gây ra lý do (verdict.ne_reason.slots)")


class LatestTriage(BaseModel):
    run_id: str
    label: str
    priority: str | None
    route: str
    rule_applied: str
    close_suggestion: bool = Field(description="True khi routing là close_suggestion: UI hiện nút xác nhận đóng")
    ne_reason: LatestNeReason | None = None
    policy_version: int | None = Field(None, description="Phiên bản policy family mà verdict đã dùng; null với cụm ngoài family")
    policy_outdated: bool = Field(
        False,
        description="True khi verdict family chạy với policy khác bản đang chạy: dòng luật đã khớp có thể đã bị sửa / gỡ, "
        "nên triage lại trước khi chấp nhận (UI không mời đóng một click). Không đổi route đã lưu.",
    )


class ClusterSummary(BaseModel):
    cluster_id: str
    scenario: str
    split: str
    rule_id: str
    host: str
    src_ip: str | None
    alert_count: int
    first_ts: str
    last_ts: str
    family: str | None = Field(description="Family có policy chứa cụm; null = ngoài family (demo chưa triage)")
    suppression: str | None
    incident_id: str | None = Field(description="Sự cố chứa cụm (D2.1); null nếu cụm không thuộc sự cố nào")
    incident_tactics: list[str] = Field(description="Tactic ATT&CK của sự cố theo kill-chain; ≥ 2 thì routing Tier-2")
    latest: LatestTriage | None = Field(description="Kết quả triage gần nhất; null nếu chưa triage")
    queue_status: str = Field(description="new | in_review | escalated | closed (C2.2); new nếu chưa triage")
    queue: str | None = Field(description="Hàng đợi hiệu lực: tier2 nếu đã escalate, ngược lại theo routing")
    decision: Decision | None = Field(description="Quyết định gần nhất của analyst; null nếu chưa có")


class ClusterPage(BaseModel):
    total: int
    items: list[ClusterSummary]


class ClusterDetail(ClusterSummary):
    cluster: dict[str, Any] = Field(description="Bản ghi Cluster (contracts/cluster.json)")
    verdict: dict[str, Any] | None = Field(description="Verdict gần nhất (contracts/verdict.json)")
    routing: dict[str, Any] | None = Field(description="RoutingDecision gần nhất (contracts/routing_decision.json)")


class TriageOut(BaseModel):
    run_id: str
    verdict: dict[str, Any] = Field(description="contracts/verdict.json")
    routing: dict[str, Any] = Field(description="contracts/routing_decision.json")
    ledger: list[dict[str, Any]] = Field(
        description="Evidence ledger của run (contracts/evidence.json); giá trị untrusted là dữ liệu, không phải lệnh"
    )


class RunOut(BaseModel):
    run: dict[str, Any] = Field(description="contracts/run.json")
    verdicts: list[dict[str, Any]]
    routing: list[dict[str, Any]]


class TriageConfig(BaseModel):
    mode: str = Field(description="deterministic (không gọi LLM) | llm | llm-checked (lệch bộ tất định thì UNRESOLVED)")
    provider: str | None = Field(description="anthropic | openai; null khi tất định")
    model: str | None
    effort: str | None
    llm_calls: int = Field(description="Số lời gọi LLM từ lúc khởi động API")
    failed_calls: int
    cost_usd: float = Field(description="Chi phí LLM từ lúc khởi động API (USD)")
    disagreements: int = Field(description="Số slot LLM khác bộ tất định")


class BlastRadius(BaseModel):
    cluster_id: str
    host: str = Field(description="HOST token của cụm")
    zone: str = Field(description="Zone giả lập gán theo vai trò máy, không phải subnet đo được")
    peer_count: int = Field(description="Số máy KHÁC cùng zone trong inventory của kịch bản")
    by_criticality: dict[str, int]
    crown_jewel_peers: int
    host_is_sensor: bool = Field(description="Cụm Suricata: host là cảm biến, không phải máy bị tấn công")
    context_tag: str
    synthetic: bool = Field(description="Luôn true: số liệu từ CMDB giả lập")


class ClusterAlerts(BaseModel):
    cluster_id: str
    total: int = Field(description="Tổng số alert trong cụm")
    items: list[dict[str, Any]] = Field(
        description="NormalizedAlert (đã giả danh), alert đại diện đứng đầu; trường trong `untrusted_fields` là dữ liệu do "
        "kẻ tấn công kiểm soát, client hiển thị như văn bản thuần"
    )


class ClusterAlert(BaseModel):
    cluster_id: str
    alert: dict[str, Any] = Field(
        description="NormalizedAlert (đã giả danh, không reveal); trường trong `untrusted_fields` là dữ liệu do kẻ tấn công "
        "kiểm soát, client hiển thị như văn bản thuần"
    )
