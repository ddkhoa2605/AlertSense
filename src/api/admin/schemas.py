"""Schema trả về cho trang quản trị. Chỉ số đếm và cấu hình; không có khoá, mật khẩu hay giá trị log."""

from __future__ import annotations

from pydantic import BaseModel, Field

from src.api.triage.schemas import TriageConfig


class ScenarioData(BaseModel):
    scenario: str
    split: str
    clusters: int
    first_ts: str | None = Field(description="Cụm sớm nhất của kịch bản")
    last_ts: str | None = Field(description="Cụm muộn nhất của kịch bản")


class DataStatus(BaseModel):
    clusters: int
    triaged: int = Field(description="Cụm đã có ít nhất một lần triage")
    last_triage_at: str | None = Field(description="Lần triage gần nhất (giờ UTC)")
    scenarios: list[ScenarioData]


class BudgetStatus(BaseModel):
    limit_usd: float | None = Field(description="Trần chi phí LLM mỗi ngày; null = không giới hạn")
    spent_today_usd: float
    remaining_usd: float | None
    timezone: str
    capped: bool = Field(description="True khi đã chạm trần: triage chạy bộ điền slot tất định")


class UserCounts(BaseModel):
    total: int
    active: int
    by_role: dict[str, int] = Field(description="Chỉ tài khoản đang hoạt động")


class SystemStatus(BaseModel):
    env: str
    uptime_seconds: int = Field(description="Thời gian API chạy từ lần khởi động gần nhất")
    data: DataStatus
    extractor: TriageConfig
    budget: BudgetStatus
    users: UserCounts


class RoutingRuleInfo(BaseModel):
    order: int = Field(description="Thứ tự xét; khớp quy tắc đầu tiên thì dừng")
    rule: str
    route: str
    clusters: int = Field(description="Cụm có lần triage gần nhất rơi vào quy tắc này")


class RoutingOverview(BaseModel):
    thresholds: dict[str, int | float] = Field(description="Ngưỡng đang chạy (src/routing/engine.py)")
    rules: list[RoutingRuleInfo]
    routed: int = Field(description="Cụm đã có quyết định routing")
    by_route: dict[str, int]
    stale_thresholds: int = Field(description="Cụm được định tuyến với bộ ngưỡng khác bộ đang chạy")


class SuppressionRuleInfo(BaseModel):
    id: str
    rule_ids: list[str]
    why: str
    suppressed_clusters: int = Field(description="Cụm đã được đóng thẳng theo quyết định này")
    suppressed_alerts: int
    held_clusters: int = Field(description="Cụm cùng rule nhưng bị rào chắn giữ lại, vẫn đi pipeline")


class SuppressionOverview(BaseModel):
    source: str = Field(description="File cấu hình đọc lúc gọi")
    rules: list[SuppressionRuleInfo]
    total_suppressed: int


class PolicyInfo(BaseModel):
    family: str
    version: int
    source: str = Field(description="file: bản trong repo; approved: bản Lead đã duyệt trong DB")
    file_version: int | None = Field(description="Phiên bản trong repo, để so với bản đang chạy")
    in_family_clusters: int
    triaged: int
    outdated: int = Field(description="Cụm có verdict mới nhất chạy với phiên bản cũ hơn: cần triage lại")


class PolicyOverview(BaseModel):
    policies: list[PolicyInfo]
    outdated_total: int


class AdminAuditEntry(BaseModel):
    id: int
    ts: str
    actor: str | None
    actor_role: str | None
    action: str
    entity_type: str
    entity_id: str
    before: dict | None
    after: dict | None


class AdminAuditPage(BaseModel):
    total: int
    items: list[AdminAuditEntry]
