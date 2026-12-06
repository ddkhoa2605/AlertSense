"""Model response của trang tổng quan. Mọi số đếm trên dữ liệu đã giả danh; không trả giá trị gốc nào."""

from __future__ import annotations

from pydantic import BaseModel, Field


class ScenarioWindow(BaseModel):
    scenario: str
    split: str
    first_ts: str
    last_ts: str
    alerts: int
    clusters: int


class Window(BaseModel):
    first_ts: str | None
    last_ts: str | None
    bucket_hours: int = Field(description="Độ rộng một khối của timeline (giờ, UTC)")


class Volume(BaseModel):
    alerts: int
    clusters: int
    rules: int
    hosts: int
    incidents: int
    chain_incidents: int = Field(description="Sự cố có từ 2 tactic ATT&CK trở lên")


class Coverage(BaseModel):
    families: list[str]
    in_family_clusters: int
    in_family_alerts: int


class TimelinePoint(BaseModel):
    ts: str = Field(description="Đầu khối (UTC)")
    counts: dict[str, int] = Field(description="Số alert theo series (family hoặc out_of_family)")
    levels: dict[str, int] = Field(description="Cùng số alert, chia theo dải level Wazuh (low / medium / high / critical)")


class Timeline(BaseModel):
    series: list[str]
    points: list[TimelinePoint]


class SeverityBand(BaseModel):
    band: str
    min_level: int
    max_level: int
    alerts: int


class RuleCount(BaseModel):
    rule_id: str
    description: str
    level: int
    alerts: int
    clusters: int
    family: str | None


class HostCount(BaseModel):
    host: str
    alerts: int
    clusters: int


class TacticCount(BaseModel):
    tactic: str
    incidents: int


class TriageStats(BaseModel):
    triaged: int
    untriaged_in_family: int
    labels: dict[str, int]
    priorities: dict[str, int] = Field(description="CRITICAL / HIGH / LOW / NONE (verdict không có priority)")
    verifier_fail: int


class QueueStats(BaseModel):
    tier1_open: int
    tier2_open: int
    closed: int
    close_suggestions: int = Field(description="Cụm mở đang chờ xác nhận đóng một click")


class Overview(BaseModel):
    scenario: str | None
    scenarios: list[ScenarioWindow]
    window: Window
    volume: Volume
    coverage: Coverage
    timeline: Timeline
    severity: list[SeverityBand]
    top_rules: list[RuleCount]
    other_rules_alerts: int
    top_hosts: list[HostCount]
    other_hosts_alerts: int
    tactics: list[TacticCount]
    triage: TriageStats
    queue: QueueStats
    decisions: dict[str, int] = Field(description="Quyết định gần nhất của mỗi cụm: accept / override / escalate")


class CoverageTotal(BaseModel):
    clusters: int
    alerts: int
    rules: int


class CoveragePath(BaseModel):
    path: str = Field(description="suppression / family / template / none")
    clusters: int
    alerts: int


class CoverageRulePath(BaseModel):
    path: str = Field(description="suppression / family / template / none")
    target: str | None = Field(description="Tên family, id suppression hoặc template_id; none thì null")
    clusters: int
    alerts: int


class CoverageRule(BaseModel):
    rule_id: str
    description: str
    path: str = Field(description="Đường của đa số cụm thuộc rule này")
    target: str | None = Field(description="Tên family, id suppression hoặc template_id; none thì null")
    clusters: int
    alerts: int
    mixed_paths: bool = Field(description="Các cụm của rule đi nhiều đường (vd 86601 theo chữ ký)")
    by_path: list[CoverageRulePath] = Field(description="Cụm và alert của rule theo từng đường, nhiều cụm trước")


class CoverageReport(BaseModel):
    scenario: str | None
    total: CoverageTotal
    paths: list[CoveragePath] = Field(description="Đủ 4 đường, theo thứ tự xét: suppression, family, template, none")
    families: list[str] = Field(description="Family có policy đã duyệt đang nạp")
    templates: list[str] = Field(description="Template đã duyệt đang nạp")
    suppression_rules: list[str] = Field(description="Quyết định suppression đã duyệt (config/suppression.yaml)")
    suppression_held: int = Field(description="Cụm có rule trong danh sách suppression nhưng bị rào chắn giữ lại, đi đường khác")
    rules: list[CoverageRule] = Field(description="Mọi rule trong dữ liệu đã nạp, nhiều alert trước")
