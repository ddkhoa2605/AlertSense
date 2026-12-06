"""Model response của trang sự cố (D2.1 correlation hiển thị cho analyst)."""

from __future__ import annotations

from pydantic import BaseModel, Field

from src.api.triage.schemas import ClusterSummary


class IncidentSummary(BaseModel):
    incident_id: str
    scenario: str
    first_ts: str
    last_ts: str
    tactics: list[str] = Field(description="Tactic ATT&CK theo kill-chain; ≥ 2 thì routing đưa Tier-2")
    hosts: list[str]
    signal_count: int = Field(description="Số cụm có tín hiệu tấn công (nối thành sự cố)")
    attached_count: int = Field(description="Số cụm nhiễu gắn vào (không bắc cầu, không kéo dài sự cố)")
    triaged: int = Field(description="Số cụm của sự cố đã triage")


class IncidentCluster(ClusterSummary):
    tactics: list[str] = Field(description="Tactic của riêng cụm này")


class IncidentStep(BaseModel):
    tactic: str
    clusters: list[IncidentCluster]


class IncidentDetail(IncidentSummary):
    steps: list[IncidentStep] = Field(description="Từng tactic theo kill-chain và các cụm tín hiệu mang tactic đó")
    attached: list[ClusterSummary]
