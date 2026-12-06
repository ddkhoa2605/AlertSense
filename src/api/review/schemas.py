"""Model request / response của quyết định analyst (C2.2)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class DecisionIn(BaseModel):
    run_id: str = Field(description="run_id của kết quả triage analyst đang xem; khác run mới nhất thì 409 (tải lại)")
    action: Literal["accept", "override", "escalate"] = Field(
        description="accept: chấp nhận verdict (cả đóng một click); override: sửa nhãn, bắt buộc lý do; escalate: lên Tier-2"
    )
    label: Literal["TP", "FP", "BTP"] | None = Field(None, description="Nhãn người sửa (chỉ override)")
    priority: Literal["CRITICAL", "HIGH", "LOW"] | None = Field(None, description="Bắt buộc khi nhãn TP")
    reason: str | None = Field(None, max_length=2000, description="Bắt buộc khi override; lưu làm feedback cho policy")


class Decision(BaseModel):
    action: str
    label: str | None
    priority: str | None
    reason: str | None
    decided_at: str
    decided_by: str = Field(description="Email người quyết định")
    run_id: str = Field(description="Run của verdict được quyết định")


class DecisionOut(BaseModel):
    cluster_id: str
    queue_status: str
    queue: str = Field(description="Hàng đợi hiệu lực: tier2 nếu đã escalate, ngược lại theo routing")
    decision: Decision


class FeedbackStat(BaseModel):
    family: str | None = Field(description="null: rule ngoài family")
    rule_id: str
    accept: int
    override: int
    escalate: int
    override_rate: float | None = Field(description="override / (accept + override); null khi chưa có quyết định cuối")
