"""Model request / response của luồng duyệt hành động (C6.3)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator


class ApprovalOut(BaseModel):
    id: int
    cluster_id: str
    verdict_id: int | None = Field(description="Verdict đề xuất hành động; null khi người tự yêu cầu")
    action_type: Literal["close", "block_ip", "lock_account", "escalate"]
    target: str | None = Field(description="Token giả danh của IP / tài khoản (không bao giờ là giá trị gốc)")
    required_tier: Literal["tier1", "tier2"]
    status: Literal["pending", "approved", "rejected"]
    requested_by: str | None = Field(description="Email người yêu cầu; null khi agent đề xuất")
    decided_by: str | None = Field(description="Email người quyết định")
    decided_at: str | None
    reason: str | None
    created_at: str


class ApprovalDecisionIn(BaseModel):
    decision: Literal["approve", "reject"]
    reason: str | None = Field(None, max_length=2000, description="Bắt buộc khi reject")

    @model_validator(mode="after")
    def _reject_needs_reason(self) -> ApprovalDecisionIn:
        if self.reason is not None:
            self.reason = self.reason.strip() or None
        if self.decision == "reject" and self.reason is None:
            raise ValueError("Từ chối phải có lý do")
        return self
