"""Model request / response của màn duyệt policy (6.8)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class PolicySuggestion(BaseModel):
    suggestion_id: str
    policy_version: int = Field(description="Version mà gợi ý viết cho; gửi lại khi duyệt")
    kind: str
    row: int = Field(description="Dòng entailment, đếm từ 1")
    before: dict[str, Any]
    after: dict[str, Any]
    override_count: int
    decisions: int = Field(description="Số quyết định cuối (chấp nhận + sửa) trên dòng này")
    evidence_feedback_ids: list[int]


class PolicyCell(BaseModel):
    question_id: str
    text: str
    rules: list[str] = Field(description="Rule mà câu được hỏi; không khai thì mọi rule của family")
    approved_for_rules: list[str] | None
    approved_by: str | None


class PolicyVersionOut(BaseModel):
    version: int
    status: Literal["draft", "approved", "retired"]
    source: Literal["manual", "suggested"]
    sha256: str
    created_by: str | None
    approved_by: str | None
    approved_at: str | None
    created_at: str


class PolicyReview(BaseModel):
    family: str
    description: str
    version: int = Field(description="Version đang chạy")
    source: Literal["file", "db"]
    file_version: int
    db_version: int | None = Field(description="Bản approved trong policy_versions; null khi chưa có")
    db_status: Literal["active", "stale", "broken"] | None = Field(
        description="active: đang chạy; stale: file bằng hoặc mới hơn nên file thắng; broken: không qua kiểm tra, dùng file"
    )
    db_error: str | None
    suggestions: list[PolicySuggestion]
    ignored_feedback: int = Field(description="Feedback bỏ vì không rõ thuộc bản DB hay file (trùng số version, khác nội dung)")
    questions: list[PolicyCell]
    history: list[PolicyVersionOut]


class PolicyApproveIn(BaseModel):
    policy_version: int = Field(ge=1, description="Version người duyệt đang xem; lệch bản đang chạy thì 409")


class PolicyApproveOut(BaseModel):
    family: str
    version: int
    previous_version: int
    suggestion_id: str
