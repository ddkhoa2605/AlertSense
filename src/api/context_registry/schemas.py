"""Model request / response của Context Registry API (hợp đồng M7a; xem docs/context_registry_api.md).

Dữ liệu lõi (claim theo kind, evidence, scope) đi qua JSON Schema trong `contracts/` (context_item.json...): API trả đúng các trường đó,
không đổi tên. Model ở đây chỉ mô tả phong bì, bộ lọc và lỗi.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Kind = Literal["asset_identity", "dns_resolver", "package_repository", "sensor_declaration", "known_application_behavior"]
Status = Literal["CANDIDATE", "UNDER_REVIEW", "APPROVED", "NEEDS_REVIEW", "EXPIRED", "REVOKED", "SUPERSEDED", "REJECTED"]


class Scope(BaseModel):
    hosts: list[str] | None = Field(None, min_length=1)
    observation_points: list[str] | None = Field(None, min_length=1)
    paths: list[str] | None = Field(None, min_length=1)
    zones: list[str] | None = Field(None, min_length=1)


class ContextItemOut(BaseModel):
    """Một phiên bản mục context; khớp `contracts/context_item.json` (+ hai trường tính toán)."""

    item: dict[str, Any] = Field(description="Đúng `contracts/context_item.json`, `status` là trạng thái GHI")
    content_hash: str = Field(description="Băm claim + scope + evidence; gửi lại khi duyệt (409 nếu lệch). Cũng là ETag")
    effective_authorization: EffectiveOut | None = Field(None, description="Chỉ có khi truyền `as_of` và đủ tham số yêu cầu")


class EffectiveOut(BaseModel):
    authorized: bool
    reasons: list[str]
    as_of: str


class ProposeIn(BaseModel):
    kind: Kind
    environment: str
    claim: dict[str, Any]
    scope: Scope
    evidence: list[dict[str, Any]] = Field(min_length=1)
    config_fingerprint: dict[str, str] = Field(min_length=1)
    lineage_id: str | None = Field(None, description="Có = phiên bản mới của mục cũ (sửa claim/scope/evidence đã duyệt không bao giờ tại chỗ)")
    requires: list[dict[str, Any]] = Field(default_factory=list)
    bundle_id: str | None = None


class ApproveIn(BaseModel):
    content_hash: str = Field(description="Băm nội dung người duyệt đã xem")
    expires_at: str = Field(description="ISO-8601; không vượt trần theo kind (mặc định 90 ngày; asset_identity, dns_resolver, sensor_declaration 180; PPA cá nhân 30)")
    reviewed_evidence_ids: list[str] = Field(min_length=1)


class RejectIn(BaseModel):
    reason: str = Field(min_length=1, max_length=2000)


class RevokeIn(BaseModel):
    reason: str = Field(min_length=1, max_length=2000)
    emergency: bool = Field(False, description="True cần quyền riêng `context:revoke_emergency` và kéo theo hậu kiểm bắt buộc")


class BundleDecisionIn(BaseModel):
    """Duyệt theo bó: quyết định TỪNG mục; một mục lỗi không làm hỏng mục khác, nhưng toàn bộ nằm trong một giao dịch có audit."""

    decisions: list[ItemDecisionIn] = Field(min_length=1)


class ItemDecisionIn(BaseModel):
    item_id: str
    decision: Literal["approve", "reject"]
    content_hash: str | None = None
    expires_at: str | None = None
    reason: str | None = None


class CandidateOut(BaseModel):
    """Khớp `contracts/context_candidate.json`; `fast_estimate` luôn mang nhãn 'ước tính, chưa kiểm chứng'."""

    candidate: dict[str, Any]


class AuthorityIn(BaseModel):
    user: str
    permission: Literal["context:approve", "context:revoke", "context:read", "context:propose"]
    environment: str
    kinds: list[Kind] = Field(default_factory=list, description="Rỗng = mọi kind")
    hosts: list[str] = Field(default_factory=list, description="Rỗng = mọi host; có giá trị = chỉ mục có scope.hosts nằm trong tập này")


class ProblemOut(BaseModel):
    detail: str
    violations: list[str] = Field(default_factory=list, description="422: danh sách quy tắc `check_context_item` bị vi phạm")


class ListOut(BaseModel):
    items: list[ContextItemOut]
    next_cursor: str | None = None


ContextItemOut.model_rebuild()
BundleDecisionIn.model_rebuild()
