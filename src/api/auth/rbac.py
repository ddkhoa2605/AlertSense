"""RBAC 3 vai trò của AlertSense (đặc tả MVP mục 4) và `Actor`, người đang thao tác.

Endpoint kiểm *quyền* (permission), không so tên vai trò, để bảng dưới là nơi duy nhất quyết định
ai làm được gì. Đổi quyền thì sửa bảng này và `docs/api_auth.md`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Role(StrEnum):
    TIER1 = "tier1"
    TIER2 = "tier2"
    ADMIN = "admin"


class Permission(StrEnum):
    QUEUE_READ = "queue:read"  # xem hàng đợi, chi tiết điều tra
    VERDICT_REVIEW = "verdict:review"  # xác nhận / sửa verdict severity thấp–trung bình, xác nhận gợi ý đóng
    ESCALATE = "escalate"  # đẩy cụm lên Tier-2
    VERDICT_REVIEW_HIGH = "verdict:review_high"  # severity cao, NEEDS_EVIDENCE, sự cố đa alert
    ACTION_APPROVE = "action:approve"  # duyệt hành động chặn IP / khoá tài khoản (bắt buộc, có audit)
    POLICY_APPROVE = "policy:approve"  # duyệt question template, family policy, giá trị theo môi trường
    SUPPRESSION_APPROVE = "suppression:approve"  # duyệt mẫu benign vào suppression list (D1.8)
    PSEUDONYM_REVEAL = "pseudonym:reveal"  # xem giá trị gốc của token
    EVAL_READ = "eval:read"  # xem eval và chi phí
    AUDIT_READ = "audit:read"  # xem audit log (ai triage, quyết định, xem giá trị gốc); Lead giám sát
    USERS_MANAGE = "users:manage"  # tạo / sửa / khoá tài khoản
    ROUTING_CONFIGURE = "routing:configure"  # cấu hình ngưỡng routing
    SUPPRESSION_MANAGE = "suppression:manage"  # quản lý danh sách suppression (bật / tắt, sửa điều kiện)
    # Context Registry (docs/context_registry_api.md). Quyền theo VAI TRÒ chỉ là điều kiện cần; điều kiện đủ là bản ghi authority
    # theo (environment, kind, scope) kiểm ở handler, cả đọc lẫn ghi.
    CONTEXT_READ = "context:read"
    CONTEXT_PROPOSE = "context:propose"
    CONTEXT_APPROVE = "context:approve"  # Admin KHÔNG có
    CONTEXT_REVOKE = "context:revoke"
    CONTEXT_REVOKE_EMERGENCY = "context:revoke_emergency"  # thu hồi khẩn: quyền riêng, không kèm approve
    CONTEXT_SETTINGS = "context:settings"  # cài đặt Context Registry: authority, nguồn, retention, cutover


_TIER1 = frozenset({Permission.QUEUE_READ, Permission.VERDICT_REVIEW, Permission.ESCALATE, Permission.CONTEXT_READ, Permission.CONTEXT_PROPOSE})

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.TIER1: _TIER1,
    # Tier-2 / Lead: mọi quyền Tier-1 cộng quyền duyệt.
    Role.TIER2: _TIER1
    | {
        Permission.VERDICT_REVIEW_HIGH,
        Permission.ACTION_APPROVE,
        Permission.POLICY_APPROVE,
        Permission.SUPPRESSION_APPROVE,
        Permission.PSEUDONYM_REVEAL,
        Permission.EVAL_READ,
        Permission.AUDIT_READ,
        Permission.CONTEXT_APPROVE,
        Permission.CONTEXT_REVOKE,
    },
    # Admin chỉ quản trị hệ thống: không triage, không duyệt, không xem giá trị gốc
    # (tách nhiệm vụ; khớp reveal_pseudonym() trong DB chỉ cho tier2).
    Role.ADMIN: frozenset(
        {
            Permission.USERS_MANAGE,
            Permission.ROUTING_CONFIGURE,
            Permission.SUPPRESSION_MANAGE,
            Permission.CONTEXT_REVOKE_EMERGENCY,
            Permission.CONTEXT_SETTINGS,
        }
    ),
}


@dataclass(frozen=True)
class Actor:
    """Người đang gọi API (đã xác thực); mọi thao tác ghi truyền actor xuống DB để audit."""

    id: str
    role: Role
    request_id: str | None = None


def has_permission(role: Role | str, permission: Permission) -> bool:
    try:
        return permission in ROLE_PERMISSIONS[Role(role)]
    except ValueError:
        return False
