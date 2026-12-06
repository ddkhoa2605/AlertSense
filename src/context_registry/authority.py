"""Quyền theo `(environment, kind, scope)` cho cả đọc và ghi (docs/context_registry.md mục 5).

Danh tính được chuẩn hóa MỘT chỗ (`principal`): trim, hạ chữ thường, thiếu tiền tố thì là `user:`. Mọi so khớp quyền, tự duyệt và audit dùng dạng này.
Admin không duyệt, không tự cấp quyền cho mình, không cấp `context:approve` cho Admin khác; thu hồi khẩn chỉ cấp cho Admin và tách khỏi approve.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

PERMISSIONS = {"context:read", "context:propose", "context:approve", "context:revoke", "context:revoke_emergency", "context:settings"}


class PermissionDeniedError(PermissionError):
    pass


def principal(who: str) -> str:
    who = who.strip().lower()
    return who if ":" in who else f"user:{who}"


@dataclass(frozen=True)
class Grant:
    user: str
    permission: str
    environment: str
    kinds: frozenset[str]  # rỗng = mọi kind
    hosts: frozenset[str]  # rỗng = mọi host

    def covers(self, environment: str, kind: str, scope: dict[str, Any]) -> bool:
        if self.environment != environment or (self.kinds and kind not in self.kinds):
            return False
        if not self.hosts:
            return True
        requested = set(scope.get("hosts", ()))
        return bool(requested) and requested <= self.hosts  # mục không có host không nằm trong grant giới hạn host


class AuthorityTable:
    def __init__(self, admins: set[str] | None = None, clock: Callable[[], datetime] | None = None) -> None:
        self._grants: list[Grant] = []
        self._admins = {principal(a) for a in (admins or set())}
        self._clock = clock or (lambda: datetime.now(UTC))
        self.audit: list[dict[str, Any]] = []

    def _check_admin(self, by: str) -> str:
        who = principal(by)
        if who not in self._admins:
            raise PermissionDeniedError("chỉ Admin quản lý authority")
        return who

    def grant(self, by: str, user: str, permission: str, environment: str, kinds: set[str] | None = None, hosts: set[str] | None = None) -> None:
        if permission not in PERMISSIONS:
            raise ValueError(f"quyền không có: {permission}")
        admin, target = self._check_admin(by), principal(user)
        if target == admin and permission != "context:settings":
            raise PermissionDeniedError("Admin không được tự cấp quyền nghiệp vụ cho chính mình")
        if permission == "context:approve" and target in self._admins:
            raise PermissionDeniedError("không cấp context:approve cho Admin (tách nhiệm)")
        if permission == "context:revoke_emergency" and target not in self._admins:
            raise PermissionDeniedError("context:revoke_emergency chỉ cấp cho Admin")
        self._grants.append(Grant(target, permission, environment, frozenset(kinds or ()), frozenset(hosts or ())))
        self._log("GRANT", admin, target, permission, environment, kinds, hosts)

    def revoke_grant(self, by: str, user: str, permission: str, environment: str) -> int:
        admin, target = self._check_admin(by), principal(user)
        kept = [g for g in self._grants if not (g.user == target and g.permission == permission and g.environment == environment)]
        removed = len(self._grants) - len(kept)
        self._grants = kept
        self._log("REVOKE_GRANT", admin, target, permission, environment, None, None)
        return removed

    def _log(self, action: str, by: str, user: str, permission: str, environment: str, kinds: set[str] | None, hosts: set[str] | None) -> None:
        self.audit.append({"at": self._clock().isoformat(), "action": action, "by": by, "user": user, "permission": permission, "environment": environment, "kinds": sorted(kinds or ()), "hosts": sorted(hosts or ())})

    def can(self, user: str, permission: str, environment: str, kind: str, scope: dict[str, Any]) -> bool:
        who = principal(user)
        return any(g.user == who and g.permission == permission and g.covers(environment, kind, scope) for g in self._grants)

    def require(self, user: str, permission: str, environment: str, kind: str, scope: dict[str, Any]) -> None:
        if not self.can(user, permission, environment, kind, scope):
            raise PermissionDeniedError(f"{principal(user)} thiếu {permission} trên ({environment}, {kind})")
