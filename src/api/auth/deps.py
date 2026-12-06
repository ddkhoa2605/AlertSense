"""Dependency xác thực và kiểm quyền: `get_current_user`, `require(Permission.X)`."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from src.api.auth.rbac import ROLE_PERMISSIONS, Actor, Permission, Role, has_permission
from src.api.auth.security import TokenError, decode_access_token
from src.api.core.deps import request_id
from src.api.users.deps import get_user_repository
from src.api.users.repository import UserRepository
from src.config import Settings, get_settings

_bearer = HTTPBearer(auto_error=False)


def unauthorized(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"})


@dataclass(frozen=True)
class CurrentUser:
    id: str
    email: str
    display_name: str
    role: Role
    request_id: str

    @property
    def actor(self) -> Actor:
        return Actor(self.id, self.role, self.request_id)

    @property
    def permissions(self) -> list[str]:
        return sorted(ROLE_PERMISSIONS[self.role])


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    settings: Settings = Depends(get_settings),
    users: UserRepository = Depends(get_user_repository),
    req_id: str = Depends(request_id),
) -> CurrentUser:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorized("Thiếu token")
    try:
        claims = decode_access_token(credentials.credentials, secret=settings.jwt_secret.get_secret_value())
    except TokenError as exc:
        raise unauthorized("Token không hợp lệ hoặc đã hết hạn") from exc
    except RuntimeError as exc:  # JWT_SECRET chưa cấu hình
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    user = users.get_by_id(claims["sub"])
    # Vai trò luôn lấy từ DB: tài khoản bị khoá hoặc đổi vai trò thì token cũ hết hiệu lực ngay.
    if user is None or not user.active or user.role != claims["role"]:
        raise unauthorized("Tài khoản không còn hiệu lực với token này; đăng nhập lại")
    return CurrentUser(user.id, user.email, user.display_name, user.role, req_id)


def require(permission: Permission) -> Callable[..., CurrentUser]:
    """Dependency: người gọi phải có `permission`, nếu không trả 403."""

    def checker(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if not has_permission(user.role, permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Vai trò {user.role} không có quyền {permission}")
        return user

    checker.__name__ = f"require_{permission.replace(':', '_')}"
    return checker
