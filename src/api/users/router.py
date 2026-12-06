"""Quản lý tài khoản (chỉ admin, quyền `users:manage`)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from src.api.auth.deps import CurrentUser, require
from src.api.auth.rbac import Permission, Role
from src.api.auth.security import hash_password
from src.api.users.deps import get_user_repository
from src.api.users.repository import EmailTakenError, UserRepository
from src.api.users.schemas import UserCreate, UserOut, UserUpdate

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=list[UserOut], summary="Danh sách tài khoản")
def list_users(
    _: CurrentUser = Depends(require(Permission.USERS_MANAGE)),
    users: UserRepository = Depends(get_user_repository),
) -> list[UserOut]:
    return [UserOut.from_record(u) for u in users.list()]


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED, summary="Tạo tài khoản")
def create_user(
    body: UserCreate,
    admin: CurrentUser = Depends(require(Permission.USERS_MANAGE)),
    users: UserRepository = Depends(get_user_repository),
) -> UserOut:
    try:
        user = users.create(
            email=body.email,
            display_name=body.display_name,
            role=body.role,
            password_hash=hash_password(body.password),
            actor=admin.actor,
        )
    except EmailTakenError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "Email đã có tài khoản") from exc
    return UserOut.from_record(user)


@router.patch("/{user_id}", response_model=UserOut, summary="Đổi vai trò hoặc khoá tài khoản")
def update_user(
    user_id: str,
    body: UserUpdate,
    admin: CurrentUser = Depends(require(Permission.USERS_MANAGE)),
    users: UserRepository = Depends(get_user_repository),
) -> UserOut:
    if user_id == admin.id and (body.active is False or (body.role is not None and body.role != Role.ADMIN)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Không tự khoá hoặc tự bỏ quyền admin của chính mình")
    user = users.update(user_id, actor=admin.actor, role=body.role, active=body.active)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có tài khoản")
    return UserOut.from_record(user)
