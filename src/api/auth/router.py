"""Đăng nhập (JWT) và thông tin tài khoản hiện tại."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from src.api.auth.deps import CurrentUser, get_current_user, unauthorized
from src.api.auth.schemas import LoginRequest, MeOut, TokenResponse
from src.api.auth.security import create_access_token, verify_password
from src.api.users.deps import get_user_repository
from src.api.users.repository import UserRepository
from src.config import Settings, get_settings

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse, summary="Đăng nhập, nhận JWT")
def login(
    body: LoginRequest,
    users: UserRepository = Depends(get_user_repository),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    user = users.get_by_email(body.email)
    # Cùng một thông báo cho email sai, mật khẩu sai, tài khoản bị khoá: không lộ email nào tồn tại.
    if not verify_password(body.password, user.password_hash if user else None) or not user.active:
        raise unauthorized("Sai email hoặc mật khẩu")
    try:
        token, expires_in = create_access_token(
            user.id, user.role, secret=settings.jwt_secret.get_secret_value(), ttl_minutes=settings.jwt_ttl_minutes
        )
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    return TokenResponse(access_token=token, expires_in=expires_in, role=user.role)


@router.get("/me", response_model=MeOut, summary="Tài khoản hiện tại và quyền")
def me(user: CurrentUser = Depends(get_current_user)) -> MeOut:
    return MeOut(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        role=user.role,
        active=True,
        permissions=user.permissions,
    )
