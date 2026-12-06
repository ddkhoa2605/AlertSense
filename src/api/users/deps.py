"""Dependency: kho tài khoản theo kết nối của request (test thay bằng `InMemoryUserRepository`)."""

from __future__ import annotations

from fastapi import Depends

from src.api.core.deps import get_connection
from src.api.users.repository import PostgresUserRepository, UserRepository


def get_user_repository(conn=Depends(get_connection)) -> UserRepository:
    return PostgresUserRepository(conn)
