"""Model request / response của API tài khoản."""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

from src.api.auth.rbac import Role
from src.api.auth.security import MIN_PASSWORD_LENGTH
from src.api.users.repository import UserRecord

_EMAIL = re.compile(r"[^@\s]+@[^@\s]+")


class UserOut(BaseModel):
    id: str
    email: str
    display_name: str
    role: Role
    active: bool

    @classmethod
    def from_record(cls, user: UserRecord) -> UserOut:
        return cls(id=user.id, email=user.email, display_name=user.display_name, role=user.role, active=user.active)


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    display_name: str = Field(min_length=1, max_length=200)
    role: Role
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=1024)

    @field_validator("email")
    @classmethod
    def _email(cls, value: str) -> str:
        if not _EMAIL.fullmatch(value):
            raise ValueError("email không hợp lệ")
        return value.strip()


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Role | None = None
    active: bool | None = None
