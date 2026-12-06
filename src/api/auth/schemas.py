"""Model request / response của API xác thực."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from src.api.auth.rbac import Role
from src.api.users.schemas import UserOut


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=1024)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = Field(description="Số giây token còn hiệu lực")
    role: Role


class MeOut(UserOut):
    permissions: list[str]
