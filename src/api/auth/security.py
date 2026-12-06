"""Băm mật khẩu (argon2) và JWT (HS256) cho API AlertSense."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from src.api.auth.rbac import Role

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "alertsense"
MIN_SECRET_BYTES = 32
MIN_PASSWORD_LENGTH = 12

_hasher = PasswordHasher()
# Băm sẵn một mật khẩu giả: khi email không tồn tại vẫn chạy verify để thời gian phản hồi
# không cho biết email có trong hệ thống hay không.
_DUMMY_HASH = _hasher.hash("alertsense-dummy-password")


class TokenError(Exception):
    """Token không hợp lệ, hết hạn hoặc ký sai."""


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def _check_secret(secret: str) -> bytes:
    raw = secret.encode("utf-8")
    if len(raw) < MIN_SECRET_BYTES:
        raise RuntimeError(f"JWT_SECRET phải dài ít nhất {MIN_SECRET_BYTES} byte (đặt trong .env)")
    return raw


def create_access_token(user_id: str, role: Role | str, *, secret: str, ttl_minutes: int) -> tuple[str, int]:
    """Trả (token, số giây còn hiệu lực)."""
    now = datetime.now(UTC)
    expires = now + timedelta(minutes=ttl_minutes)
    claims = {
        "sub": str(user_id),
        "role": str(Role(role)),
        "iss": JWT_ISSUER,
        "iat": now,
        "exp": expires,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, _check_secret(secret), algorithm=JWT_ALGORITHM), ttl_minutes * 60


def decode_access_token(token: str, *, secret: str) -> dict[str, Any]:
    try:
        return jwt.decode(
            token,
            _check_secret(secret),
            algorithms=[JWT_ALGORITHM],  # cố định thuật toán: chặn "alg": "none" và đổi thuật toán
            issuer=JWT_ISSUER,
            options={"require": ["sub", "role", "iss", "iat", "exp"]},
        )
    except jwt.PyJWTError as exc:
        raise TokenError(str(exc)) from exc
