"""Xem giá trị gốc của token (chỉ Tier-2; mỗi lần xem ghi audit REVEAL trong DB)."""

from __future__ import annotations

from typing import Protocol

import psycopg
from cryptography.fernet import Fernet, InvalidToken

from src.api.auth.rbac import Actor
from src.api.core.db import actor_transaction


class RevealDeniedError(PermissionError):
    """DB từ chối: actor không phải Tier-2 đang hoạt động."""


class TokenNotFoundError(LookupError):
    """Không có token trong pseudonym_map."""


class PseudonymRevealer(Protocol):
    def reveal(self, token: str, actor: Actor) -> dict[str, str]: ...


class PostgresPseudonymRevealer:
    """Gọi `reveal_pseudonym()` (0005): DB kiểm lại vai trò và ghi audit; API giải mã bằng key guard D1.1."""

    def __init__(self, conn: psycopg.Connection, fernet_key: str):
        if not fernet_key:
            raise RuntimeError("Thiếu ALERTSENSE_PSEUDONYM_KEY để giải mã giá trị gốc")
        self.conn = conn
        self.fernet = Fernet(fernet_key.encode() if isinstance(fernet_key, str) else fernet_key)

    def reveal(self, token: str, actor: Actor) -> dict[str, str]:
        try:
            with actor_transaction(self.conn, actor.id, actor.role, actor.request_id):
                secret = self.conn.execute("SELECT reveal_pseudonym(%s)", (token,)).fetchone()[0]
                kind = self.conn.execute("SELECT kind FROM pseudonym_map WHERE token = %s", (token,)).fetchone()[0]
        except psycopg.errors.InsufficientPrivilege as exc:
            raise RevealDeniedError(token) from exc
        except psycopg.errors.NoDataFound as exc:
            raise TokenNotFoundError(token) from exc
        try:
            original = self.fernet.decrypt(bytes(secret)).decode("utf-8")
        except InvalidToken as exc:
            raise RuntimeError("Không giải mã được giá trị gốc; kiểm tra ALERTSENSE_PSEUDONYM_KEY") from exc
        return {"token": token, "kind": kind, "original": original}
