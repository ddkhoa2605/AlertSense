"""Kho tài khoản (bảng `users`, migration 0001): bản Postgres cho API, bản trong bộ nhớ cho test."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Protocol

import psycopg

from src.api.auth.rbac import Actor, Role
from src.api.core.db import actor_transaction


class EmailTakenError(ValueError):
    """Email đã có tài khoản (không phân biệt hoa thường)."""


@dataclass(frozen=True)
class UserRecord:
    id: str
    email: str
    display_name: str
    role: Role
    active: bool
    password_hash: str


class UserRepository(Protocol):
    def get_by_email(self, email: str) -> UserRecord | None: ...
    def get_by_id(self, user_id: str) -> UserRecord | None: ...
    def list(self) -> list[UserRecord]: ...
    def create(
        self, *, email: str, display_name: str, role: Role, password_hash: str, actor: Actor | None
    ) -> UserRecord: ...
    def update(
        self, user_id: str, *, actor: Actor, role: Role | None = None, active: bool | None = None
    ) -> UserRecord | None: ...


_COLUMNS = "id::text, email, display_name, role, active, password_hash"


def _row(row: tuple | None) -> UserRecord | None:
    if row is None:
        return None
    user_id, email, display_name, role, active, password_hash = row
    return UserRecord(user_id, email, display_name, Role(role), active, password_hash)


class PostgresUserRepository:
    """Thao tác trên một kết nối; ghi luôn đặt actor để audit ghi đúng người."""

    def __init__(self, conn: psycopg.Connection):
        self.conn = conn

    def get_by_email(self, email: str) -> UserRecord | None:
        with self.conn.transaction():
            return _row(
                self.conn.execute(f"SELECT {_COLUMNS} FROM users WHERE lower(email) = lower(%s)", (email,)).fetchone()
            )

    def get_by_id(self, user_id: str) -> UserRecord | None:
        with self.conn.transaction():
            try:
                row = self.conn.execute(f"SELECT {_COLUMNS} FROM users WHERE id = %s::uuid", (user_id,)).fetchone()
            except psycopg.errors.InvalidTextRepresentation:
                return None
        return _row(row)

    def list(self) -> list[UserRecord]:
        with self.conn.transaction():
            rows = self.conn.execute(f"SELECT {_COLUMNS} FROM users ORDER BY created_at, email").fetchall()
        return [_row(r) for r in rows]

    def create(
        self, *, email: str, display_name: str, role: Role, password_hash: str, actor: Actor | None
    ) -> UserRecord:
        statement = (
            f"INSERT INTO users (email, display_name, role, password_hash) VALUES (%s, %s, %s, %s) RETURNING {_COLUMNS}"
        )
        params = (email, display_name, str(role), password_hash)
        try:
            if actor is None:  # chỉ CLI tạo admin đầu tiên; audit ghi actor_role = system
                with self.conn.transaction():
                    return _row(self.conn.execute(statement, params).fetchone())
            with actor_transaction(self.conn, actor.id, actor.role, actor.request_id):
                return _row(self.conn.execute(statement, params).fetchone())
        except psycopg.errors.UniqueViolation as exc:
            raise EmailTakenError(email) from exc

    def update(
        self, user_id: str, *, actor: Actor, role: Role | None = None, active: bool | None = None
    ) -> UserRecord | None:
        sets, params = [], []
        if role is not None:
            sets.append("role = %s")
            params.append(str(role))
        if active is not None:
            sets.append("active = %s")
            params.append(active)
        if not sets:
            return self.get_by_id(user_id)
        with actor_transaction(self.conn, actor.id, actor.role, actor.request_id):
            try:
                row = self.conn.execute(
                    f"UPDATE users SET {', '.join(sets)} WHERE id = %s::uuid RETURNING {_COLUMNS}", (*params, user_id)
                ).fetchone()
            except psycopg.errors.InvalidTextRepresentation:
                return None
        return _row(row)


class InMemoryUserRepository:
    """Kho trong bộ nhớ cho test API không cần Postgres."""

    def __init__(self, users: list[UserRecord] = ()):
        self.users = {u.id: u for u in users}
        self._seq = 0

    def get_by_email(self, email: str) -> UserRecord | None:
        return next((u for u in self.users.values() if u.email.lower() == email.lower()), None)

    def get_by_id(self, user_id: str) -> UserRecord | None:
        return self.users.get(user_id)

    def list(self) -> list[UserRecord]:
        return list(self.users.values())

    def create(
        self, *, email: str, display_name: str, role: Role, password_hash: str, actor: Actor | None
    ) -> UserRecord:
        if self.get_by_email(email):
            raise EmailTakenError(email)
        self._seq += 1
        user = UserRecord(
            f"00000000-0000-4000-8000-{self._seq:012d}", email, display_name, Role(role), True, password_hash
        )
        self.users[user.id] = user
        return user

    def update(
        self, user_id: str, *, actor: Actor, role: Role | None = None, active: bool | None = None
    ) -> UserRecord | None:
        user = self.users.get(user_id)
        if user is None:
            return None
        changes = {k: v for k, v in (("role", role), ("active", active)) if v is not None}
        self.users[user_id] = replace(user, **changes)
        return self.users[user_id]
