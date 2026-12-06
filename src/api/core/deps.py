"""Dependency FastAPI dùng chung mọi tính năng: kết nối DB theo request, X-Request-ID."""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator

import psycopg
from fastapi import Depends, HTTPException, Request, status

from src.api.core import db
from src.config import Settings, get_settings

_REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")


def get_connection(settings: Settings = Depends(get_settings)) -> Iterator[psycopg.Connection]:
    try:
        conn = db.connect(settings.database_url)
    except db.DatabaseUnavailableError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    try:
        yield conn
    finally:
        conn.close()


def request_id(request: Request) -> str:
    """Lấy X-Request-ID hợp lệ của client, nếu không có thì sinh mới; ghi vào audit."""
    value = request.headers.get("x-request-id", "")
    return value if _REQUEST_ID.fullmatch(value) else uuid.uuid4().hex
