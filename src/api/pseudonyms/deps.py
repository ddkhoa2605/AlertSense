"""Dependency: bộ giải mã giá trị gốc (cần `ALERTSENSE_PSEUDONYM_KEY`, key guard D1.1)."""

from __future__ import annotations

import os

from fastapi import Depends, HTTPException, status

from src.api.core.deps import get_connection
from src.api.pseudonyms.service import PostgresPseudonymRevealer, PseudonymRevealer


def get_pseudonym_revealer(conn=Depends(get_connection)) -> PseudonymRevealer:
    try:
        return PostgresPseudonymRevealer(conn, os.getenv("ALERTSENSE_PSEUDONYM_KEY", ""))
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
