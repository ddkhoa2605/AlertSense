"""Model response của API xem giá trị gốc."""

from __future__ import annotations

from pydantic import BaseModel


class RevealOut(BaseModel):
    token: str
    kind: str
    original: str
