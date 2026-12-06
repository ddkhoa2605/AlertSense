"""Xem giá trị gốc của token (Tier-2, quyền `pseudonym:reveal`; DB ghi audit REVEAL)."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, status

from src.api.auth.deps import CurrentUser, require
from src.api.auth.rbac import Permission
from src.api.pseudonyms.deps import get_pseudonym_revealer
from src.api.pseudonyms.schemas import RevealOut
from src.api.pseudonyms.service import PseudonymRevealer, RevealDeniedError, TokenNotFoundError

_TOKEN = re.compile(r"(?:USER|HOST|EMAIL|PHONE|IP)_[A-Za-z0-9]{3,64}")

router = APIRouter(prefix="/pseudonyms", tags=["pseudonyms"])


@router.get("/{token}", response_model=RevealOut, summary="Xem giá trị gốc của token (Tier-2, ghi audit)")
def reveal_pseudonym(
    token: str,
    user: CurrentUser = Depends(require(Permission.PSEUDONYM_REVEAL)),
    revealer: PseudonymRevealer = Depends(get_pseudonym_revealer),
) -> RevealOut:
    if not _TOKEN.fullmatch(token):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Token không đúng định dạng")
    try:
        return RevealOut(**revealer.reveal(token, user.actor))
    except RevealDeniedError as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "DB từ chối xem giá trị gốc") from exc
    except TokenNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có token") from exc
