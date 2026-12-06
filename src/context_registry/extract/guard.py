"""Loại ground truth theo CẤU TRÚC trước khi trích (docs/context_registry.md 4.1, `AIT_LDS_METADATA`).

Locator hoặc khóa tài liệu thuộc vùng cấm thì bộ trích từ chối, không đọc nội dung. Đây là chặn cấu trúc, không dựa vào việc LLM "biết đừng dùng".
"""

from __future__ import annotations

import re
from collections.abc import Iterable

FORBIDDEN_SEGMENTS = frozenset({"labels", "rules", "processing", "attacker", "attackers", "test"})
FORBIDDEN_FILES = frozenset({"dataset.yaml", "dataset.yml"})
FORBIDDEN_KEYS = frozenset({"attacker", "attackers", "attack_timeline", "label", "labels", "ground_truth"})
_SECRET_URL = re.compile(r"://[^/\s@]+@")


class ForbiddenSourceError(ValueError):
    pass


def assert_extractable(locator: str, document_keys: Iterable[str] = ()) -> None:
    parts = [p for p in re.split(r"[\\/]+", locator.lower()) if p]
    if any(p in FORBIDDEN_SEGMENTS for p in parts) or (parts and parts[-1] in FORBIDDEN_FILES):
        raise ForbiddenSourceError(f"locator thuộc vùng cấm (ground truth): {locator}")
    bad = FORBIDDEN_KEYS & {k.lower() for k in document_keys}
    if bad:
        raise ForbiddenSourceError(f"tài liệu chứa khóa ground truth: {sorted(bad)}")


def strip_credentials(url: str) -> str:
    return _SECRET_URL.sub("://", url)
