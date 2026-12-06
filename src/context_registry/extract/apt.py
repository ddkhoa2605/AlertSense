"""Trích claim `package_repository` từ dòng `deb` của sources.list (allowlist trường: ecosystem, hostnames, paths, suite, personal_archive)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from src.context_registry.extract.guard import assert_extractable, strip_credentials

_DEB = re.compile(r"^\s*deb(?:-src)?\s+(?:\[[^\]]*\]\s+)?(?P<url>\S+)\s+(?P<suite>\S+)")
PERSONAL_HOSTS = ("ppa.launchpad.net", "ppa.launchpadcontent.net")
FIELDS_USED = ["deb.url", "deb.suite"]


def parse_sources_list(text: str, locator: str) -> list[dict[str, Any]]:
    """Mỗi dòng deb hợp lệ -> một claim nháp. Bỏ dòng chú thích; không giữ khóa, mật khẩu, thông tin đăng nhập."""
    assert_extractable(locator)
    claims: list[dict[str, Any]] = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        match = _DEB.match(line)
        if not match:
            continue
        parts = urlsplit(strip_credentials(match["url"]))
        if not parts.hostname:
            continue
        host = parts.hostname.lower()
        path = "/" + parts.path.strip("/") if parts.path.strip("/") else ""
        personal = host in PERSONAL_HOSTS
        claim: dict[str, Any] = {"ecosystem": "apt", "hostnames": [host], "networks": [], "suite": match["suite"], "personal_archive": personal}
        if path:
            claim["paths"] = [path]
        claims.append(claim)
    return claims
