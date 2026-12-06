"""`contracts/openapi.yaml` khớp code và chỉ mô tả API AlertSense."""

from __future__ import annotations

from src.api.openapi_export import OPENAPI_PATH, build_schema, render


def test_openapi_contract_is_in_sync_with_code():
    assert OPENAPI_PATH.read_text(encoding="utf-8") == render(), "chạy: python -m src.api.openapi_export"


def test_openapi_contract_covers_alertsense_routes_only():
    paths = set(build_schema()["paths"])

    assert {"/api/v1/auth/login", "/api/v1/users", "/api/v1/pseudonyms/{token}"} <= paths
    assert not any(p.startswith("/api/v1/chat") for p in paths)
