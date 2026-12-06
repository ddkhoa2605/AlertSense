"""Test get_triage_llm / get_triage_client — Claude, không gửi temperature, fail loudly khi thiếu key."""

import pytest

from src.config import get_settings
from src.services.llm import get_triage_client, get_triage_llm


@pytest.fixture(autouse=True)
def _fresh_settings(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    monkeypatch.setenv("MODEL_TRIAGE", "claude-haiku-5-5")
    monkeypatch.setenv("MODEL_TRIAGE_DRAFT", "claude-sonnet-5-5")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_triage_role_uses_haiku_without_temperature():
    """Haiku 5.5 + API 2026-10-21 trả 400 nếu request có temperature: không được gửi."""
    llm = get_triage_llm("triage")
    assert llm.model == "claude-haiku-5-5"
    assert llm.temperature is None
    assert "temperature" not in llm._get_request_payload([("user", "hi")])
    assert llm.reasoning_effort == "medium"


def test_effort_comes_from_settings(monkeypatch):
    monkeypatch.setenv("TRIAGE_EFFORT", "low")
    get_settings.cache_clear()
    assert get_triage_llm().reasoning_effort == "low"


def test_triage_client_uses_key():
    assert get_triage_client().api_key == "sk-ant-test"


def test_draft_role_uses_sonnet():
    assert get_triage_llm("draft").model == "claude-sonnet-5-5"


def test_missing_key_raises(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "")
    get_settings.cache_clear()
    with pytest.raises(ValueError, match="ANTHROPIC_API_KEY"):
        get_triage_llm()
    with pytest.raises(ValueError, match="ANTHROPIC_API_KEY"):
        get_triage_client()
