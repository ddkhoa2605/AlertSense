"""API khi bật Fact Extractor bằng LLM (nhánh Khoa_llm_extractor): cấu hình hiện cho UI, verdict ghi model / chi phí,
lỗi LLM trả 503. LLM giả (`ScriptedLLM`), không gọi mạng."""

from __future__ import annotations

import dataclasses

import pytest

from src.agents.triage.llm_facts import ExtractorError, LLMFactExtractor
from tests.test_api.conftest import login
from tests.test_api.test_triage import _triage, api, repo, service  # noqa: F401  (fixture dùng chung)
from tests.test_triage.test_llm_facts import WS_ORACLE, ScriptedLLM


@pytest.fixture
def llm_api(api, service):  # noqa: F811
    extractor = LLMFactExtractor(ScriptedLLM(WS_ORACLE), checked=True)
    service.env = dataclasses.replace(service.env, fact_extractor=extractor)
    return api


def test_config_reports_deterministic_by_default(api):  # noqa: F811
    config = api.get("/api/v1/triage/config", headers=login(api, "tier1")).json()

    assert config["mode"] == "deterministic" and config["model"] is None and config["llm_calls"] == 0


def test_llm_checked_triage_records_model_cost_and_llm_slots(llm_api):
    body = _triage(llm_api, "cl-shaw-1")  # wpscan → TP-HIGH, cùng kết quả bộ tất định

    verdict = body["verdict"]
    assert (verdict["label"], verdict["priority"]) == ("TP", "HIGH")
    assert verdict["model"] == "fake-model-1-2026" and verdict["cost_usd"] > 0
    assert "Slot do LLM trích:" in verdict["reasoning"]  # UI đánh dấu câu hỏi theo câu này

    config = llm_api.get("/api/v1/triage/config", headers=login(llm_api, "tier1")).json()
    assert (config["mode"], config["provider"], config["effort"]) == ("llm-checked", "fake", "medium")
    assert config["llm_calls"] >= 1 and config["cost_usd"] > 0 and config["disagreements"] == 0


def test_config_counts_every_disagreement_not_just_the_logged_ones(llm_api, service):  # noqa: F811
    stats = service.env.fact_extractor.stats
    stats.disagreements, stats.disagreement_count = [{}] * 200, 250  # danh sách bị cắt ở MAX_LOGGED
    config = llm_api.get("/api/v1/triage/config", headers=login(llm_api, "tier1")).json()

    assert config["disagreements"] == 250


def test_extractor_failure_is_503_without_provider_details(api, service, monkeypatch):  # noqa: F811
    def broken(*_args, **_kwargs):
        raise ExtractorError("401 invalid api key sk-abc")

    monkeypatch.setattr(service, "triage", broken)
    response = api.post("/api/v1/triage/cl-shaw-1", headers=login(api, "tier2"))

    assert response.status_code == 503 and "sk-abc" not in response.text


def test_config_requires_queue_permission(api):  # noqa: F811
    assert api.get("/api/v1/triage/config").status_code == 401
    assert api.get("/api/v1/triage/config", headers=login(api, "admin")).status_code == 403
