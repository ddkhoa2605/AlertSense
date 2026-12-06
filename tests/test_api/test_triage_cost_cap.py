"""C6.2: vượt ngân sách LLM ngày thì triage không gọi LLM (bộ trích tất định điền slot, cost 0) và cụm về hàng đợi
người Tier-1 với `rule_applied = cost_cap`, không có gợi ý đóng. LLM giả (`ScriptedLLM`), không gọi mạng."""

from __future__ import annotations

import dataclasses

import pytest

from src.agents.triage.llm_facts import LLMFactExtractor
from src.config import get_settings
from src.main import app
from tests.test_api.conftest import login
from tests.test_api.test_triage import _triage, api, repo, service  # noqa: F401  (fixture dùng chung)
from tests.test_triage.test_llm_facts import WS_ORACLE, ScriptedLLM


def _set_limit(limit: float | None) -> None:
    settings = app.dependency_overrides[get_settings]()
    capped = settings.model_copy(update={"llm_daily_usd_limit": limit})
    app.dependency_overrides[get_settings] = lambda: capped


@pytest.fixture
def llm(service):  # noqa: F811
    fake = ScriptedLLM(WS_ORACLE)
    service.env = dataclasses.replace(service.env, fact_extractor=LLMFactExtractor(fake, checked=True))
    return fake


def test_over_daily_budget_skips_llm_and_routes_to_human_without_close(api, llm, repo):  # noqa: F811
    _set_limit(1e-9)  # lần triage đầu còn ngân sách (đã tiêu 0), tiêu xong là vượt
    first = _triage(api, "cl-shaw-1")
    assert first["verdict"]["cost_usd"] > 0 and first["routing"]["rule_applied"] != "cost_cap"
    calls = len(llm.calls)

    body = _triage(api, "cl-shaw-2")  # bình thường: BTP, gợi ý đóng (test_triage.py)

    assert len(llm.calls) == calls, "đã vượt ngân sách thì không được gọi LLM"
    verdict = body["verdict"]
    assert (verdict["cost_usd"], verdict["model"]) == (0.0, None)
    assert verdict["label"] == "BTP"  # verdict vẫn hợp lệ, do bộ trích tất định điền slot
    assert (body["routing"]["route"], body["routing"]["rule_applied"]) == ("tier1", "cost_cap")
    run = repo.get_run(body["run_id"])["run"]
    assert run["model"] is None and run["prompt_hashes"] == {}  # run ghi đúng: không có lời gọi LLM nào

    listed = {c["cluster_id"]: c for c in api.get("/api/v1/clusters", headers=login(api, "tier1")).json()["items"]}
    assert listed["cl-shaw-2"]["latest"]["close_suggestion"] is False
    assert listed["cl-shaw-2"]["queue"] == "tier1"


def test_under_budget_uses_llm_and_routes_normally(api, llm):  # noqa: F811
    _set_limit(100.0)

    body = _triage(api, "cl-shaw-1")  # TP-HIGH quét web: quy tắc 6 (test_triage.py)

    assert llm.calls and body["verdict"]["cost_usd"] > 0
    assert (body["routing"]["route"], body["routing"]["rule_applied"]) == ("tier1", "default")


def test_no_limit_never_caps(api, llm):  # noqa: F811
    _set_limit(0)
    _triage(api, "cl-shaw-1")
    calls = len(llm.calls)

    body = _triage(api, "cl-shaw-1")

    assert len(llm.calls) > calls and body["routing"]["rule_applied"] == "default"


def test_deterministic_mode_never_triggers_cap(api, repo):  # noqa: F811
    """Không có LLM thì không có gì để giới hạn: dù chi phí hôm nay đã vượt, cụm vẫn được gợi ý đóng bình thường."""
    _set_limit(1e-9)
    _triage(api, "cl-shaw-1")
    repo.records[-1].verdict["cost_usd"] = 5.0  # giả như hôm nay đã tiêu 5 USD ở cấu hình LLM trước đó

    body = _triage(api, "cl-shaw-2")

    assert body["routing"]["rule_applied"] == "close_suggestion"
