"""Test lớp gọi LLM hai nhà cung cấp (Anthropic Haiku, OpenAI GPT-6 Luna): client giả, không gọi mạng, không cần khoá."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import httpx
import openai
import pytest

from src.agents.triage import llm_clients
from src.agents.triage.baselines import direct
from src.agents.triage.llm_clients import (
    TRANSIENT_ERRORS,
    AnthropicJsonLLM,
    LLMReply,
    OpenAIJsonLLM,
    make_json_llm,
    reply_cost,
)
from src.config import get_settings
from src.services.llm import LOCAL_TIMEOUT_S

SCHEMA = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"], "additionalProperties": False}


class FakeChat:
    """Giả `client.chat.completions.create`: ghi lại kwargs, trả phản hồi dựng sẵn hoặc raise."""

    def __init__(self, *, content: str | None = '{"x": "a"}', finish: str = "stop", refusal: str | None = None,
                 prompt: int = 100, completion: int = 20, cached: int = 0, model: str = "gpt-6-luna-2026-11-01",
                 raises: Exception | None = None) -> None:
        self.kwargs: dict[str, Any] = {}
        self.raises = raises
        message = SimpleNamespace(content=content, refusal=refusal)
        self._response = SimpleNamespace(
            model=model,
            choices=[SimpleNamespace(message=message, finish_reason=finish)],
            usage=SimpleNamespace(prompt_tokens=prompt, completion_tokens=completion,
                                  prompt_tokens_details=SimpleNamespace(cached_tokens=cached)),
        )
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kwargs: Any) -> Any:
        self.kwargs = kwargs
        if self.raises:
            raise self.raises
        return self._response


def _connection_error() -> openai.APIConnectionError:
    return openai.APIConnectionError(request=httpx.Request("POST", "https://api.openai.com/v1/chat/completions"))


# --- OpenAI: yêu cầu gửi đi ---------------------------------------------------------------------------------


def test_openai_request_uses_gpt_6_luna_effort_and_strict_schema_without_temperature() -> None:
    client = FakeChat()
    llm = OpenAIJsonLLM(client, effort="low")
    llm("SYS", "USER", SCHEMA)
    sent = client.kwargs
    assert sent["model"] == "gpt-6-luna" == get_settings().model_triage_openai
    assert sent["reasoning_effort"] == "low"
    assert sent["messages"] == [{"role": "system", "content": "SYS"}, {"role": "user", "content": "USER"}]
    assert sent["response_format"] == {
        "type": "json_schema", "json_schema": {"name": "triage_answer", "strict": True, "schema": SCHEMA}}
    assert sent["max_completion_tokens"] == llm_clients.MAX_TOKENS
    for banned in ("temperature", "top_p", "top_k", "max_tokens"):  # R18, và max_tokens bị model suy luận từ chối
        assert banned not in sent


def test_openai_default_effort_follows_triage_effort_setting() -> None:
    assert OpenAIJsonLLM(FakeChat()).effort == get_settings().triage_effort


# --- OpenAI: chuẩn hóa phản hồi -----------------------------------------------------------------------------


def test_openai_reply_is_normalised_and_cached_tokens_leave_the_input_count() -> None:
    reply = OpenAIJsonLLM(FakeChat(prompt=1000, completion=50, cached=400))("s", "u", SCHEMA)
    assert reply == LLMReply(text='{"x": "a"}', model="gpt-6-luna-2026-11-01", stop_reason="stop",
                             input_tokens=600, output_tokens=50, cache_read_input_tokens=400)


@pytest.mark.parametrize(("kwargs", "stop"), [
    ({"finish": "length"}, "max_tokens"),
    ({"finish": "content_filter"}, "refusal"),
    ({"finish": "stop", "refusal": "Tôi không thể giúp việc này", "content": None}, "refusal"),
    ({"finish": "stop"}, "stop"),
])
def test_openai_stop_reason_mapping(kwargs: dict[str, Any], stop: str) -> None:
    assert OpenAIJsonLLM(FakeChat(**kwargs))("s", "u", SCHEMA).stop_reason == stop


def test_openai_reply_without_usage_details_does_not_crash() -> None:
    client = FakeChat()
    client._response.usage = SimpleNamespace(prompt_tokens=10, completion_tokens=5)  # không có prompt_tokens_details
    reply = OpenAIJsonLLM(client)("s", "u", SCHEMA)
    assert (reply.input_tokens, reply.cache_read_input_tokens, reply.output_tokens) == (10, 0, 5)


# --- Giá ------------------------------------------------------------------------------------------------------


def test_cost_uses_the_price_table_of_each_provider() -> None:
    s = get_settings()
    reply = LLMReply(text="", model="m", stop_reason="stop", input_tokens=1_000_000, output_tokens=1_000_000)
    openai_llm = OpenAIJsonLLM(FakeChat())
    anthropic_llm = SimpleNamespace(price_input_per_mtok=1.0, price_output_per_mtok=5.0)
    assert reply_cost(reply, openai_llm) == pytest.approx(
        s.triage_openai_price_input_per_mtok + s.triage_openai_price_output_per_mtok)
    assert reply_cost(reply, anthropic_llm) == pytest.approx(6.0)  # giá của chính llm được dùng, không phải giá chung


def test_cached_input_is_ten_times_cheaper_and_cache_writes_cost_more() -> None:
    llm = SimpleNamespace(price_input_per_mtok=1.0, price_output_per_mtok=0.0)
    plain = LLMReply(text="", model="m", stop_reason=None, input_tokens=1_000_000)
    cached = LLMReply(text="", model="m", stop_reason=None, cache_read_input_tokens=1_000_000)
    written = LLMReply(text="", model="m", stop_reason=None, cache_creation_input_tokens=1_000_000)
    assert reply_cost(cached, llm) == pytest.approx(reply_cost(plain, llm) / 10)
    assert reply_cost(written, llm) == pytest.approx(1.25)


# --- Anthropic vẫn đúng ---------------------------------------------------------------------------------------


def test_anthropic_request_still_has_schema_effort_and_no_temperature() -> None:
    seen: dict[str, Any] = {}

    def create(**kwargs: Any) -> Any:
        seen.update(kwargs)
        return SimpleNamespace(content=[SimpleNamespace(type="text", text="{}")], model="claude-haiku-5-5",
                               stop_reason="end_turn", usage=SimpleNamespace(input_tokens=3, output_tokens=2))

    llm = AnthropicJsonLLM(SimpleNamespace(messages=SimpleNamespace(create=create)), effort="high")
    reply = llm("SYS", "USER", SCHEMA)
    assert seen["output_config"] == {"format": {"type": "json_schema", "schema": SCHEMA}, "effort": "high"}
    assert "temperature" not in seen and reply.stop_reason == "end_turn"


# --- Chọn nhà cung cấp --------------------------------------------------------------------------------------------


def test_make_json_llm_picks_the_provider_and_rejects_unknown_ones() -> None:
    assert isinstance(make_json_llm("openai", client=FakeChat()), OpenAIJsonLLM)
    assert isinstance(make_json_llm("anthropic", client=object()), AnthropicJsonLLM)
    with pytest.raises(ValueError, match="không hợp lệ"):
        make_json_llm("gemini", client=object())
    with pytest.raises(ValueError, match="không hợp lệ"):
        direct.make_direct_llm("gemini", client=object())


def test_default_provider_is_anthropic_so_nothing_changes_without_opt_in() -> None:
    assert get_settings().triage_provider == "anthropic"
    assert get_settings().triage_extractor == "deterministic"


@pytest.mark.parametrize("key", ["", "sk-your-key-here"])
def test_openai_client_refuses_a_missing_or_placeholder_key(monkeypatch: pytest.MonkeyPatch, key: str) -> None:
    from src.services import llm as services

    monkeypatch.setattr(get_settings(), "openai_api_key", key)
    with pytest.raises(ValueError, match="OPENAI_API_KEY"):
        services.get_openai_triage_client()


def test_openai_client_is_built_from_the_real_key(monkeypatch: pytest.MonkeyPatch) -> None:
    from src.services import llm as services

    monkeypatch.setattr(get_settings(), "openai_api_key", "sk-real-looking-key")
    assert isinstance(services.get_openai_triage_client(), openai.OpenAI)


# --- Lỗi tạm thời ----------------------------------------------------------------------------------------------


def test_transient_errors_cover_both_sdks() -> None:
    names = {e.__module__.split(".")[0] + "." + e.__name__ for e in TRANSIENT_ERRORS}
    assert {"openai.RateLimitError", "openai.APIConnectionError", "openai.InternalServerError",
            "anthropic.RateLimitError", "anthropic.APIConnectionError", "anthropic.InternalServerError"} <= names
    assert issubclass(openai.APITimeoutError, TRANSIENT_ERRORS)


def _cluster_and_alert() -> tuple[dict[str, Any], dict[str, Any]]:
    cluster = {"cluster_id": "cl-shaw-1", "key": {"rule_id": "31101"}, "alert_count": 3, "first_ts": "t0",
               "last_ts": "t1", "reopen": False, "representative_doc_id": "d1", "split": "dev",
               "cluster_config_version": "v1", "suricata_signatures": []}
    alert = {"doc_id": "d1", "pseudonymized": True, "rule": {"id": "31101"}, "host": "HOST_1", "full_log": "x"}
    return cluster, alert


def test_baseline_a_on_gpt_6_luna_retries_transient_errors_then_returns_a_valid_verdict() -> None:
    answer = '{"label": "TP", "priority": "HIGH", "confidence": 0.9, "reasoning": "quét web"}'
    client = FakeChat(content=answer)
    calls = {"n": 0}
    real_create = client._create

    def flaky(**kwargs: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise _connection_error()
        return real_create(**kwargs)

    client.chat.completions.create = flaky
    llm = direct.OpenAIDirectLLM(client, effort="low")
    cluster, alert = _cluster_and_alert()
    outcome = direct.classify_cluster(cluster, alert, run_id="run-test-0001", llm=llm)
    assert (outcome.failed, outcome.attempts) == (False, 2)
    v = outcome.verdict
    assert (v["label"], v["priority"], v["model"]) == ("TP", "HIGH", "gpt-6-luna-2026-11-01")
    assert v["cost_usd"] > 0  # giá OpenAI được tính, không phải 0


def test_baseline_a_on_gpt_6_luna_gives_needs_evidence_after_three_bad_replies_and_never_a_label() -> None:
    llm = direct.OpenAIDirectLLM(FakeChat(content="không phải json"))
    cluster, alert = _cluster_and_alert()
    outcome = direct.classify_cluster(cluster, alert, run_id="run-test-0001", llm=llm)
    assert outcome.failed and outcome.verdict["label"] == "NEEDS_EVIDENCE"


def test_baseline_a_sends_the_same_prompt_to_both_providers() -> None:
    cluster, alert = _cluster_and_alert()
    sent: dict[str, Any] = {}
    chat = FakeChat()
    direct.classify_cluster(cluster, alert, run_id="run-test-0001", llm=direct.OpenAIDirectLLM(chat))
    sent["openai"] = [m["content"] for m in chat.kwargs["messages"]]
    seen: dict[str, Any] = {}

    def create(**kwargs: Any) -> Any:
        seen.update(kwargs)
        return SimpleNamespace(content=[SimpleNamespace(type="text", text="{}")], model="m", stop_reason="end_turn",
                               usage=SimpleNamespace(input_tokens=1, output_tokens=1))

    direct.classify_cluster(cluster, alert, run_id="run-test-0001", llm=direct.AnthropicDirectLLM(
        SimpleNamespace(messages=SimpleNamespace(create=create))))
    assert sent["openai"] == [seen["system"][0]["text"], seen["messages"][0]["content"]]
    assert chat.kwargs["response_format"]["json_schema"]["schema"] == seen["output_config"]["format"]["schema"]


def test_direct_cli_runs_only_the_requested_clusters(monkeypatch: pytest.MonkeyPatch, tmp_path, capsys) -> None:
    cluster, alert = _cluster_and_alert()
    other = {**cluster, "cluster_id": "cl-shaw-2"}
    clusters_file = tmp_path / "dev.jsonl"
    import json

    clusters_file.write_text("\n".join(json.dumps(c) for c in (cluster, other)) + "\n", encoding="utf-8")
    monkeypatch.setattr(direct, "load_alerts", lambda *_: {"d1": alert})
    with pytest.raises(SystemExit):  # cụm không có trong tập: báo lỗi, không bỏ qua im lặng
        direct.main(["--split", "dev", "--clusters", str(clusters_file), "--cluster", "cl-shaw-9", "--dry-run"])
    capsys.readouterr()
    assert direct.main(["--split", "dev", "--clusters", str(clusters_file), "--cluster", "cl-shaw-2", "--dry-run"]) == 0
    assert "1 cụm sẽ được gửi" in capsys.readouterr().out


# --- Local (vLLM, M7) -----------------------------------------------------------------------------------------


def test_local_request_has_strict_schema_but_no_effort_and_no_temperature() -> None:
    client = FakeChat(model="Qwen/Qwen2.5-7B-Instruct")
    llm = llm_clients.LocalJsonLLM(client, effort="high")  # effort bị bỏ qua: model mở không có
    reply = llm("sys", "user", SCHEMA)
    kw = client.kwargs
    assert kw["model"] == get_settings().triage_local_model
    assert "reasoning_effort" not in kw and "temperature" not in kw
    assert kw["response_format"]["json_schema"]["schema"] == SCHEMA
    assert (llm.provider, llm.effort) == ("local", None)
    assert reply.text == '{"x": "a"}' and reply_cost(reply, llm) == 0.0  # GPU của nhóm: không tính tiền API


def test_openai_still_sends_effort() -> None:
    client = FakeChat()
    OpenAIJsonLLM(client, effort="low")("s", "u", SCHEMA)
    assert client.kwargs["reasoning_effort"] == "low"


def test_make_json_llm_builds_local_and_points_the_client_at_vllm(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    class SpyOpenAI:
        def __init__(self, **kwargs: Any) -> None:
            seen.update(kwargs)

    monkeypatch.setattr(openai, "OpenAI", SpyOpenAI)
    llm = make_json_llm("local")
    assert isinstance(llm, llm_clients.LocalJsonLLM)
    assert seen["base_url"] == get_settings().triage_local_base_url and seen["api_key"] == "EMPTY"
    # vLLM treo không được giữ khóa của TriageService tới 600 giây x 2 retry (mặc định của SDK).
    assert seen["timeout"] == LOCAL_TIMEOUT_S <= 30 and seen["max_retries"] == 0


def test_local_is_a_known_provider_but_unknown_ones_still_fail() -> None:
    assert "local" in llm_clients.PROVIDERS
    with pytest.raises(ValueError, match="không hợp lệ"):
        make_json_llm("llama-cloud")


def test_baseline_a_runs_on_local_model_and_rejects_unknown_provider() -> None:
    """28/11: A chạy trên cùng model local với C / D để so công bằng; provider lạ vẫn báo lỗi rõ."""
    assert isinstance(direct.make_direct_llm("local", client=object()), direct.LocalDirectLLM)
    with pytest.raises(ValueError, match="baseline A"):
        direct.make_direct_llm("ollama")
