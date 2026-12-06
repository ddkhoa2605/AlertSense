"""Lời gọi LLM một lượt trả JSON theo schema, cho ba nhà cung cấp: Anthropic (Haiku), OpenAI (GPT-6 Luna) và "local" (model mở trên vLLM, M7).

Dùng chung cho baseline A (`baselines/direct.py`, chỉ hai nhà cung cấp đầu) và Fact Extractor / Classifier bằng LLM
(`llm_facts.py`, `classifier.py`). Các bên cùng quy ước:
- Không gửi temperature / top_p / top_k (R18). Núm điều chỉnh là effort, lấy từ `triage_effort`.
- Đầu ra ép theo JSON Schema (structured output); code vẫn kiểm lại, không tin schema.
- Lỗi tạm thời (429, 5xx, mạng) gom vào `TRANSIENT_ERRORS` để người gọi thử lại; hết lượt thì người gọi xử lý.
- Khoá lấy từ `.env` qua `src/services/llm.py`; thiếu khoá thì raise ngay, không fallback im lặng.

Chuẩn hóa về `LLMReply` để phần phía trên không phải biết nhà cung cấp: `stop_reason` là "refusal" / "max_tokens" /
phần còn lại; token cache đọc tính vào `cache_read_input_tokens` (OpenAI: `input_tokens` đã trừ phần cache để công thức
giá ở `reply_cost` giống nhau).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import wraps
from typing import Any, Literal, Protocol

import anthropic
import openai

from src.config import get_settings
from src.observability.trace import trace_llm

Provider = Literal["anthropic", "openai", "local"]
PROVIDERS: tuple[str, ...] = ("anthropic", "openai", "local")
MAX_TOKENS = 4096

# Lỗi tạm thời của cả hai SDK. `openai.APITimeoutError` là lớp con của `openai.APIConnectionError`.
TRANSIENT_ERRORS: tuple[type[Exception], ...] = (
    anthropic.RateLimitError,
    anthropic.APIConnectionError,
    anthropic.InternalServerError,
    openai.RateLimitError,
    openai.APIConnectionError,
    openai.InternalServerError,
)


@dataclass
class LLMReply:
    text: str | None
    model: str
    stop_reason: str | None
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_input_tokens: int = 0
    cache_read_input_tokens: int = 0


class JsonLLM(Protocol):
    """Lớp gọi LLM. Bản thật: AnthropicJsonLLM / OpenAIJsonLLM; test inject bản giả (mock-first)."""

    provider: str
    model: str
    effort: str | None
    price_input_per_mtok: float
    price_output_per_mtok: float

    def __call__(self, system: str, user: str, schema: Mapping[str, Any]) -> LLMReply: ...


def reply_cost(reply: LLMReply, llm: Any) -> float:
    """USD của một lời gọi theo giá của chính `llm` (mỗi nhà cung cấp một bảng giá). Cache ghi 1,25 × và cache đọc
    0,1 × giá input: đúng với Anthropic; OpenAI Luna ghi cache 1,25 × (0,125 / 0,10) và đọc 0,1 × (0,01 / 0,10)."""
    s = get_settings()
    price_in = getattr(llm, "price_input_per_mtok", s.triage_price_input_per_mtok)
    price_out = getattr(llm, "price_output_per_mtok", s.triage_price_output_per_mtok)
    tokens_in = reply.input_tokens + 1.25 * reply.cache_creation_input_tokens + 0.1 * reply.cache_read_input_tokens
    return (tokens_in * price_in + reply.output_tokens * price_out) / 1e6


def _traced_call(
    fn: Callable[[JsonLLM, str, str, Mapping[str, Any]], LLMReply],
) -> Callable[[JsonLLM, str, str, Mapping[str, Any]], LLMReply]:
    @wraps(fn)
    def wrapped(self: JsonLLM, system: str, user: str, schema: Mapping[str, Any]) -> LLMReply:
        with trace_llm(
            "triage_json_llm",
            model=self.model,
            prompt={"redacted": True},
            metadata={"provider": self.provider},
        ) as trace:
            reply = fn(self, system, user, schema)
            trace.update(
                output={"stop_reason": reply.stop_reason},
                usage={
                    "input": reply.input_tokens,
                    "output": reply.output_tokens,
                    "cache_creation_input_tokens": reply.cache_creation_input_tokens,
                    "cache_read_input_tokens": reply.cache_read_input_tokens,
                },
                cost_usd=reply_cost(reply, self),
            )
        return reply

    return wrapped


class AnthropicJsonLLM:
    """Messages API với structured output (`output_config.format`) và effort."""

    provider = "anthropic"

    def __init__(
        self,
        client: anthropic.Anthropic | None = None,
        *,
        model: str | None = None,
        effort: str | None = None,
        max_tokens: int = MAX_TOKENS,
    ) -> None:
        settings = get_settings()
        if client is None:
            from src.services.llm import get_triage_client

            client = get_triage_client()
        self.client = client
        self.model = model or settings.model_triage
        self.effort = effort or settings.triage_effort
        self.max_tokens = max_tokens
        self.price_input_per_mtok = settings.triage_price_input_per_mtok
        self.price_output_per_mtok = settings.triage_price_output_per_mtok

    @_traced_call
    def __call__(self, system: str, user: str, schema: Mapping[str, Any]) -> LLMReply:
        response = self.client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            messages=[{"role": "user", "content": user}],
            output_config={"format": {"type": "json_schema", "schema": dict(schema)}, "effort": self.effort},
        )
        text = next((b.text for b in response.content if b.type == "text"), None)
        usage = response.usage
        return LLMReply(
            text=text,
            model=response.model,
            stop_reason=response.stop_reason,
            input_tokens=usage.input_tokens or 0,
            output_tokens=usage.output_tokens or 0,
            cache_creation_input_tokens=getattr(usage, "cache_creation_input_tokens", 0) or 0,
            cache_read_input_tokens=getattr(usage, "cache_read_input_tokens", 0) or 0,
        )


class OpenAIJsonLLM:
    """Chat Completions với `response_format = json_schema` (strict) và `reasoning_effort`.

    GPT-6 Luna chỉ cho gọi hàm ở Chat Completions khi effort = none; ở đây không dùng tool nên không ảnh hưởng.
    Không gửi temperature (trang model không nói rõ có nhận hay không; không gửi thì luôn an toàn).
    """

    provider = "openai"
    sends_effort = True  # "local" (vLLM) không nhận reasoning_effort
    extra_request: Mapping[str, Any] = {}

    def __init__(
        self,
        client: openai.OpenAI | None = None,
        *,
        model: str | None = None,
        effort: str | None = None,
        max_tokens: int = MAX_TOKENS,
    ) -> None:
        settings = get_settings()
        if client is None:
            from src.services.llm import get_openai_triage_client

            client = get_openai_triage_client()
        self.client = client
        self.model = model or settings.model_triage_openai
        self.effort = effort or settings.triage_effort
        self.max_tokens = max_tokens
        self.price_input_per_mtok = settings.triage_openai_price_input_per_mtok
        self.price_output_per_mtok = settings.triage_openai_price_output_per_mtok

    @_traced_call
    def __call__(self, system: str, user: str, schema: Mapping[str, Any]) -> LLMReply:
        extra: dict[str, Any] = {"reasoning_effort": self.effort} if self.sends_effort else {}
        extra.update(self.extra_request)
        response = self.client.chat.completions.create(
            model=self.model,
            max_completion_tokens=self.max_tokens,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            response_format={
                "type": "json_schema",
                "json_schema": {"name": "triage_answer", "strict": True, "schema": dict(schema)},
            },
            **extra,
        )
        choice = response.choices[0]
        message = choice.message
        if getattr(message, "refusal", None) or choice.finish_reason == "content_filter":
            stop = "refusal"
        elif choice.finish_reason == "length":
            stop = "max_tokens"
        else:
            stop = choice.finish_reason
        usage = response.usage
        cached = int(getattr(getattr(usage, "prompt_tokens_details", None), "cached_tokens", 0) or 0)
        prompt = int(getattr(usage, "prompt_tokens", 0) or 0)
        return LLMReply(
            text=message.content,
            model=response.model,
            stop_reason=stop,
            input_tokens=max(prompt - cached, 0),
            output_tokens=int(getattr(usage, "completion_tokens", 0) or 0),
            cache_read_input_tokens=cached,
        )


class LocalJsonLLM(OpenAIJsonLLM):
    """Model mở (7–8B) chạy trên server vLLM tương thích OpenAI (M7). Cùng yêu cầu và cùng cách đọc phản hồi như
    `OpenAIJsonLLM`, khác ở: `base_url` / tên model / giá lấy từ `triage_local_*`; không gửi `reasoning_effort` (model
    mở không có); JSON Schema được vLLM ép bằng guided decoding, code vẫn kiểm lại như với hai nhà cung cấp kia."""

    provider = "local"
    sends_effort = False
    # Model có chế độ suy nghĩ (Qwen3 / Qwen3.5): tắt để trả JSON ngay, nhanh và không tiêu token vào phần suy nghĩ ẩn.
    # Model không hỗ trợ khoá này thì vLLM bỏ qua.
    extra_request: Mapping[str, Any] = {"extra_body": {"chat_template_kwargs": {"enable_thinking": False}}}

    def __init__(
        self,
        client: openai.OpenAI | None = None,
        *,
        model: str | None = None,
        effort: str | None = None,  # nhận cho cùng chữ ký; không dùng
        max_tokens: int = MAX_TOKENS,
    ) -> None:
        settings = get_settings()
        if client is None:
            from src.services.llm import get_local_triage_client

            client = get_local_triage_client()
        self.client = client
        self.model = model or settings.triage_local_model
        self.effort = None
        self.max_tokens = max_tokens
        self.price_input_per_mtok = settings.triage_local_price_input_per_mtok
        self.price_output_per_mtok = settings.triage_local_price_output_per_mtok


def make_json_llm(
    provider: str | None = None, *, client: Any = None, **kwargs: Any
) -> AnthropicJsonLLM | OpenAIJsonLLM | LocalJsonLLM:
    """LLM của nhà cung cấp đã chọn (mặc định `triage_provider`). Nhà cung cấp lạ là lỗi, không đoán."""
    provider = provider or get_settings().triage_provider
    if provider == "anthropic":
        return AnthropicJsonLLM(client, **kwargs)
    if provider == "openai":
        return OpenAIJsonLLM(client, **kwargs)
    if provider == "local":
        return LocalJsonLLM(client, **kwargs)
    raise ValueError(f"nhà cung cấp LLM {provider!r} không hợp lệ, chọn một trong {PROVIDERS}")
