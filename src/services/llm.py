"""Cascade LLM router — model rẻ cho việc rẻ, model mạnh cho việc mạnh.

Vì sao tồn tại: template cũ dùng MỘT model cho mọi việc — đội nào cũng
đốt gpt-4o để classify query (bài học cost-management + good practice
router 2 tầng). `get_llm(task_type)` là điểm duy nhất quyết định model:

- "classify": model rẻ (gpt-4o-mini) — reason node, routing, guardrail mềm
- "generate": model mạnh (gpt-4o) — sinh câu trả lời cuối
- "judge":    model KHÁC generator — tránh self-preference bias khi tự
              chấm điểm (bài học team 002 DevCoach: judge phải tách khỏi
              generator, nếu không eval sẽ tự khen chính nó)

Đổi model = đổi 1 dòng .env, không sửa code.
"""

from typing import Literal

import anthropic
import openai
from langchain_anthropic import ChatAnthropic
from langchain_openai import ChatOpenAI

from src.config import get_settings

LOCAL_TIMEOUT_S = 30.0  # một lời gọi tới server vLLM cục bộ; quá hạn thì ném APITimeoutError (Classifier / extractor thử lại)

TaskType = Literal["classify", "generate", "judge"]

_TASK_TO_SETTING = {
    "classify": "model_classify",
    "generate": "model_generate",
    "judge": "model_judge",
}


def get_llm(task_type: TaskType = "generate") -> ChatOpenAI:
    """Trả về LLM phù hợp với loại task (cascade router).

    Args:
        task_type: "classify" | "generate" | "judge".

    Raises:
        ValueError: nếu cấu hình để judge trùng model generate — đánh mất
            tính khách quan của eval (fail loudly, không fallback im lặng).
    """
    settings = get_settings()

    if task_type == "judge" and settings.model_judge == settings.model_generate:
        raise ValueError(
            "MODEL_JUDGE phải khác MODEL_GENERATE — judge trùng generator "
            "gây self-preference bias (xem team 002 RCA về eval tự khen). "
            "Sửa MODEL_JUDGE trong .env."
        )

    model_name = getattr(settings, _TASK_TO_SETTING[task_type])
    # Judge cần temperature thấp để chấm điểm ổn định, không sáng tạo.
    temperature = 0.0 if task_type in ("classify", "judge") else settings.llm_temperature

    return ChatOpenAI(
        model=model_name,
        api_key=settings.openai_api_key,
        temperature=temperature,
    )


TriageRole = Literal["triage", "draft"]


def _triage_key() -> str:
    settings = get_settings()
    if not settings.anthropic_api_key:
        raise ValueError("Thiếu ANTHROPIC_API_KEY — đặt trong .env, hoặc inject LLM giả khi test.")
    return settings.anthropic_api_key


def get_triage_llm(role: TriageRole = "triage") -> ChatAnthropic:
    """LLM (LangChain) cho luồng triage AlertSense trên LangGraph.

    - "triage": Haiku — Planner, Fact Extractor, Classifier. Mọi cấu hình A/R/C/D dùng chung
      model và effort này để ablation công bằng.
    - "draft": Sonnet — chỉ dùng offline (soạn nháp template, gợi ý sửa policy),
      KHÔNG được gọi trong luồng triage.

    Không đặt temperature: Haiku 5.5 chỉ nhận giá trị mặc định và API 2026-10-21 trả 400 khi
    request có temperature (langchain-anthropic không tự chặn với Haiku). Độ sâu suy luận
    điều khiển bằng `triage_effort`.

    Tách khỏi `get_llm` để template (ReAct/RAG, OpenAI) vẫn chạy nguyên.

    Raises:
        ValueError: thiếu ANTHROPIC_API_KEY (fail loudly, không fallback im lặng).
            Test của luồng triage phải inject LLM giả thay vì gọi hàm này.
    """
    settings = get_settings()
    model_name = settings.model_triage if role == "triage" else settings.model_triage_draft
    return ChatAnthropic(
        model=model_name,
        api_key=_triage_key(),
        reasoning_effort=settings.triage_effort,
    )


def get_triage_client() -> anthropic.Anthropic:
    """Client Anthropic SDK cho lời gọi đơn lẻ (baseline A): structured output qua output_config.

    SDK tự retry 429 / 5xx / lỗi mạng (mặc định 2 lần).
    """
    return anthropic.Anthropic(api_key=_triage_key())


def get_openai_triage_client() -> openai.OpenAI:
    """Client OpenAI SDK cho luồng triage (GPT-6 Luna), cùng vai với `get_triage_client` của Anthropic.

    Dùng OPENAI_API_KEY của template; thiếu hoặc còn giá trị mẫu của .env.example thì raise ngay để lỗi không
    lộ ra muộn thành 401 giữa lúc chạy.
    """
    key = get_settings().openai_api_key
    if not key or key.startswith("sk-your-"):
        raise ValueError("Thiếu OPENAI_API_KEY thật — đặt trong .env, hoặc inject LLM giả khi test.")
    return openai.OpenAI(api_key=key)


def get_local_triage_client() -> openai.OpenAI:
    """Client OpenAI SDK trỏ vào server vLLM cục bộ (provider `local`, M7). Không cần khoá thật."""
    s = get_settings()
    # Không dùng mặc định của SDK (600 giây + 2 retry): vLLM treo sẽ giữ khóa của TriageService và chặn mọi lượt triage.
    return openai.OpenAI(base_url=s.triage_local_base_url, api_key=s.triage_local_api_key or "EMPTY",
                         timeout=LOCAL_TIMEOUT_S, max_retries=0)
