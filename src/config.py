from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # App
    app_name: str = "AI20K Agent"
    app_env: Literal["development", "production", "test"] = "development"
    app_port: int = Field(default=8000, ge=1, le=65535)
    app_host: str = "0.0.0.0"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    cors_origins: str = "http://localhost:3000"

    # LLM — cascade router: mỗi task type một model (bài học cost-management:
    # không đốt model mạnh cho việc classify). Judge PHẢI khác model generator
    # để tránh self-preference bias (bài học team 002 — eval judge riêng).
    openai_api_key: str = ""
    model_name: str = "gpt-4o"  # legacy alias cho model_generate
    model_classify: str = "gpt-4o-mini"  # cheap: classify / route / quyết định tool
    model_generate: str = "gpt-4o"  # strong: sinh câu trả lời cuối
    model_judge: str = "gpt-4o-mini"  # judge: khác model_generate mặc định
    llm_temperature: float = Field(default=0.7, ge=0.0, le=2.0)

    # LLM cho luồng triage AlertSense (src/agents/triage) — Claude.
    # Haiku: Planner, Fact Extractor, Classifier, baseline A (cùng model, cùng effort để ablation công bằng).
    # Sonnet: chỉ dùng offline để soạn nháp template / gợi ý sửa policy, không nằm trong luồng triage.
    # KHÔNG gửi temperature / top_p / top_k: Haiku 5.5 chỉ nhận giá trị mặc định, và API version
    # 2026-10-21 (SDK anthropic 2.x) trả 400 khi request có các trường này với mọi model.
    # Núm điều chỉnh còn lại là effort (output_config.effort); mặc định của Haiku 5.5 là "medium".
    anthropic_api_key: str = ""
    model_triage: str = "claude-haiku-5-5"
    model_triage_draft: str = "claude-sonnet-5-5"
    triage_effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    # Giá USD / 1 triệu token của model_triage (prompt ≤ 100K token), để ghi Verdict.cost_usd.
    # Cập nhật khi đổi model; nguồn: bảng giá Claude API (Haiku 5.5: 0,10 / 0,50).
    triage_price_input_per_mtok: float = Field(default=0.10, ge=0.0)
    triage_price_output_per_mtok: float = Field(default=0.50, ge=0.0)

    # Nhà cung cấp LLM cho triage: "anthropic" (Haiku, mặc định) hoặc "openai" (GPT-6 Luna) chạy song song để so sánh.
    # Cùng effort (`triage_effort`), cùng prompt, cùng hợp đồng đầu ra; không gửi temperature ở cả hai bên.
    # Tên model GPT-6 Luna: `gpt-6-luna` (developers.openai.com/api/docs/models/gpt-6-luna, kiểm 19/11/2026).
    # Khoá dùng chung `openai_api_key` ở trên.
    triage_provider: Literal["anthropic", "openai", "local"] = "anthropic"
    model_triage_openai: str = "gpt-6-luna"
    triage_openai_price_input_per_mtok: float = Field(default=0.10, ge=0.0)  # bảng giá OpenAI, Standard
    triage_openai_price_output_per_mtok: float = Field(default=0.50, ge=0.0)
    # Provider "local" (M7): server vLLM tương thích OpenAI (`vllm serve <model> --port 8001`) chạy model mở 7–8B.
    # Cùng prompt và hợp đồng đầu ra; vLLM ép JSON Schema bằng guided decoding. Chi phí API = 0 (GPU của nhóm).
    triage_local_base_url: str = "http://localhost:8001/v1"
    triage_local_model: str = "Qwen/Qwen2.5-7B-Instruct"
    triage_local_api_key: str = "EMPTY"  # vLLM không kiểm khoá trừ khi bật --api-key
    triage_local_price_input_per_mtok: float = Field(default=0.0, ge=0.0)
    triage_local_price_output_per_mtok: float = Field(default=0.0, ge=0.0)

    # Bộ trích Fact Extractor của pipeline: "deterministic" (mặc định, không gọi LLM), "llm" (LLM chọn giá trị slot
    # từ ledger), "llm-checked" (như llm nhưng lệch với bộ trích tất định thì slot UNRESOLVED).
    triage_extractor: Literal["deterministic", "llm", "llm-checked"] = "deterministic"
    # Classifier cho cụm NGOÀI family (OUT_OF_SCOPE), dùng khi chạy eval: "auto" (mặc định, giữ hành vi cũ: bộ trích tất định thì không
    # gọi LLM, bộ trích LLM đã bật thì Classifier dùng chung LLM đó), "on" (luôn gọi LLM của `triage_provider`, dùng LLM của bộ trích
    # nếu có), "off" (không bao giờ gọi LLM, cụm ra NEEDS_EVIDENCE). Classifier luôn không gợi ý đóng (R22).
    triage_classifier: Literal["auto", "on", "off"] = "auto"
    # Skill cho model local (M7b): "on" chèn prompts/skills/* vào system prompt của Fact Extractor và Classifier.
    triage_skills: Literal["off", "on"] = "off"

    # Langfuse self-hosted (D1.4).
    langfuse_host: str = "http://localhost:3100"
    langfuse_public_key: str = ""
    langfuse_secret_key: SecretStr = SecretStr("")

    # Trần chi phí LLM theo ngày (C6.2, src/services/cost_guard.py): file cấu hình và ghi đè bằng LLM_DAILY_USD_LIMIT.
    # None = theo file; 0 = không giới hạn. Vượt trần thì triage không gọi LLM, cụm vào Tier-1 với rule cost_cap.
    llm_budget_path: str = "config/llm_budget.yaml"
    llm_daily_usd_limit: float | None = Field(default=None, ge=0.0)

    # Agent loop — escape hatch chống loop vô hạn (bài học team 011:
    # luôn phải có một đường tới END dù LLM cứ đòi gọi tool mãi)
    agent_max_iterations: int = Field(default=8, ge=1, le=50)

    # Database
    database_url: str = "sqlite:///./data/app.db"

    # API AlertSense (C1.2): JWT HS256. Bí mật ≥ 32 byte, đặt trong .env, không commit.
    # Để trống thì đăng nhập trả 503 (fail closed), không có giá trị mặc định dùng được.
    jwt_secret: SecretStr = SecretStr("")
    jwt_ttl_minutes: int = Field(default=60, ge=5, le=24 * 60)

    # Triage qua API: đọc dữ liệu đã qua guard (B1.3) và cụm (B1.4); kết quả lưu Postgres (C2.1).
    triage_norm_dir: str = "data/normalized"
    triage_clusters_path: str = "clusters/dev.jsonl"

    # Vector Store
    chroma_persist_dir: str = "./data/chroma"


@lru_cache
def get_settings() -> Settings:
    return Settings()
