"""Dependency: `TriageService` dựng một lần (nạp cụm, CMDB, policy), dùng chung cho mọi request."""

from __future__ import annotations

import logging
import threading
from functools import lru_cache

from fastapi import Depends, HTTPException, status

from src.api.core.deps import get_connection
from src.api.triage.repository import PostgresTriageRepository, TriageRepository
from src.api.triage.service import TriageService
from src.config import Settings, get_settings
from src.services.cost_guard import CostGuard, load_budget

logger = logging.getLogger("alertsense.triage")
_lock = threading.Lock()
_service: TriageService | None = None


def build_service(settings: Settings) -> TriageService:
    from dotenv import load_dotenv

    from src.agents.triage.environment import build_environment, make_cmdb
    from src.agents.triage.llm_facts import build_fact_extractor
    from src.tools.opensearch_store import open_alert_store

    load_dotenv()  # ALERTSENSE_PSEUDONYM_KEY: CMDB giả lập dùng cùng khoá giả danh với ingest
    store = open_alert_store(settings.triage_norm_dir, settings.triage_clusters_path)  # ALERTSENSE_ALERT_STORE
    # Nạp alert ngay lúc dựng: nếu để tool nạp lười, lần gọi đầu đọc cả kịch bản trong khung timeout 5 giây của
    # run() và câu hỏi thành TIMEOUT / UNRESOLVED.
    store.preload()
    # TRIAGE_EXTRACTOR (mặc định deterministic) và TRIAGE_PROVIDER chọn bộ trích; thiếu khoá LLM thì raise ngay lúc dựng.
    extractor = build_fact_extractor(settings.triage_extractor, settings.triage_provider)
    cmdb = make_cmdb()  # có danh sách host ↔ IP của dev: cùng is_approved_resolver với CLI và harness
    env = build_environment(store, cmdb=cmdb, norm_dir=settings.triage_norm_dir, fact_extractor=extractor)
    return TriageService(env, store, cmdb=cmdb)


def get_triage_service(settings: Settings = Depends(get_settings)) -> TriageService:
    global _service
    if _service is None:
        with _lock:
            if _service is None:
                try:
                    _service = build_service(settings)
                except (RuntimeError, ValueError, OSError) as exc:
                    # Thiếu data/normalized, file cụm, khoá giả danh hoặc tool. Chi tiết (có đường dẫn trên máy chủ)
                    # chỉ ghi log; người gọi nhận thông báo chung. Không cache lỗi: sửa dữ liệu xong gọi lại là được.
                    logger.error("không dựng được TriageService: %s", exc)
                    raise HTTPException(
                        status.HTTP_503_SERVICE_UNAVAILABLE,
                        "Chưa sẵn sàng triage: thiếu dữ liệu đã chuẩn hóa, file cụm, khoá giả danh hoặc khoá LLM (xem log máy chủ)",
                    ) from exc
    return _service


def get_triage_repository(conn=Depends(get_connection)) -> TriageRepository:
    return PostgresTriageRepository(conn)


@lru_cache(maxsize=8)
def _budget(path: str, override: float | None) -> tuple[float | None, str]:
    """Đọc config/llm_budget.yaml một lần (log "không giới hạn" một lần) cho mỗi cặp (file, biến môi trường)."""
    return load_budget(path, override=override)


def get_cost_guard(
    settings: Settings = Depends(get_settings), repo: TriageRepository = Depends(get_triage_repository)
) -> CostGuard:
    """C6.2: guard dựng mỗi request vì chi phí đã tiêu đọc qua kết nối DB của request (tổng verdicts.cost_usd hôm nay)."""
    try:
        limit, tz = _budget(settings.llm_budget_path, settings.llm_daily_usd_limit)
    except ValueError as exc:  # file ngân sách sai: không chạy LLM với ngân sách không rõ
        logger.error("config ngân sách LLM sai: %s", exc)
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "Cấu hình ngân sách LLM sai (xem log máy chủ)"
        ) from exc
    return CostGuard(limit, tz, repo.llm_cost_since)
