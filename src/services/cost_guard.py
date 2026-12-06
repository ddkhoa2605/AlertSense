"""Trần chi phí LLM theo ngày (C6.2).

`CostGuard` trả lời một câu: hôm nay (theo giờ địa phương, mốc 00:00) còn được gọi LLM không. Chi phí đã tiêu do
người gọi đưa vào (`spent_since(mốc) -> USD`, ở API là tổng `verdicts.cost_usd` từ mốc đó), nên module này không đọc DB,
không gọi LLM và test được bằng đồng hồ giả. Vượt trần thì API chạy pipeline bằng bộ trích tất định và routing gắn
`cost_cap` (docs/routing.md). Cấu hình: `config/llm_budget.yaml`, ghi đè bằng biến môi trường `LLM_DAILY_USD_LIMIT`.

Kiểm trước mỗi lần triage, không chặn giữa chừng: lần triage cuối còn ngân sách có thể vượt trần một chút (tối đa
chi phí của một cụm), lần sau thì bị chặn.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

logger = logging.getLogger("alertsense.cost_guard")

DEFAULT_BUDGET_PATH = Path("config/llm_budget.yaml")
DEFAULT_TIMEZONE = "Asia/Ho_Chi_Minh"


def _zone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        # Windows không có CSDL múi giờ của hệ điều hành: cần gói tzdata (requirements.txt).
        raise ValueError(f"múi giờ không hợp lệ: {name!r} (Windows cần `pip install tzdata`)") from exc


def _limit(value: object, source: str) -> float | None:
    """≤ 0 hoặc thiếu = không giới hạn (None). Bool không phải số (YAML `yes` / `true`)."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{source}: daily_usd_limit phải là số USD, nhận {value!r}")
    if value < 0:
        raise ValueError(f"{source}: daily_usd_limit không được âm ({value})")
    return float(value) or None


def load_budget(path: str | Path = DEFAULT_BUDGET_PATH, *, override: float | None = None) -> tuple[float | None, str]:
    """(trần USD / ngày hoặc None = không giới hạn, múi giờ IANA). `override` (biến môi trường) thắng giá trị trong file.

    Thiếu file thì không giới hạn và ghi log cảnh báo; file sai thì raise ValueError (không chạy với ngân sách lạ).
    """
    path = Path(path)
    doc: dict = {}
    if path.is_file():
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        if loaded is not None and not isinstance(loaded, dict):
            raise ValueError(f"{path}: phải là mapping YAML")
        doc = loaded or {}
    tz = str(doc.get("timezone") or DEFAULT_TIMEZONE)
    _zone(tz)
    if override is not None:
        source, limit = "LLM_DAILY_USD_LIMIT", _limit(override, "LLM_DAILY_USD_LIMIT")
    else:
        source = str(path) if path.is_file() else f"{path} (không có file)"
        limit = _limit(doc.get("daily_usd_limit"), str(path))
    if limit is None:
        logger.warning("chi phí LLM không giới hạn theo ngày (nguồn: %s)", source)
    return limit, tz


class CostGuard:
    def __init__(
        self,
        limit_usd: float | None,
        tz: str,
        spent_since: Callable[[datetime], float],
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        self.limit_usd = limit_usd if limit_usd and limit_usd > 0 else None
        self.tz = _zone(tz)
        self._spent_since = spent_since
        self._now = now

    def day_start(self) -> datetime:
        """00:00 hôm nay theo giờ địa phương (có tzinfo), tính lại mỗi lần gọi: guard sống qua nửa đêm vẫn đúng."""
        now = self._now()
        if now.tzinfo is None:
            raise ValueError("đồng hồ phải trả datetime có timezone")
        local = now.astimezone(self.tz)
        return local.replace(hour=0, minute=0, second=0, microsecond=0)

    def spent_today(self) -> float:
        return float(self._spent_since(self.day_start()))

    def remaining(self) -> float | None:
        """USD còn được tiêu hôm nay; None = không giới hạn."""
        if self.limit_usd is None:
            return None
        return max(0.0, self.limit_usd - self.spent_today())

    def allow_llm(self) -> bool:
        """False khi chi phí hôm nay ≥ trần (đúng bằng trần cũng là hết)."""
        if self.limit_usd is None:
            return True
        return self.spent_today() < self.limit_usd
