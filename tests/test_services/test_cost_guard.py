"""C6.2: trần chi phí LLM theo ngày (`src/services/cost_guard.py`). Đồng hồ giả, không DB, không LLM."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from src.services.cost_guard import DEFAULT_TIMEZONE, CostGuard, load_budget

HCM = "Asia/Ho_Chi_Minh"
REPO_BUDGET = Path(__file__).resolve().parents[2] / "config" / "llm_budget.yaml"


class Ledger:
    """Chi phí verdict theo thời điểm ghi; `since(ts)` như `llm_cost_since` của repository."""

    def __init__(self, entries: list[tuple[datetime, float]]):
        self.entries = entries
        self.asked: list[datetime] = []

    def since(self, ts: datetime) -> float:
        self.asked.append(ts)
        return sum(cost for at, cost in self.entries if at >= ts)


def _clock(iso: str):
    return lambda: datetime.fromisoformat(iso)


def _guard(limit, entries, now_iso: str) -> tuple[CostGuard, Ledger]:
    ledger = Ledger(entries)
    return CostGuard(limit, HCM, ledger.since, now=_clock(now_iso)), ledger


NOON = "2026-11-23T05:00:00+00:00"  # 12:00 giờ Việt Nam
TODAY = datetime(2026, 11, 23, 1, 0, tzinfo=UTC)  # 08:00 giờ Việt Nam cùng ngày


def test_under_limit_allows_llm_and_reports_remaining():
    guard, _ = _guard(2.0, [(TODAY, 0.5), (TODAY, 0.25)], NOON)

    assert guard.allow_llm() is True
    assert guard.remaining() == pytest.approx(1.25)


def test_over_limit_blocks_llm():
    guard, _ = _guard(2.0, [(TODAY, 1.5), (TODAY, 0.75)], NOON)

    assert guard.allow_llm() is False
    assert guard.remaining() == 0.0


def test_exactly_at_limit_blocks_llm():
    guard, _ = _guard(2.0, [(TODAY, 1.0), (TODAY, 1.0)], NOON)

    assert guard.allow_llm() is False and guard.remaining() == 0.0


def test_day_starts_at_local_midnight_not_utc():
    """23:30 UTC ngày 22 là 06:30 ngày 23 giờ Việt Nam: chi phí lúc đó tính vào hôm nay."""
    early = datetime(2026, 11, 22, 23, 30, tzinfo=UTC)
    guard, ledger = _guard(2.0, [(early, 2.0)], NOON)

    assert guard.allow_llm() is False
    assert ledger.asked[-1] == datetime(2026, 11, 23, tzinfo=ZoneInfo(HCM))
    assert ledger.asked[-1] == datetime(2026, 11, 22, 17, 0, tzinfo=UTC)


def test_budget_resets_after_local_midnight():
    """Hôm qua tiêu hết ngân sách; qua 00:00 giờ Việt Nam (17:00 UTC) thì được gọi LLM lại."""
    yesterday = datetime(2026, 11, 22, 10, 0, tzinfo=UTC)  # 17:00 ngày 22 giờ Việt Nam
    entries = [(yesterday, 5.0)]
    before, _ = _guard(2.0, entries, "2026-11-22T16:59:00+00:00")  # 23:59 ngày 22
    after, _ = _guard(2.0, entries, "2026-11-22T17:00:00+00:00")  # 00:00 ngày 23

    assert before.allow_llm() is False
    assert after.allow_llm() is True and after.remaining() == pytest.approx(2.0)


def test_same_guard_follows_the_clock_across_midnight():
    """Guard sống lâu (một tiến trình API) tính lại mốc ngày mỗi lần hỏi, không giữ mốc lúc dựng."""
    now = [datetime(2026, 11, 22, 16, 59, tzinfo=UTC)]
    ledger = Ledger([(datetime(2026, 11, 22, 10, 0, tzinfo=UTC), 5.0)])
    guard = CostGuard(2.0, HCM, ledger.since, now=lambda: now[0])

    assert guard.allow_llm() is False
    now[0] += timedelta(minutes=1)
    assert guard.allow_llm() is True


@pytest.mark.parametrize("limit", [None, 0, 0.0])
def test_no_cap_always_allows_and_never_reads_spend(limit):
    guard, ledger = _guard(limit, [(TODAY, 999.0)], NOON)

    assert guard.allow_llm() is True and guard.remaining() is None
    assert ledger.asked == []


def test_naive_clock_is_rejected():
    guard = CostGuard(2.0, HCM, lambda ts: 0.0, now=lambda: datetime(2026, 11, 23, 12, 0))
    with pytest.raises(ValueError, match="timezone"):
        guard.allow_llm()


def test_unknown_timezone_is_rejected():
    with pytest.raises(ValueError, match="Mars/Olympus"):
        CostGuard(2.0, "Mars/Olympus", lambda ts: 0.0)


# ----------------------------------------------------------------- load_budget
def test_load_budget_reads_repo_config():
    limit, tz = load_budget(REPO_BUDGET)

    assert (limit, tz) == (2.0, HCM)


def test_load_budget_missing_file_means_no_cap(tmp_path, caplog):
    limit, tz = load_budget(tmp_path / "nope.yaml")

    assert (limit, tz) == (None, DEFAULT_TIMEZONE)
    assert "không giới hạn" in caplog.text


def test_load_budget_zero_means_no_cap(tmp_path):
    path = tmp_path / "b.yaml"
    path.write_text('daily_usd_limit: 0\ntimezone: "UTC"\n', encoding="utf-8")

    assert load_budget(path) == (None, "UTC")


def test_env_override_beats_file(tmp_path):
    path = tmp_path / "b.yaml"
    path.write_text("daily_usd_limit: 2.0\n", encoding="utf-8")

    assert load_budget(path, override=0.5) == (0.5, DEFAULT_TIMEZONE)
    assert load_budget(path, override=0) == (None, DEFAULT_TIMEZONE)
    assert load_budget(tmp_path / "nope.yaml", override=1.0) == (1.0, DEFAULT_TIMEZONE)


@pytest.mark.parametrize(
    "content",
    [
        "daily_usd_limit: -1\n",
        'daily_usd_limit: "hai"\n',
        "daily_usd_limit: true\n",
        'timezone: "Mars/Olympus"\n',
        "- 1\n- 2\n",
    ],  # fmt: skip
)
def test_load_budget_rejects_bad_config(tmp_path, content):
    path = tmp_path / "b.yaml"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(ValueError):
        load_budget(path)
