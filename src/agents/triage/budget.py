"""Ngân sách điều tra của một cụm (A2.4): 8 câu hỏi, 12 tool call, 20 giây.

Hết ngân sách thì câu hỏi còn lại không gọi tool và ghi entry `SKIPPED_BUDGET` (không phải bằng chứng, giống ERROR /
TIMEOUT): slot của câu đó là UNRESOLVED nên verdict chỉ có thể là NEEDS_EVIDENCE, không bao giờ BTP / FP do thiếu dữ liệu.
Giờ chỉ kiểm trước mỗi lần gọi; một lần gọi đang chạy bị chặn bởi timeout riêng của tool (`DEFAULT_TIMEOUT_S`).

Phạm vi của từng giới hạn (đừng đọc nhầm):
- Hiện mỗi câu hỏi chạy đúng một tool call, nên với mặc định (8 câu, 12 call) giới hạn call không bao giờ chạm trước giới
  hạn câu hỏi. `max_tool_calls` là trần dự phòng cho ngày một câu cần nhiều call, và có tác dụng khi `max_questions` > nó
  (xem `test_tool_calls_capped_at_12`).
- `max_seconds` chỉ tính giai đoạn điều tra (các lần gọi tool). Lời gọi LLM của Classifier chạy SAU điều tra và không bị tính;
  nó bị chặn bởi timeout của client LLM (client local: `LOCAL_TIMEOUT_S`). Cụm ngoài family vì vậy có thể tốn tối đa
  `max_seconds` + thời gian Classifier.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Budget:
    max_questions: int = 8
    max_tool_calls: int = 12
    max_seconds: float = 20.0

    def __post_init__(self) -> None:
        for name in ("max_questions", "max_tool_calls", "max_seconds"):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} phải dương, nhận {getattr(self, name)!r}")
