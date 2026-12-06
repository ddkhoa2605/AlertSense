"""B1.7 — Interface AlertSource (đặc tả MVP 6.1, cập nhật 14/11).

Một interface, nhiều bản cài đặt: replay AIT-ADS (src/sources/replay.py) và connector Wazuh thật (D3.4,
kiểm bằng mock). Phần sau AlertSource (pre-triage, agent) không cần biết alert đến từ đâu.

Hợp đồng của mọi AlertSource:
  1. Mỗi phần tử là một NormalizedAlert (contracts/normalized_alert.json), đã qua Privacy & Injection Guard.
     Nguồn đọc dữ liệu thô (ví dụ connector Wazuh) phải tự gọi normalize + guard trước khi trả ra.
  2. Thứ tự @timestamp không giảm; cùng thời điểm thì theo doc_id, để chạy lại cho cùng kết quả.
  3. alerts() có thể gọi nhiều lần; mỗi lần phát lại từ đầu (với nguồn tĩnh) hoặc từ vị trí hiện tại (với nguồn sống).
  4. close() giải phóng tài nguyên (file, kết nối). Dùng được với `with`.

Ví dụ:
    with ReplaySource("shaw", speed=100) as src:
        for alert in src:
            handle(alert)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from datetime import datetime

from src.pretriage.cluster import parse_ts


def sort_key(alert: dict) -> tuple[datetime, str]:
    """Khoá sắp xếp chuẩn của mọi nguồn: (@timestamp, doc_id)."""
    return parse_ts(alert["@timestamp"]), str(alert["doc_id"])


class AlertSource(ABC):
    """Nguồn NormalizedAlert theo thứ tự thời gian."""

    name: str = "alert-source"

    @abstractmethod
    def alerts(self) -> Iterator[dict]:
        """Sinh NormalizedAlert theo thứ tự (@timestamp, doc_id)."""

    def close(self) -> None:  # noqa: B027 — mặc định không có tài nguyên cần đóng
        """Giải phóng tài nguyên. Mặc định không làm gì."""

    def __iter__(self) -> Iterator[dict]:
        return self.alerts()

    def __enter__(self) -> AlertSource:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class ListSource(AlertSource):
    """Nguồn trong bộ nhớ: nhận danh sách alert, trả ra theo thứ tự chuẩn. Dùng cho test và mock."""

    name = "list"

    def __init__(self, alerts: Iterable[dict], name: str | None = None):
        self._alerts = sorted(alerts, key=sort_key)
        if name:
            self.name = name

    def alerts(self) -> Iterator[dict]:
        yield from self._alerts


class SequentialSource(AlertSource):
    """Nối nhiều nguồn, phát hết nguồn này rồi tới nguồn sau.

    Dùng cho một tập có nhiều kịch bản: mỗi kịch bản AIT-ADS là một testbed riêng với dòng thời gian riêng,
    nên phát lần lượt từng kịch bản thay vì trộn theo giờ.
    """

    name = "sequential"

    def __init__(self, sources: Iterable[AlertSource], name: str | None = None):
        self.sources = list(sources)
        if name:
            self.name = name

    def alerts(self) -> Iterator[dict]:
        for source in self.sources:
            yield from source.alerts()

    def close(self) -> None:
        for source in self.sources:
            source.close()
