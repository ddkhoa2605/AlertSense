"""6.7 (D3.4) — Connector Wazuh qua AlertSource (đặc tả MVP 6.1), kiểm bằng mock.

Hai nguồn, cùng một đường chuẩn hoá với ingest AIT-ADS (B1.3): `normalize` + Privacy & Injection Guard + bỏ bản sao,
rồi trả NormalizedAlert theo thứ tự (@timestamp, doc_id) như hợp đồng của `AlertSource`.

- `WazuhIndexerSource`: đọc index `wazuh-alerts-4.x-*` của Wazuh Indexer (API kiểu OpenSearch `_search`), phân trang
  bằng `search_after`, sắp theo (`timestamp_field`, `id`). `follow=True` là nguồn sống: hết trang thì chờ
  `poll_interval` giây rồi hỏi tiếp (không phát lại alert đã trả).

Sửa theo review #183 (Quân, chạy với OpenSearch 2.19.1 thật):
  1. Indexer sắp theo MILI giây (`date`), khoá chuẩn của AlertSource tới MICRO giây: các alert cùng mili giây được gom
     lại (kể cả nhóm vắt qua hai trang) và sắp lại theo khoá chuẩn trước khi phát.
  2. Không `follow`: một lượt đọc trước để học host (giống `WazuhFileSource`), hoặc truyền sẵn `host_map`.
  3. `follow`: mỗi lần hỏi đọc lùi `lateness` giây và khử trùng theo `doc_id`; chỉ phát alert cũ hơn mốc
     (thời điểm lớn nhất đã thấy - `lateness`) nên alert đến muộn trong khoảng đó vẫn đúng thứ tự. Alert muộn hơn
     nữa không phát được mà không phá thứ tự: đếm ở `late_dropped` và cảnh báo, không bỏ im lặng.
     GIỚI HẠN: alert có thời điểm cũ hơn (vị trí đã phát - `lateness`) nằm ngoài cửa sổ đọc lùi nên Indexer không trả về,
     connector không biết nó tồn tại (index Wazuh không có trường thời điểm nạp). Wazuh hay ghi muộn thì tăng `lateness`.
  4. `timed_out` hoặc `_shards.failed > 0`: ném lỗi, không tiến vị trí.
  5. Vị trí (đã phát, đang chờ) giữ trên đối tượng và cập nhật theo TỪNG alert: dừng giữa trang rồi gọi lại không phát lại.
  6. Lỗi mạng tạm thời (URLError, timeout, HTTP 429 / 5xx): thử lại `max_retries` lần, giãn cách tăng dần.
  7. Tên trường thời gian cấu hình được (`timestamp_field`; Wazuh: `timestamp`, log AIT-ADS nạp nguyên trạng: `@timestamp`).
  8. Index pattern không khớp index nào (`_shards.total == 0`): cảnh báo, vì giống hệt "không có alert".
- `WazuhFileSource`: đọc file JSON lines `alerts.json` của Wazuh manager (`/var/ossec/logs/alerts/alerts.json`).
  File AIT-ADS `<scenario>_wazuh.json` cùng định dạng này.

Lớp gọi HTTP (`transport`) tiêm vào được, nên test chạy bằng Indexer giả, không cần Wazuh thật.

Giới hạn hiện tại (ghi trong PR, cần Khoa xác nhận): `contracts/normalized_alert.json` chỉ cho `scenario` là 8 kịch bản
AIT-ADS và `split` là dev / val / test, nên người gọi phải truyền hai giá trị này; alert Wazuh thật ngoài AIT-ADS cần
mở rộng hợp đồng trước khi chạy `--validate`.

Dùng:
    python -m src.sources.wazuh --file data/ait_ads/shaw_wazuh.json --scenario shaw --split dev --limit 3
    WAZUH_INDEXER_USER=... WAZUH_INDEXER_PASSWORD=... \\
        python -m src.sources.wazuh --url https://wazuh-indexer:9200 --scenario shaw --split dev --summary
"""

from __future__ import annotations

import argparse
import base64
import heapq
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
import warnings
from collections.abc import Callable, Iterable, Iterator, Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.ingest.normalize import HostResolver, is_duplicate, is_skipped_line, normalize
from src.pretriage.cluster import parse_ts
from src.sources.alert_source import AlertSource, sort_key

WAZUH_INDEX = "wazuh-alerts-4.x-*"
PAGE_SIZE = 500
TIMESTAMP_FIELD = "timestamp"  # template wazuh-alerts-4.x; log AIT-ADS nạp nguyên trạng chỉ có `@timestamp`
ID_FIELD = "id"
LATENESS_S = 60.0  # follow: đọc lùi và giữ lại bao nhiêu giây cho alert đến muộn
MAX_RETRIES = 3

Transport = Callable[[str, str, Mapping[str, Any] | None], dict]


class TransientTransportError(RuntimeError):
    """Lỗi mạng tạm thời (mất kết nối, timeout, HTTP 429 / 5xx): thử lại được."""


class HttpTransport:
    """Gọi Wazuh Indexer qua HTTP(S) bằng thư viện chuẩn, xác thực basic auth."""

    def __init__(self, url: str, user: str | None = None, password: str | None = None, *, verify_tls: bool = True,
                 timeout: float = 30.0) -> None:
        self.url = url.rstrip("/")
        self.headers = {"Content-Type": "application/json"}
        if user:
            token = base64.b64encode(f"{user}:{password or ''}".encode()).decode()
            self.headers["Authorization"] = f"Basic {token}"
        self.context = None if verify_tls else ssl._create_unverified_context()  # lab tự ký chứng chỉ
        self.timeout = timeout

    def __call__(self, method: str, path: str, body: Mapping[str, Any] | None = None) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.context) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:  # không in header (có thông tin xác thực)
            err = TransientTransportError if e.code == 429 or e.code >= 500 else RuntimeError
            raise err(f"Wazuh Indexer {method} {path}: HTTP {e.code} {e.read()[:300]!r}") from e
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:  # URLError không phải HTTPError
            raise TransientTransportError(f"Wazuh Indexer {method} {path}: {type(e).__name__}: {e}") from e


class LiveHostResolver(HostResolver):
    """HostResolver học dần (nguồn sống chỉ đọc một lượt): bảng agent.ip -> hostname cập nhật sau mỗi alert.

    Khác ingest AIT-ADS (đọc hết file một lượt trước): alert đầu tiên của một agent chưa có predecoder.hostname có thể
    ra `agent-<ip>` cho tới khi gặp alert có hostname của agent đó.
    """

    def observe(self, alert: dict) -> None:
        super().observe(alert)
        ip = (alert.get("agent") or {}).get("ip")
        counter = self._seen.get(ip) if ip else None
        if counter:
            self.mapping[ip] = counter.most_common(1)[0][0]


_OFFSET_NO_COLON = re.compile(r"([+-]\d{2})(\d{2})$")


def rfc3339(ts: str) -> str:
    """Wazuh ghi múi giờ dạng `+0000`; hợp đồng (format date-time) cần `+00:00`. Giá trị thời gian không đổi."""
    return _OFFSET_NO_COLON.sub(r"\1:\2", ts)


def _with_rfc3339(alert: dict) -> dict:
    ts = alert.get("@timestamp") or alert.get("timestamp")
    return {**alert, "@timestamp": rfc3339(ts)} if isinstance(ts, str) else alert


def _default_guard() -> Any:
    from src.agents.triage.guard import EncryptedMappingStore, PrivacyInjectionGuard

    return PrivacyInjectionGuard(EncryptedMappingStore())


def normalize_stream(raw: Iterable[dict], *, scenario: str, split: str, guard: Any,
                     resolver: HostResolver) -> Iterator[dict]:
    """Alert Wazuh thô (đã theo thứ tự) → NormalizedAlert đã qua guard. Bỏ bản sao như ingest; raise nếu sai thứ tự."""
    seen: set[str] = set()
    last = None
    for alert in raw:
        if isinstance(resolver, LiveHostResolver):
            resolver.observe(alert)
        if is_duplicate(alert):
            continue
        doc, _ = normalize(_with_rfc3339(alert), scenario, resolver, split=split)
        if doc["doc_id"] in seen:
            continue
        seen.add(doc["doc_id"])
        key = sort_key(doc)
        if last is not None and key < last:
            raise ValueError(f"alert {doc['doc_id']} đến sai thứ tự (@timestamp, doc_id): hợp đồng AlertSource mục 2")
        last = key
        yield guard.process(doc).alert


def _ms(key: tuple[datetime, str]) -> datetime:
    """Thời điểm cắt về mili giây: độ phân giải mà Indexer (`date`) dùng để sắp."""
    ts = key[0]
    return ts.replace(microsecond=ts.microsecond // 1000 * 1000)


class WazuhIndexerSource(AlertSource):
    """Alert từ Wazuh Indexer, phân trang `search_after`; `follow=True` để đọc liên tục.

    Trạng thái giữ trên đối tượng, qua các lần gọi `alerts()` (hợp đồng AlertSource mục 3, nguồn sống):
    `_emitted` = khoá chuẩn của alert cuối cùng đã phát; `_seen` = doc_id đã đọc (đã phát hoặc đang chờ, kèm thời điểm
    để dọn); `_pending` = alert đã đọc nhưng chưa phát (heap theo khoá chuẩn).
    """

    def __init__(
        self,
        url: str | None = None,
        *,
        scenario: str,
        split: str,
        index: str = WAZUH_INDEX,
        since: str | None = None,
        until: str | None = None,
        min_level: int | None = None,
        page_size: int = PAGE_SIZE,
        follow: bool = False,
        poll_interval: float = 10.0,
        max_polls: int | None = None,
        lateness: float = LATENESS_S,
        timestamp_field: str = TIMESTAMP_FIELD,
        id_field: str = ID_FIELD,
        host_map: Mapping[str, str] | None = None,
        max_retries: int = MAX_RETRIES,
        retry_wait: float = 1.0,
        guard: Any = None,
        transport: Transport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        user: str | None = None,
        password: str | None = None,
        verify_tls: bool = True,
    ) -> None:
        if transport is None and not url:
            raise ValueError("cần url của Wazuh Indexer (hoặc transport để test)")
        if page_size < 1:
            raise ValueError("page_size phải >= 1")
        if lateness < 0 or max_retries < 0:
            raise ValueError("lateness và max_retries phải >= 0")
        self.name = f"wazuh:{index}"
        self.scenario, self.split, self.index = scenario, split, index
        self.since, self.until, self.min_level = since, until, min_level
        self.page_size, self.follow = page_size, follow
        self.poll_interval, self.max_polls = poll_interval, max_polls
        self.lateness = timedelta(seconds=lateness if follow else 0)
        self.timestamp_field, self.id_field = timestamp_field, id_field
        self.max_retries, self.retry_wait = max_retries, retry_wait
        self.transport = transport or HttpTransport(url, user, password, verify_tls=verify_tls)
        self.sleep = sleep
        self._guard = guard
        # Host: nguồn tĩnh học hết một lượt trước (giống WazuhFileSource); nguồn sống học dần, có thể nạp sẵn bảng.
        self._prelearn = not follow and host_map is None
        self.resolver: HostResolver = HostResolver() if self._prelearn else LiveHostResolver()
        if host_map:
            self.resolver.mapping.update(host_map)
        self._emitted: tuple[datetime, str] | None = None
        self._seen: dict[str, datetime] = {}
        self._pending: list[tuple[tuple[datetime, str], dict]] = []
        self._max_ts: datetime | None = None
        self.late_dropped = 0  # follow: alert đến muộn hơn `lateness`, không phát được mà không phá thứ tự
        self._warned_no_index = False

    @property
    def guard(self) -> Any:
        if self._guard is None:
            self._guard = _default_guard()
        return self._guard

    @property
    def cursor(self) -> tuple[datetime, str] | None:
        """Khoá chuẩn (@timestamp, doc_id) của alert cuối cùng đã phát."""
        return self._emitted

    def _key(self, alert: Mapping[str, Any]) -> tuple[datetime, str]:
        ts = alert.get(self.timestamp_field) or alert.get("@timestamp") or alert.get("timestamp")
        if not isinstance(ts, str):
            raise ValueError(f"alert {alert.get(self.id_field)!r} thiếu trường thời gian {self.timestamp_field!r}")
        return sort_key({"@timestamp": rfc3339(ts), "doc_id": alert.get(self.id_field, "")})

    def query(self, cursor: list[Any] | None, lower: str | None = None) -> dict[str, Any]:
        """`lower`: mốc dưới (gte) của lần hỏi này, chặt hơn `since` khi đọc tiếp từ vị trí đã phát."""
        filters: list[dict] = []
        lo = lower or self.since
        if lo or self.until:
            rng = {k: v for k, v in (("gte", lo), ("lt", self.until)) if v}
            filters.append({"range": {self.timestamp_field: rng}})
        if self.min_level is not None:
            filters.append({"range": {"rule.level": {"gte": self.min_level}}})
        body: dict[str, Any] = {
            "size": self.page_size,
            "sort": [{self.timestamp_field: {"order": "asc"}}, {self.id_field: {"order": "asc"}}],
            "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
        }
        if cursor:
            body["search_after"] = cursor
        return body

    def _search(self, body: Mapping[str, Any]) -> list[dict]:
        """Một lần `_search`, thử lại khi lỗi mạng tạm thời; ném lỗi khi kết quả không đầy đủ (mục 4)."""
        for attempt in range(self.max_retries + 1):
            try:
                resp = self.transport("POST", f"/{self.index}/_search", body)
                break
            except TransientTransportError:
                if attempt == self.max_retries:
                    raise
                self.sleep(self.retry_wait * 2**attempt)
        if resp.get("timed_out"):
            raise RuntimeError(f"Wazuh Indexer {self.index}: truy vấn timed_out, kết quả thiếu; không tiến vị trí")
        shards = resp.get("_shards") or {}
        if shards.get("failed"):
            raise RuntimeError(f"Wazuh Indexer {self.index}: {shards['failed']} / {shards.get('total')} shard lỗi, "
                               "kết quả thiếu; không tiến vị trí")
        if shards.get("total") == 0 and not self._warned_no_index:
            self._warned_no_index = True
            warnings.warn(f"index pattern {self.index!r} không khớp index nào: 0 alert không có nghĩa là không có alert",
                          RuntimeWarning, stacklevel=2)
        return resp["hits"]["hits"]

    def _pages(self, lower: str | None) -> Iterator[dict]:
        """Mọi hit của một lần hỏi (từ `lower`), phân trang bằng `search_after` của chính Indexer."""
        after = None
        while True:
            hits = self._search(self.query(after, lower))
            yield from hits
            if len(hits) < self.page_size:
                return
            after = hits[-1]["sort"]

    def _learn_hosts(self) -> None:
        for hit in self._pages(None):
            self.resolver.observe(hit["_source"])
        self.resolver.finalize()
        self._prelearn = False

    def _lower(self) -> str | None:
        """Đọc tiếp: từ alert cuối đã phát lùi `lateness` (gte, cùng thời điểm thì khử trùng bằng `_seen`)."""
        if self._emitted is None:
            return self.since
        lo = self._emitted[0] - self.lateness
        if self.since and parse_ts(rfc3339(self.since)) > lo:
            return self.since
        return lo.isoformat()

    def _release(self, upto: datetime | None) -> Iterator[dict]:
        """Phát alert đang chờ có thời điểm < `upto` (None: phát hết), theo khoá chuẩn."""
        while self._pending and (upto is None or self._pending[0][0][0] < upto):
            key, alert = heapq.heappop(self._pending)
            self._emitted = key
            yield alert

    def _poll(self) -> Iterator[dict]:
        """Một lần hỏi: đọc hết, xếp vào hàng chờ, phát phần đã an toàn về thứ tự."""
        last_ms = None
        for hit in self._pages(self._lower()):
            alert = hit["_source"]
            key = self._key(alert)
            # Indexer chỉ được lệch thứ tự TRONG một mili giây; lệch hơn là index cấu hình sai sort: báo, không tự sửa.
            if last_ms is not None and _ms(key) < last_ms:
                raise ValueError(f"alert {key[1]} đến sai thứ tự (@timestamp, doc_id): Indexer không sắp theo "
                                 f"{self.timestamp_field}; hợp đồng AlertSource mục 2")
            last_ms = _ms(key)
            doc_id = key[1]
            if doc_id in self._seen:
                continue
            self._seen[doc_id] = key[0]
            if self._emitted is not None and key < self._emitted and not self.follow:
                raise ValueError(f"alert {doc_id} đến sai thứ tự (@timestamp, doc_id): hợp đồng AlertSource mục 2")
            if self._emitted is not None and key < self._emitted:
                self.late_dropped += 1  # mục 3: đến muộn hơn `lateness`, phát ra sẽ phá thứ tự
                warnings.warn(f"alert {doc_id} đến muộn (trước vị trí đã phát {self._emitted[0].isoformat()}): bỏ qua; "
                              "tăng `lateness` nếu Wazuh hay ghi muộn", RuntimeWarning, stacklevel=2)
                continue
            heapq.heappush(self._pending, (key, alert))
            self._max_ts = key[0] if self._max_ts is None else max(self._max_ts, key[0])
            # Mục 1: Indexer sắp theo mili giây; mọi alert của mili giây TRƯỚC đã đủ, phát được (trừ phần giữ cho alert muộn).
            yield from self._release(min(_ms(key), self._max_ts - self.lateness))
        if self._max_ts is not None:
            yield from self._release(self._max_ts - self.lateness if self.follow else None)
        self._prune()

    def _prune(self) -> None:
        if self._emitted is None:
            return
        floor = self._emitted[0] - self.lateness - timedelta(seconds=1)
        self._seen = {d: ts for d, ts in self._seen.items() if ts >= floor}

    def _raw(self) -> Iterator[dict]:
        if self._prelearn:
            self._learn_hosts()
        yield from self._release(self._max_ts - self.lateness if (self.follow and self._max_ts) else None)
        polls = 0
        while True:
            yield from self._poll()
            polls += 1
            if not self.follow or (self.max_polls is not None and polls >= self.max_polls):
                yield from self._release(None)  # dừng hỏi: không còn alert nào sẽ đến trước phần đang chờ
                return
            self.sleep(self.poll_interval)

    def alerts(self) -> Iterator[dict]:
        yield from normalize_stream(self._raw(), scenario=self.scenario, split=self.split, guard=self.guard,
                                    resolver=self.resolver)


class WazuhFileSource(AlertSource):
    """Alert từ file `alerts.json` (JSON lines) của Wazuh manager. Đọc hai lượt như ingest: học host rồi chuẩn hoá."""

    def __init__(self, path: Path | str, *, scenario: str, split: str, guard: Any = None) -> None:
        self.path = Path(path)
        if not self.path.exists():
            raise FileNotFoundError(f"Không thấy {self.path}")
        self.name = f"wazuh-file:{self.path.name}"
        self.scenario, self.split = scenario, split
        self._guard = guard

    def _read(self) -> Iterator[dict]:
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip() and not is_skipped_line(line):
                    yield json.loads(line)

    def alerts(self) -> Iterator[dict]:
        resolver = HostResolver()
        for alert in self._read():
            resolver.observe(alert)
        resolver.finalize()
        # File manager ghi theo thứ tự đến, có thể lệch vài giây giữa các agent: sắp lại theo khoá chuẩn.
        raw = sorted(self._read(), key=lambda a: sort_key({"@timestamp": a.get("@timestamp") or a.get("timestamp"),
                                                            "doc_id": a.get("id", "")}))
        guard = self._guard or _default_guard()
        yield from normalize_stream(raw, scenario=self.scenario, split=self.split, guard=guard, resolver=resolver)


def main(argv: list[str] | None = None) -> int:
    from dotenv import load_dotenv

    load_dotenv()  # khoá giả danh, tài khoản Indexer trong .env (giống load_ait; review #183 của Quân)
    ap = argparse.ArgumentParser(prog="python -m src.sources.wazuh", description=__doc__.split("\n\n")[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--url", help="Wazuh Indexer, ví dụ https://wazuh-indexer:9200 (user / mật khẩu lấy từ env "
                                   "WAZUH_INDEXER_USER / WAZUH_INDEXER_PASSWORD)")
    src.add_argument("--file", type=Path, help="file alerts.json (JSON lines) của Wazuh manager")
    ap.add_argument("--scenario", required=True, help="giá trị scenario ghi vào NormalizedAlert")
    ap.add_argument("--split", required=True, choices=("dev", "val", "test"))
    ap.add_argument("--index", default=WAZUH_INDEX)
    ap.add_argument("--since")
    ap.add_argument("--until")
    ap.add_argument("--min-level", type=int)
    ap.add_argument("--timestamp-field", default=TIMESTAMP_FIELD,
                    help="trường thời gian trong index (Wazuh: timestamp; log AIT-ADS nạp nguyên trạng: @timestamp)")
    ap.add_argument("--follow", action="store_true", help="đọc liên tục (nguồn sống)")
    ap.add_argument("--lateness", type=float, default=LATENESS_S,
                    help="follow: số giây giữ lại cho alert đến muộn (mặc định %(default)s)")
    ap.add_argument("--insecure", action="store_true", help="bỏ kiểm chứng chỉ TLS (lab tự ký)")
    ap.add_argument("--limit", type=int, help="dừng sau N alert")
    ap.add_argument("--summary", action="store_true", help="chỉ đếm, không in alert")
    ap.add_argument("--validate", action="store_true", help="kiểm từng alert theo contracts/normalized_alert.json")
    a = ap.parse_args(argv)
    if a.split == "test":
        from src.evaluation.harness import check_split_allowed

        check_split_allowed("test")  # cùng khoá tập test với harness (trước 09/12 báo lỗi)
    if a.file:
        source: AlertSource = WazuhFileSource(a.file, scenario=a.scenario, split=a.split)
    else:
        source = WazuhIndexerSource(a.url, scenario=a.scenario, split=a.split, index=a.index, since=a.since,
                                    until=a.until, min_level=a.min_level, timestamp_field=a.timestamp_field,
                                    follow=a.follow, lateness=a.lateness, user=os.environ.get("WAZUH_INDEXER_USER"),
                                    password=os.environ.get("WAZUH_INDEXER_PASSWORD"), verify_tls=not a.insecure)
    validate = None
    if a.validate:
        from src.agents.triage.contracts import validate as validate_contract

        validate = validate_contract
    count = invalid = 0
    with source:
        for alert in source:
            count += 1
            if validate is not None and validate(alert, "normalized_alert"):
                invalid += 1
            if not a.summary:
                print(json.dumps(alert, ensure_ascii=False))
            if a.limit and count >= a.limit:
                break
    late = getattr(source, "late_dropped", 0)
    print(f"[wazuh] {source.name}: {count:,} alert" + (f", {invalid} sai hợp đồng" if a.validate else "")
          + (f", {late} alert đến muộn bị bỏ qua" if late else ""), file=sys.stderr)
    return 1 if invalid else 0


if __name__ == "__main__":
    raise SystemExit(main())
