"""Test 6.7 (D3.4): connector Wazuh qua AlertSource, kiểm bằng Wazuh Indexer giả (không cần Wazuh thật)."""

import itertools
import json
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from src.agents.triage.contracts import validate
from src.agents.triage.guard import EncryptedMappingStore, PrivacyInjectionGuard
from src.pretriage.cluster import parse_ts
from src.sources import wazuh
from src.sources.alert_source import AlertSource, sort_key

ROOT = Path(__file__).resolve().parents[1]


def raw(i: int, ts: str, rule: str = "5715", level: int = 3, host: str | None = "web01", ip: str = "10.0.0.5",
        **extra) -> dict:
    """Alert Wazuh thô tối giản, đúng dạng trong wazuh-alerts-4.x-* / alerts.json."""
    alert = {
        "id": f"1700000000.{i}", "timestamp": ts,
        "rule": {"id": rule, "level": level, "description": "sshd: authentication success.", "groups": ["sshd"]},
        "agent": {"ip": ip, "name": "wazuh-client", "id": "7"},
        "location": "/var/log/auth.log",
        "full_log": f"Jan 24 02:10:0{i % 10} {host or 'x'} sshd[1]: Accepted password for alice from 192.168.1.9",
        "data": {"srcip": "192.168.1.9", "srcuser": "alice"},
        **extra,
    }
    if host:
        alert["predecoder"] = {"hostname": host, "program_name": "sshd"}
    return alert


class FakeIndexer:
    """Wazuh Indexer giả: hiểu `size`, `sort` (trường thời gian, id), `search_after` và bộ lọc range của connector.

    `ms=True` sắp theo thời điểm CẮT VỀ MILI GIÂY như OpenSearch với trường kiểu `date` (review #183 mục 1);
    `field` = tên trường thời gian; `shards` / `timed_out` / `fail_times` mô phỏng kết quả thiếu và lỗi mạng.
    """

    def __init__(self, alerts: list[dict], *, ms: bool = False, field: str = "timestamp", shards: dict | None = None,
                 timed_out: bool = False, fail_times: int = 0) -> None:
        self.alerts = list(alerts)
        self.requests: list[tuple[str, str, dict]] = []
        self.ms, self.field, self.shards, self.timed_out, self.fail_times = ms, field, shards, timed_out, fail_times

    def _key(self, a: dict) -> tuple:
        ts = parse_ts(wazuh.rfc3339(a[self.field]))
        if self.ms:
            ts = ts.replace(microsecond=ts.microsecond // 1000 * 1000)
        return ts, a["id"]

    def __call__(self, method: str, path: str, body: dict | None) -> dict:
        self.requests.append((method, path, body))
        if self.fail_times:
            self.fail_times -= 1
            raise wazuh.TransientTransportError("URLError: connection refused")
        assert [next(iter(s)) for s in body["sort"]] == [self.field, "id"]
        docs = sorted(self.alerts, key=self._key)
        for f in (body.get("query", {}).get("bool", {}).get("filter", [])):
            rng = f["range"]
            if self.field in rng:
                lo, hi = rng[self.field].get("gte"), rng[self.field].get("lt")
                docs = [d for d in docs if (not lo or parse_ts(wazuh.rfc3339(d[self.field])) >= parse_ts(wazuh.rfc3339(lo)))
                        and (not hi or parse_ts(wazuh.rfc3339(d[self.field])) < parse_ts(wazuh.rfc3339(hi)))]
            if "rule.level" in rng:
                docs = [d for d in docs if d["rule"]["level"] >= rng["rule.level"]["gte"]]
        if body.get("search_after"):
            after = (parse_ts(wazuh.rfc3339(body["search_after"][0])), body["search_after"][1])
            if self.ms:
                after = (after[0].replace(microsecond=after[0].microsecond // 1000 * 1000), after[1])
            docs = [d for d in docs if self._key(d) > after]
        page = docs[: body["size"]]
        return {"timed_out": self.timed_out, "_shards": self.shards or {"total": 1, "successful": 1, "failed": 0},
                "hits": {"hits": [{"_source": d, "sort": [d[self.field], d["id"]]} for d in page]}}


@pytest.fixture
def guard(tmp_path):
    """Map giả danh tạm: không đụng data/private/pseudonym_map.enc thật."""
    return PrivacyInjectionGuard(EncryptedMappingStore(tmp_path / "map.enc", Fernet.generate_key()))


def source(alerts, guard, **kw):
    return wazuh.WazuhIndexerSource(scenario="shaw", split="dev", transport=FakeIndexer(alerts), guard=guard, **kw)


ALERTS = [raw(i, f"2022-01-24T02:10:{i:02d}.000+0000") for i in range(7)]


def test_is_an_alert_source_and_pages_with_search_after(guard):
    src = source(ALERTS, guard, page_size=3)
    assert isinstance(src, AlertSource)
    out = list(src)
    assert [a["doc_id"] for a in out] == [a["id"] for a in ALERTS]
    bodies = [b for _, _, b in src.transport.requests]
    # 3 trang để học host (review #183 mục 2) + 3 trang để đọc
    assert len(bodies) == 6 and "search_after" not in bodies[3] and bodies[4]["search_after"] == ["2022-01-24T02:10:02.000+0000", "1700000000.2"]
    assert all(p == "/wazuh-alerts-4.x-*/_search" for _, p, _ in src.transport.requests)


def test_output_follows_alert_source_contract(guard):
    out = list(source(ALERTS[::-1], guard))  # Indexer trả theo sort, connector giữ đúng thứ tự
    assert out == sorted(out, key=sort_key)
    for a in out:
        assert validate(a, "normalized_alert") == []
        assert a["pseudonymized"] is True and a["host"] != "web01"  # đã qua guard: tên máy thật không lọt ra
        assert (a["scenario"], a["split"], a["rule"]["id"]) == ("shaw", "dev", "5715")


def test_duplicates_are_dropped_like_ingest(guard):
    dup_loc = raw(1, "2022-01-24T02:10:01.000+0000", location="/var/log/suricata/fast.log")
    dup_loc["id"] = "1700000000.99"
    out = list(source([*ALERTS[:2], dup_loc], guard))
    assert [a["doc_id"] for a in out] == ["1700000000.0", "1700000000.1"]


def test_filters_since_until_and_min_level(guard):
    alerts = [*ALERTS, raw(9, "2022-01-24T02:10:04.500+0000", rule="5712", level=10)]
    src = source(alerts, guard, since="2022-01-24T02:10:03.000+0000", until="2022-01-24T02:10:06.000+0000",
                 min_level=5)
    assert [a["rule"]["id"] for a in src] == ["5712"]
    flt = src.transport.requests[0][2]["query"]["bool"]["filter"]
    assert {"range": {"rule.level": {"gte": 5}}} in flt


def test_follow_mode_resumes_from_cursor_without_replaying(guard):
    indexer = FakeIndexer(ALERTS[:3])
    naps = []

    def sleep(seconds):  # giữa hai lần hỏi, Wazuh nhận thêm alert mới
        naps.append(seconds)
        indexer.alerts.append(ALERTS[len(naps) + 2])

    src = wazuh.WazuhIndexerSource(scenario="shaw", split="dev", transport=indexer, guard=guard, follow=True,
                                   poll_interval=5, max_polls=3, sleep=sleep)
    assert [a["doc_id"] for a in src] == [a["id"] for a in ALERTS[:5]]
    assert naps == [5, 5]
    src.sleep = lambda s: None  # không còn alert mới
    assert [a["doc_id"] for a in src] == []  # gọi lại: tiếp từ vị trí cuối, không phát lại (hợp đồng mục 3)
    indexer.alerts.append(ALERTS[5])
    assert [a["doc_id"] for a in src] == [ALERTS[5]["id"]]


def test_live_host_resolver_learns_host_from_earlier_alert(guard):
    no_host = raw(5, "2022-01-24T02:10:05.000+0000", host=None)
    out = list(source([ALERTS[0], no_host], guard))
    assert out[1]["host"] == out[0]["host"]  # cùng agent.ip, alert trước có predecoder.hostname


def test_out_of_order_source_is_refused(guard):
    def broken(method, path, body):  # Indexer cấu hình sai sort
        hits = [ALERTS[3], ALERTS[1]]
        return {"hits": {"hits": [{"_source": h, "sort": [h["timestamp"], h["id"]]} for h in hits]}}

    src = wazuh.WazuhIndexerSource(scenario="shaw", split="dev", transport=broken, guard=guard)
    with pytest.raises(ValueError, match="sai thứ tự"):
        list(src)


def test_file_source_sorts_and_learns_hosts_in_two_passes(tmp_path, guard):
    no_host_first = raw(0, "2022-01-24T02:10:00.000+0000", host=None)
    lines = [ALERTS[2], no_host_first, ALERTS[1]]
    path = tmp_path / "alerts.json"
    path.write_text("".join(json.dumps(a) + "\n" for a in lines) + "The average number ...\n", encoding="utf-8")
    out = list(wazuh.WazuhFileSource(path, scenario="shaw", split="dev", guard=guard))
    assert [a["doc_id"] for a in out] == ["1700000000.0", "1700000000.1", "1700000000.2"]
    assert len({a["host"] for a in out}) == 1  # lượt 1 đã học agent.ip -> web01


@pytest.mark.parametrize("ts, expected", [
    ("2025-03-05T00:00:34.390+0000", "2025-03-05T00:00:34.390+00:00"),  # Wazuh thật
    ("2025-03-05T07:00:34.390+0700", "2025-03-05T07:00:34.390+07:00"),
    ("2022-01-21T00:02:27.000000Z", "2022-01-21T00:02:27.000000Z"),    # AIT-ADS: giữ nguyên
    ("2022-01-21T00:02:27+00:00", "2022-01-21T00:02:27+00:00"),
])  # fmt: skip
def test_timestamp_becomes_rfc3339_without_changing_the_instant(ts, expected):
    assert wazuh.rfc3339(ts) == expected and parse_ts(wazuh.rfc3339(ts)) == parse_ts(ts)


def test_needs_url_or_transport():
    with pytest.raises(ValueError, match="url"):
        wazuh.WazuhIndexerSource(scenario="shaw", split="dev")


def test_http_transport_sends_basic_auth_and_json(monkeypatch):
    seen = {}

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b'{"hits": {"hits": []}}'

    def fake_urlopen(req, timeout, context):
        seen.update(url=req.full_url, auth=req.get_header("Authorization"), body=json.loads(req.data))
        return Resp()

    monkeypatch.setattr(wazuh.urllib.request, "urlopen", fake_urlopen)
    t = wazuh.HttpTransport("https://idx:9200/", "admin", "pw")
    assert t("POST", "/wazuh-alerts-4.x-*/_search", {"size": 1}) == {"hits": {"hits": []}}
    assert seen["url"] == "https://idx:9200/wazuh-alerts-4.x-*/_search" and seen["auth"].startswith("Basic ")
    assert seen["body"] == {"size": 1}


def test_cli_loads_dotenv_before_building_the_guard(tmp_path, monkeypatch, guard):
    """Review #183 (Quân): khoá giả danh nằm trong .env; CLI phải nạp .env như load_ait."""
    calls = []
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: calls.append(1) or True)
    monkeypatch.setattr(wazuh, "_default_guard", lambda: guard)
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps(ALERTS[0]) + "\n", encoding="utf-8")
    assert wazuh.main(["--file", str(path), "--scenario", "shaw", "--split", "dev", "--summary"]) == 0
    assert calls == [1]


def test_cli_reads_a_wazuh_file_and_validates(tmp_path, monkeypatch, capsys, guard):
    path = tmp_path / "alerts.json"
    path.write_text("".join(json.dumps(a) + "\n" for a in ALERTS[:3]), encoding="utf-8")
    monkeypatch.setattr(wazuh, "_default_guard", lambda: guard)
    assert wazuh.main(["--file", str(path), "--scenario", "shaw", "--split", "dev", "--validate", "--summary"]) == 0
    assert "3 alert, 0 sai hợp đồng" in capsys.readouterr().err


def test_cli_refuses_test_split_before_the_lock(monkeypatch, tmp_path):
    from datetime import date

    from src.evaluation import harness

    monkeypatch.setattr(harness, "_today", lambda: date(2026, 12, 1))
    with pytest.raises(SystemExit):
        wazuh.main(["--file", str(tmp_path / "x.json"), "--scenario", "fox", "--split", "test"])


# --- Review #183 (Quân, OpenSearch 2.19.1 thật): 8 điểm ---------------------------------------------------------------


def test_1_millisecond_sort_is_reordered_even_across_pages(guard):
    """Indexer `date` sắp theo mili giây rồi id; trong một mili giây, id nhỏ có thể mang micro giây lớn hơn."""
    same_ms = [raw(i, f"2022-01-24T02:10:00.000{900 - i * 100:03d}+0000") for i in range(5)]  # id tăng, µs giảm
    alerts = [*same_ms, raw(7, "2022-01-24T02:10:01.000000+0000")]
    src = source(alerts, guard, page_size=2)
    src.transport.ms = True
    out = list(src)
    assert len(out) == 6 and out == sorted(out, key=sort_key)
    assert [a["doc_id"] for a in out[:5]] == [f"1700000000.{i}" for i in (4, 3, 2, 1, 0)]


def test_1_indexer_sorted_wrong_beyond_a_millisecond_is_still_refused(guard):
    def broken(method, path, body):
        hits = [ALERTS[3], ALERTS[1]]
        return {"hits": {"hits": [{"_source": h, "sort": [h["timestamp"], h["id"]]} for h in hits]}}

    with pytest.raises(ValueError, match="sai thứ tự"):
        list(wazuh.WazuhIndexerSource(scenario="shaw", split="dev", transport=broken, guard=guard, host_map={}))


def test_2_static_indexer_learns_hosts_first_and_matches_the_file_source(tmp_path, guard):
    no_host_first = raw(0, "2022-01-24T02:10:00.000+0000", host=None)
    alerts = [no_host_first, ALERTS[1], ALERTS[2]]
    path = tmp_path / "alerts.json"
    path.write_text("".join(json.dumps(a) + "\n" for a in alerts), encoding="utf-8")
    from_file = [a["host"] for a in wazuh.WazuhFileSource(path, scenario="shaw", split="dev", guard=guard)]
    from_index = [a["host"] for a in source(alerts, guard)]
    assert from_index == from_file and len(set(from_index)) == 1


def test_2_follow_source_can_start_from_a_host_map(guard):
    no_host = raw(0, "2022-01-24T02:10:00.000+0000", host=None)
    src = source([no_host], guard, follow=True, max_polls=1, lateness=0, host_map={"10.0.0.5": "web01"},
                 sleep=lambda s: None)
    with_name = list(source([ALERTS[1]], guard))[0]["host"]
    assert list(src)[0]["host"] == with_name  # không phải agent-10.0.0.5


def test_3_follow_keeps_late_alerts_in_order_and_counts_too_late_ones(guard):
    indexer = FakeIndexer(ALERTS[:3])  # 02:10:00 .. 02:10:02
    late = raw(10, "2022-01-24T02:10:01.500+0000")
    newer = raw(11, "2022-01-24T02:10:20.000+0000")
    too_late = raw(12, "2022-01-24T02:10:00.500+0000")  # cũ hơn vị trí đã phát (02:10:02), còn trong cửa sổ đọc lùi
    plan = [[late, newer], [too_late]]

    def sleep(seconds):
        if plan:
            indexer.alerts.extend(plan.pop(0))

    src = wazuh.WazuhIndexerSource(scenario="shaw", split="dev", transport=indexer, guard=guard, follow=True,
                                   lateness=5, poll_interval=1, max_polls=3, sleep=sleep)
    with pytest.warns(RuntimeWarning, match="đến muộn"):
        out = [a["doc_id"] for a in src]
    assert out == ["1700000000.0", "1700000000.1", "1700000000.10", "1700000000.2", "1700000000.11"]
    assert src.late_dropped == 1  # đến sau khi 02:10:02 đã phát: không phát (phá thứ tự), nhưng có đếm và cảnh báo


@pytest.mark.parametrize("kw", [{"timed_out": True}, {"shards": {"total": 2, "successful": 1, "failed": 1}}])
def test_4_incomplete_results_raise_and_do_not_move_the_position(guard, kw):
    src = wazuh.WazuhIndexerSource(scenario="shaw", split="dev", transport=FakeIndexer(ALERTS, **kw), guard=guard,
                                   host_map={})
    with pytest.raises(RuntimeError, match="timed_out|shard lỗi"):
        list(src)
    assert src.cursor is None


def test_5_stopping_mid_page_does_not_replay(guard):
    src = source(ALERTS, guard)
    first = [a["doc_id"] for a in itertools.islice(iter(src), 3)]
    rest = [a["doc_id"] for a in src]
    assert first + rest == [a["id"] for a in ALERTS] and not set(first) & set(rest)


def test_6_transient_network_errors_are_retried_then_raised(guard):
    naps = []
    src = wazuh.WazuhIndexerSource(scenario="shaw", split="dev", transport=FakeIndexer(ALERTS, fail_times=2),
                                   guard=guard, host_map={}, sleep=naps.append, retry_wait=0.5)
    assert len(list(src)) == len(ALERTS) and naps == [0.5, 1.0]
    src = wazuh.WazuhIndexerSource(scenario="shaw", split="dev", transport=FakeIndexer(ALERTS, fail_times=9),
                                   guard=guard, host_map={}, sleep=lambda s: None, max_retries=2)
    with pytest.raises(wazuh.TransientTransportError):
        list(src)


def test_6_http_transport_maps_urlerror_to_a_transient_error(monkeypatch):
    def down(req, timeout, context):
        raise wazuh.urllib.error.URLError("connection refused")

    monkeypatch.setattr(wazuh.urllib.request, "urlopen", down)
    with pytest.raises(wazuh.TransientTransportError, match="URLError"):
        wazuh.HttpTransport("https://idx:9200")("POST", "/x/_search", {})


def test_7_timestamp_field_is_configurable(guard):
    ait = [{**{k: v for k, v in a.items() if k != "timestamp"}, "@timestamp": a["timestamp"]} for a in ALERTS[:3]]
    src = wazuh.WazuhIndexerSource(scenario="shaw", split="dev", transport=FakeIndexer(ait, field="@timestamp"),
                                   guard=guard, timestamp_field="@timestamp", since="2022-01-24T02:10:01.000+0000")
    assert [a["doc_id"] for a in src] == ["1700000000.1", "1700000000.2"]
    assert "@timestamp" in src.transport.requests[-1][2]["query"]["bool"]["filter"][0]["range"]


def test_8_pattern_matching_no_index_warns(guard):
    src = wazuh.WazuhIndexerSource(scenario="shaw", split="dev", guard=guard, host_map={},
                                   transport=FakeIndexer([], shards={"total": 0, "successful": 0, "failed": 0}))
    with pytest.warns(RuntimeWarning, match="không khớp index nào"):
        assert list(src) == []
