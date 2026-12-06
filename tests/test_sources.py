"""Test B1.7: interface AlertSource và bản replay AIT-ADS (src/sources)."""

import copy
import gzip
import json
from pathlib import Path

import pytest

from src.agents.triage.contracts import validate
from src.sources.alert_source import AlertSource, ListSource, SequentialSource
from src.sources.replay import ReplaySource, main, replay_split

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = json.loads((ROOT / "contracts" / "examples" / "normalized_alert.valid.json").read_text(encoding="utf-8"))


def alert(doc_id, ts, scenario="shaw", split="dev"):
    a = copy.deepcopy(EXAMPLE)
    a.update({"doc_id": doc_id, "@timestamp": ts, "scenario": scenario, "split": split})
    return a


def write_norm(norm_dir: Path, scenario: str, alerts: list[dict]) -> None:
    norm_dir.mkdir(parents=True, exist_ok=True)
    with gzip.open(norm_dir / f"{scenario}.jsonl.gz", "wt", encoding="utf-8") as f:
        for a in alerts:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")


class FakeClock:
    """Đồng hồ giả: sleep() chỉ cộng thời gian, không chờ thật."""

    def __init__(self):
        self.now, self.sleeps = 0.0, []

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(round(seconds, 6))
        self.now += seconds


def ids(source):
    return [a["doc_id"] for a in source]


# --- interface ---


def test_list_source_sorts_by_timestamp_then_doc_id():
    src = ListSource(
        [alert("b", "2022-01-21T10:00:01Z"), alert("c", "2022-01-21T10:00:00Z"), alert("a", "2022-01-21T10:00:01Z")]
    )
    assert ids(src) == ["c", "a", "b"]
    assert ids(src) == ["c", "a", "b"]  # gọi lại phát lại từ đầu


def test_alert_source_is_abstract_and_context_manager():
    with pytest.raises(TypeError):
        AlertSource()

    closed = []

    class Tiny(AlertSource):
        def alerts(self):
            yield alert("x", "2022-01-21T10:00:00Z")

        def close(self):
            closed.append(True)

    with Tiny() as src:
        assert ids(src) == ["x"]
    assert closed == [True]


def test_sequential_source_plays_sources_in_order_and_closes_all():
    s1 = ListSource([alert("a2", "2022-01-21T10:00:00Z")])
    s2 = ListSource([alert("b1", "2020-01-01T00:00:00Z")])  # thời gian sớm hơn nhưng vẫn phát sau
    with SequentialSource([s1, s2]) as src:
        assert ids(src) == ["a2", "b1"]


# --- replay ---


def test_replay_reads_sorted_file_in_order(tmp_path):
    write_norm(tmp_path, "shaw", [alert(f"d{i}", f"2022-01-21T10:00:0{i}Z") for i in range(5)])
    src = ReplaySource("shaw", tmp_path)
    assert ids(src) == ["d0", "d1", "d2", "d3", "d4"]
    assert src.out_of_order == 0


def test_replay_sorts_out_of_order_file(tmp_path):
    write_norm(
        tmp_path,
        "shaw",
        [
            alert("late", "2022-01-21T10:00:05Z"),
            alert("early", "2022-01-21T10:00:01Z"),
            alert("b", "2022-01-21T10:00:03Z"),
            alert("a", "2022-01-21T10:00:03Z"),
        ],
    )
    src = ReplaySource("shaw", tmp_path)
    assert ids(src) == ["early", "a", "b", "late"]
    assert src.out_of_order == 2  # "early" sau "late", và "a" sau "b" cùng giây


def test_replay_mixed_timestamp_formats(tmp_path):
    write_norm(
        tmp_path,
        "shaw",
        [
            alert("wazuh", "2022-01-21T10:00:02.000+0000"),
            alert("ait", "2022-01-21T10:00:01.000000Z"),
        ],
    )
    assert ids(ReplaySource("shaw", tmp_path)) == ["ait", "wazuh"]


def test_replay_limit_since_until(tmp_path):
    write_norm(tmp_path, "shaw", [alert(f"d{i}", f"2022-01-21T10:00:0{i}Z") for i in range(6)])
    assert ids(ReplaySource("shaw", tmp_path, limit=2)) == ["d0", "d1"]
    assert ids(ReplaySource("shaw", tmp_path, since="2022-01-21T10:00:02Z", until="2022-01-21T10:00:04Z")) == [
        "d2",
        "d3",
        "d4",
    ]
    assert ids(ReplaySource("shaw", tmp_path, since="2022-01-21T10:00:02Z", limit=1)) == ["d2"]


def test_replay_speed_scales_waits(tmp_path):
    write_norm(
        tmp_path,
        "shaw",
        [
            alert("a", "2022-01-21T10:00:00Z"),
            alert("b", "2022-01-21T10:00:10Z"),
            alert("c", "2022-01-21T10:01:40Z"),
        ],
    )
    fc = FakeClock()
    src = ReplaySource("shaw", tmp_path, speed=10, clock=fc.clock, sleep=fc.sleep)
    assert ids(src) == ["a", "b", "c"]
    assert fc.sleeps == [1.0, 9.0]  # 10 giây / 10 và 90 giây / 10
    assert fc.now == pytest.approx(10.0)


def test_replay_max_gap_caps_quiet_periods(tmp_path):
    write_norm(
        tmp_path,
        "shaw",
        [
            alert("a", "2022-01-21T10:00:00Z"),
            alert("b", "2022-01-21T14:00:00Z"),  # im lặng 4 giờ
            alert("c", "2022-01-21T14:00:30Z"),
        ],
    )
    fc = FakeClock()
    src = ReplaySource("shaw", tmp_path, speed=1, max_gap=60, clock=fc.clock, sleep=fc.sleep)
    assert ids(src) == ["a", "b", "c"]
    assert fc.sleeps == [60.0, 30.0]


def test_replay_no_speed_never_sleeps(tmp_path):
    write_norm(tmp_path, "shaw", [alert("a", "2022-01-21T10:00:00Z"), alert("b", "2022-01-22T10:00:00Z")])
    fc = FakeClock()
    assert ids(ReplaySource("shaw", tmp_path, clock=fc.clock, sleep=fc.sleep)) == ["a", "b"]
    assert fc.sleeps == []


def test_replay_validate_rejects_bad_alert(tmp_path):
    bad = alert("bad", "2022-01-21T10:00:00Z")
    del bad["rule"]
    write_norm(tmp_path, "shaw", [bad])
    with pytest.raises(ValueError, match="bad"):
        list(ReplaySource("shaw", tmp_path, validate=True))


def test_replay_output_matches_contract(tmp_path):
    write_norm(tmp_path, "shaw", [alert("a", "2022-01-21T10:00:00.000+00:00")])
    (out,) = list(ReplaySource("shaw", tmp_path, validate=True))
    assert validate(out, "normalized_alert") == []


def test_replay_errors(tmp_path):
    with pytest.raises(ValueError):
        ReplaySource("nowhere", tmp_path)
    with pytest.raises(ValueError):
        ReplaySource("shaw", tmp_path, speed=0)
    with pytest.raises(FileNotFoundError, match="load_ait"):
        list(ReplaySource("shaw", tmp_path))


def test_replay_split_plays_scenarios_one_after_another(tmp_path):
    write_norm(tmp_path, "shaw", [alert("s1", "2022-01-29T10:00:00Z")])
    write_norm(tmp_path, "russellmitchell", [alert("r1", "2022-01-24T10:00:00Z", scenario="russellmitchell")])
    src = replay_split("dev", tmp_path)
    assert src.name == "replay:dev"
    assert ids(src) == ["r1", "s1"]  # theo tên kịch bản
    with pytest.raises(ValueError):
        replay_split("prod", tmp_path)


def test_cli_writes_jsonl(tmp_path, capsys):
    write_norm(tmp_path, "shaw", [alert(f"d{i}", f"2022-01-21T10:00:0{i}Z") for i in range(3)])
    out = tmp_path / "out" / "replay.jsonl"
    assert main(["--scenario", "shaw", "--norm-dir", str(tmp_path), "--out", str(out), "--validate"]) == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    assert [json.loads(x)["doc_id"] for x in lines] == ["d0", "d1", "d2"]
    assert "3 alert" in capsys.readouterr().err


def test_cli_summary_prints_no_alerts(tmp_path, capsys):
    write_norm(tmp_path, "shaw", [alert("d0", "2022-01-21T10:00:00Z")])
    assert main(["--scenario", "shaw", "--norm-dir", str(tmp_path), "--summary"]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "1 alert" in captured.err
