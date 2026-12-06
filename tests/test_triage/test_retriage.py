"""R43: cụm MISSING_EVIDENCE vì cửa sổ vượt CUỐI dữ liệu đã thu được gắn `ne_reason.retriage_after` để kết luận lại khi dữ liệu thu tới mốc đó.

Trên dev, 107 cụm MISSING_EVIDENCE đều thiếu slot `related_ip_activity` vì cửa sổ ±6 giờ vượt khoảng dữ liệu đã thu: 87 vượt phía CUỐI (hệ thống chạy thật
nhận alert liên tục nên chờ là đủ), 20 vượt phía ĐẦU (cần dữ liệu lịch sử, chờ không giúp được). Không đổi verdict và không thêm dòng đóng nào.
"""

from __future__ import annotations

import gzip
import json
from typing import Any

import pytest

from src.agents.triage.contracts import validate
from src.agents.triage.environment import build_environment
from src.agents.triage.investigate import window_complete_at
from src.agents.triage.ne_reason import retriage_after, retriage_due
from src.agents.triage.pipeline import run_clusters
from tests.test_tools.fakes import InMemoryStore, make_alert
from tests.test_tools.test_privilege_v4 import FakeCmdb

CID = "cl-shaw-962"
A, B = "NET_INT.1", "NET_INT.2"
TLS = "SURICATA TLS invalid record/traffic"
WIN = "cửa sổ [{lo}, {hi}) vượt khoảng dữ liệu đã thu thập [{dlo}, {dhi}]: không kết luận được là không có hoạt động đáng ngờ"


def _msg(lo: str, hi: str, dlo: str = "2022-01-28T06:00:00+00:00", dhi: str = "2022-01-29T19:00:00+00:00") -> str:
    return WIN.format(lo=lo, hi=hi, dlo=dlo, dhi=dhi)


# --- window_complete_at -------------------------------------------------------------------------------------------------------------------


def test_window_past_the_end_gives_the_end_of_the_window() -> None:
    assert window_complete_at(_msg("2022-01-29T12:00:00+00:00", "2022-01-30T00:00:00+00:00")) == "2022-01-30T00:00:00Z"


def test_the_mark_is_rounded_up_never_down_and_keeps_the_offset() -> None:
    """Làm tròn xuống thì watermark đúng bằng mốc vẫn thiếu dữ liệu (hi > data_hi) mà `retriage_due` đã trả cụm (Codex review PR-C3)."""
    assert window_complete_at(_msg("2022-01-29T12:00:00+00:00", "2022-01-30T00:00:00.900000+00:00")) == "2022-01-30T00:00:01Z"
    assert window_complete_at(_msg("2022-01-29T12:00:00+00:00", "2022-01-30T00:00:00.000001+00:00")) == "2022-01-30T00:00:01Z"
    assert window_complete_at(_msg("2022-01-29T12:00:00+00:00", "2022-01-30T07:00:00+07:00")) == "2022-01-30T00:00:00Z"  # múi giờ khác: đổi sang UTC


def test_retriage_never_fires_before_the_window_is_covered() -> None:
    hi = "2022-01-30T00:00:00.900000+00:00"
    mark = window_complete_at(_msg("2022-01-29T12:00:00+00:00", hi))
    verdict = {"cluster_id": "c", "ne_reason": {"code": "MISSING_EVIDENCE", "slots": ["x"], "rounds": 1, "retriage_after": mark}}
    assert retriage_due([verdict], "2022-01-30T00:00:00.900000Z") == []  # dữ liệu mới tới đúng hi: chưa đủ làm tròn lên
    assert retriage_due([verdict], mark) == ["c"]


@pytest.mark.parametrize(
    "message",
    [
        _msg("2022-01-28T01:00:00+00:00", "2022-01-28T13:00:00+00:00"),  # vượt phía ĐẦU: chờ không giúp được
        _msg("2022-01-28T01:00:00+00:00", "2022-01-30T00:00:00+00:00"),  # vượt cả hai phía: phần đầu không bao giờ có
        _msg("2022-01-29T07:00:00+00:00", "2022-01-29T19:00:00+00:00"),  # không vượt cuối (hi = data_hi)
        "cửa sổ vượt khoảng dữ liệu đã thu thập (id nội bộ doc-123)",  # không có mốc thời gian
        _msg("không-phải-ngày", "2022-01-30T00:00:00+00:00"),
        "",
        None,
    ],
    ids=["before-start", "both-sides", "inside", "no-timestamps", "garbage", "empty", "none"],
)
def test_window_that_waiting_cannot_fix_gives_nothing(message) -> None:
    assert window_complete_at(message) is None


# --- hàm thuần retriage_after / retriage_due -------------------------------------------------------------------------------------------------


class Q:
    def __init__(self, slot: str, qid: str) -> None:
        self.slot, self.question_id = slot, qid


def _err(qid: str, code: str = "WINDOW_OUTSIDE_DATA", at: str | None = "2022-01-30T00:00:00Z", status: str = "ERROR") -> dict[str, Any]:
    entry: dict[str, Any] = {"question_id": qid, "status": status, "error_code": code}
    if at:
        entry["window_complete_at"] = at
    return entry


def test_retriage_after_takes_the_latest_mark_only_when_every_missing_slot_is_a_window_after_end() -> None:
    planned = [Q("a", "q1"), Q("b", "q2")]
    assert retriage_after(planned, [_err("q1"), _err("q2", at="2022-01-30T06:00:00Z")], ["a", "b"]) == "2022-01-30T06:00:00Z"
    assert retriage_after(planned, [_err("q1"), _err("q2", code="MISSING_FIELD", at=None)], ["a", "b"]) is None  # một slot thiếu vì lý do khác
    assert retriage_after(planned, [_err("q1"), _err("q2", at=None)], ["a", "b"]) is None  # cửa sổ vượt phía đầu: không có mốc
    assert retriage_after(planned, [_err("q1")], ["a", "b"]) is None  # slot b không có entry nào
    assert retriage_after(planned, [_err("q1"), {"question_id": "q1", "status": "FOUND"}], ["a"]) is None  # entry không phải lỗi cửa sổ
    assert retriage_after(planned, [_err("q1", status="TIMEOUT")], ["a"]) is None
    assert retriage_after(planned, [], []) is None


def test_slots_outside_ne_reason_slots_are_not_considered() -> None:
    """Chỉ xét slot trong `slots` (slot của điều kiện đóng chưa thỏa): một slot chỉ-để-đọc thiếu vì cửa sổ vượt phía đầu không chặn mốc."""
    planned = [Q("decisive", "q1"), Q("context_only", "q7")]
    ledger = [_err("q1"), _err("q7", at=None)]
    assert retriage_after(planned, ledger, ["decisive"]) == "2022-01-30T00:00:00Z"
    assert retriage_after(planned, ledger, ["decisive", "context_only"]) is None


def test_retriage_due_uses_the_data_watermark() -> None:
    verdicts = [
        {"cluster_id": "c1", "ne_reason": {"code": "MISSING_EVIDENCE", "slots": ["x"], "rounds": 1, "retriage_after": "2022-01-30T00:00:00Z"}},
        {"cluster_id": "c2", "ne_reason": {"code": "MISSING_EVIDENCE", "slots": ["x"], "rounds": 1, "retriage_after": "2022-01-30T06:00:00Z"}},
        {"cluster_id": "c3", "ne_reason": {"code": "MISSING_EVIDENCE", "slots": ["x"], "rounds": 1}},  # chờ không giúp được
        {"cluster_id": "c4", "ne_reason": None},
        {"cluster_id": "c5"},
    ]
    assert retriage_due(verdicts, "2022-01-30T00:00:00Z") == ["c1"]
    assert retriage_due(verdicts, "2022-01-31T00:00:00Z") == ["c1", "c2"]
    assert retriage_due(verdicts, "2022-01-29T00:00:00Z") == []


# --- hợp đồng -----------------------------------------------------------------------------------------------------------------------------------


def test_evidence_contract_allows_window_complete_at_only_with_window_outside_data() -> None:
    evidence = json.loads(open("contracts/examples/evidence.valid.json", encoding="utf-8").read())[0]
    blank = {"source": None, "value": None, "untrusted": False}
    errored = {**evidence, **blank, "status": "ERROR", "error_code": "WINDOW_OUTSIDE_DATA"}
    assert validate({**errored, "window_complete_at": "2022-01-30T00:00:00Z"}, "evidence") == []
    assert validate({**errored, "window_complete_at": "không phải ngày"}, "evidence") != []
    assert validate({**errored, "error_code": "OTHER", "window_complete_at": "2022-01-30T00:00:00Z"}, "evidence") != []  # chỉ với WINDOW_OUTSIDE_DATA
    assert validate({k: v for k, v in errored.items() if k != "error_code"} | {"window_complete_at": "2022-01-30T00:00:00Z"}, "evidence") != []
    assert validate(errored, "evidence") == []  # ledger cũ vẫn hợp lệ


def test_verdict_contract_allows_retriage_after_only_with_missing_evidence() -> None:
    base = json.loads(open("contracts/examples/verdict.family.valid.json", encoding="utf-8").read())
    ne = {**base, "label": "NEEDS_EVIDENCE", "priority": None, "close_suggestion_allowed": False, "recommended_action": {"type": "escalate", "requires_approval": "tier2"}}
    missing = {"code": "MISSING_EVIDENCE", "slots": ["related_ip_activity"], "rounds": 1, "retriage_after": "2022-01-30T00:00:00Z"}
    assert validate({**ne, "ne_reason": missing}, "verdict") == []
    assert validate({**ne, "ne_reason": {**missing, "retriage_after": "không phải ngày"}}, "verdict") != []
    assert validate({**ne, "ne_reason": {**missing, "code": "BLOCKING_EVIDENCE"}}, "verdict") != []  # chỉ với MISSING_EVIDENCE
    assert validate({**ne, "ne_reason": {k: v for k, v in missing.items() if k != "retriage_after"}}, "verdict") == []  # verdict cũ vẫn hợp lệ


# --- chạy thật: pipeline với tool thật ------------------------------------------------------------------------------------------------------


def _env(tmp_path, own_ts: str, data: tuple[str, str], extra=()):
    """Cụm một alert TLS lúc `own_ts` (ngày 29), dữ liệu đã thu trải đúng `data` (hai alert biên). Cửa sổ ±6 giờ quanh `own_ts`. `extra`: alert quanh cụm."""
    own = [make_alert("o1", own_ts, "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature=TLS)]
    edges = [make_alert("e0", data[0], "52507", host="HOST_X", src_ip=None), make_alert("e1", data[1], "52507", host="HOST_X", src_ip=None)]
    alerts = [*own, *edges, *extra]
    cluster = {
        "schema_version": "1", "cluster_id": CID, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": "86601", "host": "HOST_SENSOR", "src_ip": A}, "first_ts": own_ts, "last_ts": own_ts,
        "alert_count": 1, "doc_ids": ["o1"], "representative_doc_id": "o1", "suricata_signatures": [TLS], "suppression": None, "reopen": False,
    }
    norm = tmp_path / "norm"
    norm.mkdir(parents=True)
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    return build_environment(InMemoryStore(alerts, {CID: cluster}), cmdb=FakeCmdb(), norm_dir=norm)


def _run(tmp_path, own_ts, data, extra=()):
    out = run_clusters([CID], _env(tmp_path, own_ts, data, extra), config="D", run_id="run-r43-test")
    return out.verdicts[0], out


def test_window_past_the_end_of_the_data_schedules_a_retriage(tmp_path) -> None:
    v, out = _run(tmp_path, "2022-01-29T18:00:00Z", ("2022-01-28T06:00:00Z", "2022-01-29T19:00:00Z"))
    assert v["label"] == "NEEDS_EVIDENCE" and v["ne_reason"]["code"] == "MISSING_EVIDENCE"
    # q1 và q10 (bao phủ) cùng chờ phần cửa sổ chưa có dữ liệu: cùng hẹn kết luận lại, không dùng dữ liệu tương lai để đóng
    assert v["ne_reason"]["slots"] == ["observation_coverage", "related_ip_activity"]
    assert v["ne_reason"]["retriage_after"] == "2022-01-30T00:00:00Z"  # last_ts + 6 giờ
    assert validate(v, "verdict") == []
    marks = [e for e in out.ledger if e.get("window_complete_at")]
    assert marks and all(e["error_code"] == "WINDOW_OUTSIDE_DATA" and e["status"] == "ERROR" for e in marks)
    assert all(validate(e, "evidence") == [] for e in out.ledger)


def test_fractional_second_timestamps_round_the_mark_up_end_to_end(tmp_path) -> None:
    """Cụm kết thúc ở 18:00:00.9: cuối cửa sổ là 00:00:00.9 hôm sau, mốc phải là 00:00:01 (làm tròn xuống sẽ cho kết luận lại khi dữ liệu chưa đủ)."""
    v, _ = _run(tmp_path, "2022-01-29T18:00:00.900000Z", ("2022-01-28T06:00:00Z", "2022-01-29T19:00:00Z"))
    assert v["ne_reason"]["code"] == "MISSING_EVIDENCE" and v["ne_reason"]["retriage_after"] == "2022-01-30T00:00:01Z"


def test_window_before_the_start_of_the_data_does_not_schedule_anything(tmp_path) -> None:
    v, out = _run(tmp_path, "2022-01-28T07:00:00Z", ("2022-01-28T06:00:00Z", "2022-01-29T19:00:00Z"))
    assert v["ne_reason"]["code"] == "MISSING_EVIDENCE" and "retriage_after" not in v["ne_reason"]
    assert not any("window_complete_at" in e for e in out.ledger) and validate(v, "verdict") == []


def test_window_past_both_sides_does_not_schedule_anything(tmp_path) -> None:
    v, _ = _run(tmp_path, "2022-01-29T12:00:00Z", ("2022-01-29T11:00:00Z", "2022-01-29T13:00:00Z"))
    assert v["ne_reason"]["code"] == "MISSING_EVIDENCE" and "retriage_after" not in v["ne_reason"]


def test_a_fully_observed_cluster_has_no_retriage(tmp_path) -> None:
    v, _ = _run(tmp_path, "2022-01-29T12:00:00Z", ("2022-01-28T06:00:00Z", "2022-01-29T19:00:00Z"))
    assert v.get("ne_reason", {}) is None or "retriage_after" not in (v.get("ne_reason") or {})


# --- tool blockers_in_observed_window + câu bước 2 q9 (chỉ đọc) -----------------------------------------------------------------------------

from src.agents.triage.facts import EXTRACTORS  # noqa: E402
from src.tools.base import ToolContext, run  # noqa: E402

pytestmark = pytest.mark.usefixtures("attested_sensor")  # coverage gate B: dòng đóng cần phê duyệt bao phủ

DATA = ("2022-01-28T06:00:00Z", "2022-01-29T19:00:00Z")
WEB = make_alert("w1", "2022-01-29T19:00:00Z", "31101", host="HOST_W", src_ip=A)  # đúng ở data_hi: biên phải nằm trong cửa sổ đã cắt
DNS = make_alert("n1", "2022-01-29T18:30:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature="ET INFO Observed DNS Query to .cloud TLD")
PARAMS = {"from": "2022-01-29T18:00:00Z", "to": "2022-01-29T18:00:00Z", "margin": "6h", "cluster_id": CID}


def _tool(tmp_path, template, extra=(), own_ts="2022-01-29T18:00:00Z", params=None):
    env = _env(tmp_path, own_ts, DATA, extra)
    ctx = ToolContext(store=env.clusters.store, scenario="shaw", split="dev", cmdb=FakeCmdb())
    res = run("related_alerts", template, params or PARAMS, ctx)
    assert validate(res, "tool_result") == []
    return res


def test_observed_window_tool_reads_what_the_full_window_tool_refuses(tmp_path) -> None:
    assert _tool(tmp_path / "a", "blockers_breakdown")["status"] == "ERROR"  # cửa sổ vượt cuối dữ liệu
    res = _tool(tmp_path / "b", "blockers_in_observed_window", extra=[WEB, DNS])
    assert res["status"] == "FOUND" and {(r["field"], r["value"]) for r in res["records"]} == {
        ("rule.id", "31101"), ("suricata_signature", "ET INFO Observed DNS Query to .cloud TLD")}
    assert res["host_alert_count_in_window"] >= 2


def test_observed_window_tool_none_means_something_was_observed_but_nothing_blocks(tmp_path) -> None:
    res = _tool(tmp_path, "blockers_in_observed_window", extra=[make_alert("t2", "2022-01-29T18:30:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature=TLS)])
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] > 0 and res["records"] == []


def test_observed_window_tool_errors_when_the_whole_window_is_outside_the_data(tmp_path) -> None:
    far = {**PARAMS, "from": "2022-02-10T00:00:00Z", "to": "2022-02-10T00:00:00Z"}
    res = _tool(tmp_path, "blockers_in_observed_window", params=far)
    assert res["status"] == "ERROR"


@pytest.mark.parametrize(
    ("entries", "expected"),
    [
        ([("rule.id", "31101")], "OTHER_PRESENT"),
        ([("suricata_signature", "ET INFO Observed DNS Query to .cloud TLD")], "BACKGROUND_ONLY"),
        ([("suricata_signature", "ET INFO Observed DNS Query to .cloud TLD"), ("rule.id", "5715")], "OTHER_PRESENT"),
        ([("suricata_signature", "ET NEW 2030 Thing")], "OTHER_PRESENT"),  # chữ ký lạ: không phải nền (fail-safe)
    ],
)
def test_observed_blockers_extractor(entries, expected) -> None:
    rows = [{"status": "FOUND", "evidence_id": f"ev-{i}", "value": v, "source": {"index": "i", "doc_id": f"d{i}", "field": f}} for i, (f, v) in enumerate(entries)]
    assert EXTRACTORS["observed_blockers"](rows)[0] == expected
    none = [{"status": "NONE", "evidence_id": "ev-n", "value": None, "source": None}]
    assert EXTRACTORS["observed_blockers"](none)[0] == "NONE_OBSERVED" and EXTRACTORS["observed_blockers"]([]) is None


def test_pipeline_q9_shows_observed_blockers_but_never_changes_the_verdict_or_lowers_attention(tmp_path) -> None:
    base_v, _ = _run(tmp_path / "base", "2022-01-29T18:00:00Z", DATA)
    for name, extra, slot_value in (
        ("other", [WEB], "OTHER_PRESENT"),
        ("background", [DNS], "BACKGROUND_ONLY"),
        ("none", [make_alert("t2", "2022-01-29T18:30:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature=TLS)], "NONE_OBSERVED"),
    ):
        v, out = _run(tmp_path / name, "2022-01-29T18:00:00Z", DATA, extra)
        assert v["fact_slots"]["related_ip_activity"]["value"] == "UNRESOLVED" and v["fact_slots"]["observed_blockers"]["value"] == slot_value, name
        assert v["label"] == "NEEDS_EVIDENCE" and v["close_suggestion_allowed"] is False and v["ne_reason"]["code"] == "MISSING_EVIDENCE", name
        assert v["ne_reason"]["attention"] == "HIGH" and v["ne_reason"]["rounds"] == 2 and v["ne_reason"]["retriage_after"] == "2022-01-30T00:00:00Z", name
        assert (v["label"], v["matched_row"]) == (base_v["label"], base_v["matched_row"]) and validate(v, "verdict") == []


def test_q9_is_not_asked_when_q1_is_answered(tmp_path) -> None:
    v, _ = _run(tmp_path, "2022-01-29T12:00:00Z", DATA, [make_alert("w1", "2022-01-29T13:00:00Z", "31101", host="HOST_W", src_ip=A)])
    assert v["fact_slots"]["related_ip_activity"]["value"] == "FOUND" and "observed_blockers" not in v["fact_slots"]


def test_q9_without_budget_keeps_missing_evidence_and_the_retriage_mark(tmp_path) -> None:
    """Câu chỉ đọc q9 thiếu ngân sách KHÔNG được đổi lý do thành BUDGET_EXHAUSTED hay làm mất `retriage_after` (Codex review PR-C3)."""
    import dataclasses

    from src.agents.triage.budget import Budget

    env = dataclasses.replace(_env(tmp_path, "2022-01-29T18:00:00Z", DATA, [WEB]), budget=Budget(max_questions=6))
    v = run_clusters([CID], env, config="D", run_id="run-r43-test").verdicts[0]
    assert v["ne_reason"]["code"] == "MISSING_EVIDENCE" and v["ne_reason"]["retriage_after"] == "2022-01-30T00:00:00Z" and v["ne_reason"]["rounds"] == 1
    assert "observed_blockers" not in v["fact_slots"]


def test_q9_is_not_asked_when_q1_is_unresolved_but_something_else_already_blocks(tmp_path) -> None:
    """q1 UNRESOLVED nhưng một slot quyết định khác đã chặn (alert thiếu chữ ký) thì lý do là BLOCKING_EVIDENCE: không tốn thêm lượt cho q9."""
    own = [make_alert("o1", "2022-01-29T18:00:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature=TLS),
           make_alert("o2", "2022-01-29T18:00:30Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B)]  # thiếu chữ ký
    edges = [make_alert("e0", DATA[0], "52507", host="HOST_X", src_ip=None), make_alert("e1", DATA[1], "52507", host="HOST_X", src_ip=None)]
    alerts = [*own, *edges, WEB]
    cluster = {
        "schema_version": "1", "cluster_id": CID, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": "86601", "host": "HOST_SENSOR", "src_ip": A}, "first_ts": "2022-01-29T18:00:00Z", "last_ts": "2022-01-29T18:00:30Z",
        "alert_count": 2, "doc_ids": ["o1", "o2"], "representative_doc_id": "o1", "suricata_signatures": [TLS], "suppression": None, "reopen": False,
    }
    norm = tmp_path / "norm"
    norm.mkdir(parents=True)
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    env = build_environment(InMemoryStore(alerts, {CID: cluster}), cmdb=FakeCmdb(), norm_dir=norm)
    v = run_clusters([CID], env, config="D", run_id="run-r43-test").verdicts[0]
    assert v["fact_slots"]["related_ip_activity"]["value"] == "UNRESOLVED" and v["fact_slots"]["cluster_unexplained_alerts"]["value"] == "FOUND"
    assert v["ne_reason"]["code"] == "BLOCKING_EVIDENCE" and v["ne_reason"]["rounds"] == 1 and "observed_blockers" not in v["fact_slots"]


def test_q9_answer_is_yes_when_any_blocker_was_observed(tmp_path) -> None:
    """q9 hỏi "có alert chặn nào trong phần đã thu không" (mọi loại): OTHER_PRESENT và BACKGROUND_ONLY đều YES, NONE_OBSERVED là NO."""
    quiet = make_alert("t2", "2022-01-29T18:30:00Z", "86601", host="HOST_SENSOR", src_ip=A, dst_ip=B, signature=TLS)
    for name, extra, answer in (("other", [WEB], "YES"), ("background", [DNS], "YES"), ("none", [quiet], "NO")):
        v, _ = _run(tmp_path / name, "2022-01-29T18:00:00Z", DATA, extra)
        assert {a["question_id"]: a["answer"] for a in v["answers"]}["tls_noise#q9"] == answer, name
