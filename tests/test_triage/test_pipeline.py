"""Pipeline end-to-end (plan → investigate → slot → entailment → Verifier → ghi file) bằng toolbox giả.

Dữ liệu giả nhưng đúng hợp đồng: bản ghi trong `DictRecordStore` khớp từng giá trị mà toolbox trích dẫn, nên Verifier
chạy thật. Test thật trên dữ liệu dev (cần data/normalized) là bước tích hợp, không nằm ở đây.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from cryptography.fernet import Fernet

from src.agents.triage.contracts import validate
from src.agents.triage.guard.mapping_store import EncryptedMappingStore
from src.agents.triage.pipeline import Environment, PipelineError, make_run_id, run, run_clusters
from src.agents.triage.policy import load_policies
from src.agents.triage.verifier import CompositeRecordStore, DictRecordStore
from src.context import SimulatedCMDB
from src.tools.asset_lookup import CmdbRecordStore
from tests.test_triage.fakes import IDX, FakeToolbox, rec, tool_result

POLICIES = load_policies()
WS_CLUSTER, WS_BENIGN, PE_TP, PE_BTP, OTHER = (
    "cl-shaw-2339", "cl-shaw-100", "cl-shaw-2377", "cl-shaw-1067", "cl-shaw-5")


def _cluster(cid: str, rule_id: str, src_ip: str | None = "NET_EXT.122", **extra: Any) -> dict[str, Any]:
    return {
        "schema_version": "1", "cluster_id": cid, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": rule_id, "host": "HOST_004", "src_ip": src_ip},
        "first_ts": "2022-01-24T02:10:00.000000Z", "last_ts": "2022-01-24T03:46:00.000000Z", "alert_count": 4,
        "doc_ids": ["a1"], "representative_doc_id": "a1", "suricata_signatures": [], "suppression": None,
        "reopen": False, **extra,
    }


CLUSTERS = {
    WS_CLUSTER: _cluster(WS_CLUSTER, "31101"),
    WS_BENIGN: _cluster(WS_BENIGN, "31101", src_ip="NET_EXT.7"),
    PE_TP: _cluster(PE_TP, "5402", src_ip=None),
    PE_BTP: _cluster(PE_BTP, "5501", src_ip=None),
    OTHER: _cluster(OTHER, "5503"),
}

# Bản ghi mà Verifier tra lại. Giá trị phải khớp đúng những gì toolbox trích dẫn.
ALERTS = {
    "ua1": {"user_agent": "WPScan v3.8.20 (https://wpscan.com)"},
    "r1": {"rule": {"id": "31151"}}, "r2": {"rule": {"id": "31104"}},
    "s1": {"rule": {"id": "31101"}}, "s2": {"rule": {"id": "31101"}},
    "p1": {"process": "sshd"},
    "h1": {"host": "HOST_1", "dst_ip": "NET_B.1"},  # record của hosts_touched_by_source (v3) và peer_breadth_by_source (v6): một đối tác
    **{f"u{i}": {"url": f"/page{i}"} for i in range(6)},
    "nc0": {"url": "/remote.php/dav/files/USER_A/Photo.jpg?x=32&y=32&preview=1"},  # v4 (4.4c): 404 ảnh thu nhỏ Nextcloud của cụm benign
}


def _store(extra: dict[str, Any] | None = None) -> DictRecordStore:
    return DictRecordStore({IDX: {**ALERTS, **(extra or {})}})


def _ws_tp(p):  # q1 wpscan, q2 hoạt động quét khác, q4 nhiều URL
    return {
        "scanner": tool_result("log_search", "scanner_signature_in_cluster", p, records=[
            rec("user_agent", ALERTS["ua1"]["user_agent"], "ua1", True)]),
        "same": tool_result("related_alerts", "same_source_scan_alerts", p, records=[
            rec("rule.id", "31151", "r1"), rec("rule.id", "31104", "r2")], count=400),
        "urls": tool_result("log_search", "distinct_urls_in_cluster", p, records=[
            rec("url", f"/page{i}", f"u{i}", True) for i in range(6)], count=6),
    }


def _toolbox_ws(kind: str) -> FakeToolbox:
    if kind == "tp":
        return FakeToolbox({
            ("log_search", "scanner_signature_in_cluster"): lambda p: _ws_tp(p)["scanner"],
            ("related_alerts", "same_source_scan_alerts"): lambda p: _ws_tp(p)["same"],
            ("log_search", "distinct_urls_in_cluster"): lambda p: _ws_tp(p)["urls"],
        })
    return FakeToolbox({  # benign: không dấu vết công cụ, không hoạt động quét khác; cửa sổ có log
        ("log_search", "scanner_signature_in_cluster"): lambda p: tool_result(
            "log_search", "scanner_signature_in_cluster", p, "NONE", count=9),
        ("related_alerts", "same_source_scan_alerts"): lambda p: tool_result(
            "related_alerts", "same_source_scan_alerts", p, "NONE", count=60),
        ("log_search", "distinct_urls_in_cluster"): lambda p: tool_result(
            "log_search", "distinct_urls_in_cluster", p, records=[rec("url", ALERTS["nc0"]["url"], "nc0", True)], count=9),
    })


@pytest.fixture
def cmdb_env(tmp_path):
    mapping = EncryptedMappingStore(tmp_path / "mapping.enc", Fernet.generate_key())
    return mapping, SimulatedCMDB(mapping)


def make_env(cmdb_env, *, store: DictRecordStore | None = None, ws: str = "tp", pe_tp_scan=True,
             pe_overrides: dict | None = None) -> Environment:
    mapping, cmdb = cmdb_env
    user = mapping.pseudonymize("USER", "jhall")  # local_account trong CMDB giả lập
    toolboxes = {
        WS_CLUSTER: _toolbox_ws(ws), WS_BENIGN: _toolbox_ws("benign"),
        PE_TP: FakeToolbox({
            ("asset_lookup", "user_profile"): lambda p: tool_result("asset_lookup", "user_profile", p, records=[
                rec("account_type", "local_account", user, index="cmdb"), rec("privileged", False, user, index="cmdb")],
                count=None),
            ("related_alerts", "scan_alerts_before_on_host"): lambda p: tool_result(
                "related_alerts", "scan_alerts_before_on_host", p,
                "FOUND" if pe_tp_scan else "NONE",
                [rec("rule.id", "31101", "s1"), rec("rule.id", "31101", "s2")] if pe_tp_scan else [], count=300),
            **(pe_overrides or {}),
        }),
        PE_BTP: FakeToolbox({
            ("log_search", "session_process"): lambda p: tool_result(
                "log_search", "session_process", p, records=[rec("process", "sshd", "p1")], count=2),
            ("asset_lookup", "user_profile"): lambda p: tool_result("asset_lookup", "user_profile", p, "NONE", count=None),
            ("related_alerts", "scan_alerts_before_on_host"): lambda p: tool_result(
                "related_alerts", "scan_alerts_before_on_host", p, "NONE", count=25),
        }),
    }
    return Environment(
        clusters=CLUSTERS,
        alert_of=lambda c: {"doc_id": c["representative_doc_id"], "user": user},
        toolbox_for=lambda c: toolboxes[c["cluster_id"]],
        record_store=CompositeRecordStore({"alerts-": store or _store(), "cmdb": CmdbRecordStore(cmdb)}),
        policies=POLICIES,
    )


# --- Kết quả ------------------------------------------------------------------------------------------------


def test_wpscan_cluster_is_tp_high_and_passes_the_verifier(cmdb_env) -> None:
    v = run(WS_CLUSTER, make_env(cmdb_env))
    assert validate(v, "verdict") == []
    assert (v["path"], v["label"], v["priority"], v["matched_row"]) == ("family", "TP", "HIGH", 1)
    assert (v["family"], v["policy_version"], v["verifier"], v["confidence"]) == ("web_scan", 6, "pass", None)
    assert v["close_suggestion_allowed"] is False and v["recommended_action"]["requires_approval"] == "tier2"
    assert {s: f["value"] for s, f in v["fact_slots"].items() if s not in ("probe_paths", "request_explained", "web_followup")} == {
        "scanner_signature": "WPSCAN", "scan_activity_same_source": "FOUND", "scan_breadth": "WIDE",
        "source_host_breadth": "NARROW", "source_peer_breadth": "NARROW"}
    assert len(v["evidence_refs"]) >= 2 and v["unanswered_required"] == []


def test_benign_cluster_is_btp_and_closable_after_the_verifier_passes(cmdb_env) -> None:
    v = run(WS_BENIGN, make_env(cmdb_env))
    assert validate(v, "verdict") == []
    assert (v["label"], v["priority"], v["matched_row"], v["verifier"]) == ("BTP", None, 10, "pass")  # v4 (4.4c): dòng chặn q8 đứng trước dòng đóng
    assert v["close_suggestion_allowed"] is True and v["recommended_action"]["type"] == "close"


def test_lone_dirb_is_never_closed_as_benign(cmdb_env) -> None:
    """dirb dùng User-Agent giống trình duyệt và có thể đứng một mình: không dấu vết công cụ, không hoạt động quét
    khác, nhưng chạm nhiều URL. Phải ra NEEDS_EVIDENCE, tuyệt đối không phải BTP có gợi ý đóng."""
    env = make_env(cmdb_env)
    toolbox = env.toolbox_for(CLUSTERS[WS_BENIGN])
    toolbox.responses[("log_search", "distinct_urls_in_cluster")] = lambda p: tool_result(
        "log_search", "distinct_urls_in_cluster", p, records=[rec("url", f"/page{i}", f"u{i}", True) for i in range(6)])
    v = run(WS_BENIGN, env)
    assert (v["label"], v["close_suggestion_allowed"], v["fact_slots"]["scan_breadth"]["value"]) == (
        "NEEDS_EVIDENCE", False, "WIDE")
    assert v["recommended_action"]["type"] == "escalate"


@pytest.mark.parametrize("bad", ["../../etc/passwd", "cl-shaw-1/../x", "cl-shaw-", "CL-SHAW-1", "cl-shaw-1\n", ""])
def test_malformed_cluster_id_is_rejected_before_it_reaches_paths(cmdb_env, tmp_path, bad) -> None:
    """cluster_id từ API đi vào run_id và tên thư mục kết quả: không được chứa ký tự đường dẫn."""
    with pytest.raises(ValueError):
        run_clusters([bad], make_env(cmdb_env), out_dir=tmp_path / "runs")
    assert not (tmp_path / "runs").exists()


def test_5402_after_scan_is_tp_critical_with_cmdb_evidence_verified(cmdb_env) -> None:
    """actor_class cite bằng chứng index cmdb: Verifier phải tra được qua CmdbRecordStore."""
    v = run(PE_TP, make_env(cmdb_env))
    assert validate(v, "verdict") == []
    assert (v["family"], v["label"], v["priority"], v["verifier"]) == ("privilege_escalation", "TP", "CRITICAL", "pass")
    assert v["fact_slots"]["actor_class"]["value"] == "LOCAL_ACCOUNT"
    assert "session_via" not in v["fact_slots"]  # không áp cho 5402


def test_5501_ssh_session_with_a_clean_auth_check_is_still_not_closed(cmdb_env) -> None:
    """D4b (23/11) vẫn giữ. q4 (related_alerts/auth_failures_before_on_host, v3) chỉ xét [first_ts - 60m, first_ts) và is_auth_failure chỉ đọc rule.groups,
    nên thất bại GIỮA hai phiên của cùng cụm, đúng bằng first_ts, hoặc alert thiếu groups đều ra NONE có log (Codex review 26/11, đã tái hiện bằng
    log tổng hợp qua pipeline thật). Dòng đóng chỉ quay lại khi template phủ [first_ts - 60m, last_ts] và coi thiếu metadata là UNRESOLVED."""
    v = run(PE_BTP, make_env(cmdb_env))
    assert validate(v, "verdict") == []
    assert (v["label"], v["matched_row"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", 5, False)
    assert v["recommended_action"]["type"] == "escalate"
    assert v["fact_slots"]["session_via"]["value"] == "SSH"
    assert v["fact_slots"]["auth_failures_before_session"]["value"] == "NONE"  # q4 vẫn được hỏi, cho analyst đọc
    assert v["fact_slots"]["actor_class"] == {"value": "UNRESOLVED", "evidence": []}  # không có hồ sơ


@pytest.mark.parametrize("kind", ["failure", "timeout", "empty_window"])
def test_5501_auth_failure_check_never_changes_the_verdict_to_closable(cmdb_env, kind) -> None:
    """Có thất bại, tool lỗi hoặc cửa sổ không có log: q4 ra FOUND / UNRESOLVED và verdict vẫn NEEDS_EVIDENCE, không đóng."""
    answers = {
        "failure": tool_result("related_alerts", "auth_failures_before_on_host", {}, records=[rec("rule.id", "2501", "f1")], count=12),
        "timeout": tool_result("related_alerts", "auth_failures_before_on_host", {}, "TIMEOUT", count=None, error="vượt 5000 ms"),
        "empty_window": tool_result("related_alerts", "auth_failures_before_on_host", {}, "NONE", count=0),
    }
    expected_slot = {"failure": "FOUND", "timeout": "UNRESOLVED", "empty_window": "UNRESOLVED"}[kind]
    env = make_env(cmdb_env, store=_store({"f1": {"rule": {"id": "2501"}}}))
    env.toolbox_for(CLUSTERS[PE_BTP]).responses[("related_alerts", "auth_failures_before_on_host")] = (
        lambda p, kind=kind: {**answers[kind], "params": dict(p)})
    v = run(PE_BTP, env)
    assert v["fact_slots"]["auth_failures_before_session"]["value"] == expected_slot
    assert (v["label"], v["matched_row"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", 5, False)


def test_tool_timeout_makes_a_required_slot_unresolved_and_the_verdict_needs_evidence(cmdb_env) -> None:
    env = make_env(cmdb_env, pe_overrides={
        ("related_alerts", "scan_alerts_before_on_host"): lambda p: tool_result(
            "related_alerts", "scan_alerts_before_on_host", p, "TIMEOUT", count=None, error="vượt 5000 ms")})
    v = run(PE_TP, env)
    assert validate(v, "verdict") == []
    assert (v["label"], v["matched_row"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", 5, False)
    assert v["unanswered_required"] == ["privilege_escalation#q3"]
    assert v["fact_slots"]["host_recently_attacked"]["value"] == "UNRESOLVED"


def test_empty_window_never_becomes_btp(cmdb_env) -> None:
    """D2: NONE mà host không có alert nào trong cửa sổ thì không được kết luận 'không có X'."""
    env = make_env(cmdb_env)
    env.toolbox_for(CLUSTERS[PE_BTP]).responses[("related_alerts", "scan_alerts_before_on_host")] = (
        lambda p: tool_result("related_alerts", "scan_alerts_before_on_host", p, "NONE", count=0))
    v = run(PE_BTP, env)
    assert v["label"] == "NEEDS_EVIDENCE" and v["close_suggestion_allowed"] is False


# --- Verifier và cấu hình ----------------------------------------------------------------------------------


def _store_missing_the_scanner_doc() -> DictRecordStore:
    alerts = {k: v for k, v in ALERTS.items() if k != "ua1"}
    return DictRecordStore({IDX: alerts})


def test_config_d_downgrades_when_a_citation_cannot_be_verified(cmdb_env) -> None:
    v = run(WS_CLUSTER, make_env(cmdb_env, store=_store_missing_the_scanner_doc()), config="D")
    assert validate(v, "verdict") == []
    assert (v["label"], v["downgraded_from"], v["verifier"], v["close_suggestion_allowed"]) == (
        "NEEDS_EVIDENCE", "TP", "fail", False)
    assert v["priority"] == "HIGH"  # giả thuyết TP còn mở (C3)
    assert "Verifier fail" in v["reasoning"]


def test_config_c_reports_fail_but_keeps_the_label(cmdb_env) -> None:
    """D1: C chạy Verifier nhưng không hạ verdict, để so D với C đo được tác dụng của Verifier."""
    v = run(WS_CLUSTER, make_env(cmdb_env, store=_store_missing_the_scanner_doc()), config="C")
    assert (v["label"], v["downgraded_from"], v["verifier"]) == ("TP", None, "fail")


def test_btp_whose_citation_fails_cannot_be_closed(cmdb_env) -> None:
    env = make_env(cmdb_env)
    env.toolbox_for(CLUSTERS[WS_BENIGN]).responses[("log_search", "distinct_urls_in_cluster")] = lambda p: tool_result(
        "log_search", "distinct_urls_in_cluster", p, records=[rec("url", ALERTS["nc0"]["url"], "zz", True)])  # URL hợp lệ (q7 APP_BEHAVIOR) nhưng doc_id không có trong store
    v = run(WS_BENIGN, env)
    assert v["verifier"] == "fail" and v["close_suggestion_allowed"] is False
    assert v["label"] == "NEEDS_EVIDENCE" and v["downgraded_from"] == "BTP" and v["recommended_action"]["type"] != "close"


@pytest.mark.parametrize("config", ["A", "R", "E"])
def test_other_configs_do_not_use_this_pipeline(cmdb_env, config) -> None:
    with pytest.raises(ValueError, match="không đi qua pipeline"):
        run(WS_CLUSTER, make_env(cmdb_env), config=config)


# --- Phạm vi, nhiều cụm, ghi file -----------------------------------------------------------------------------


def test_cluster_outside_every_family_is_needs_evidence_not_an_error(cmdb_env) -> None:
    """A2.3: không còn OutOfScopeError. Cụm không policy, không template ra NEEDS_EVIDENCE, không gợi ý đóng."""
    out = run_clusters([WS_CLUSTER, OTHER], make_env(cmdb_env))
    by_cluster = {v["cluster_id"]: v for v in out.verdicts}
    assert by_cluster[WS_CLUSTER]["path"] == "family"
    assert (by_cluster[OTHER]["path"], by_cluster[OTHER]["label"]) == ("out_of_family", "NEEDS_EVIDENCE")
    assert by_cluster[OTHER]["close_suggestion_allowed"] is False


@pytest.mark.parametrize("ids", [[], [WS_CLUSTER, WS_CLUSTER], ["cl-shaw-99999"]])
def test_bad_cluster_list_is_rejected(cmdb_env, ids) -> None:
    with pytest.raises(ValueError):
        run_clusters(ids, make_env(cmdb_env))


def test_one_run_over_several_clusters_is_consistent(cmdb_env) -> None:
    out = run_clusters([WS_CLUSTER, WS_BENIGN, PE_TP, PE_BTP], make_env(cmdb_env))
    assert [v["label"] for v in out.verdicts] == ["TP", "BTP", "TP", "NEEDS_EVIDENCE"]
    assert {v["run_id"] for v in out.verdicts} == {out.run["run_id"]}
    ids = [e["evidence_id"] for e in out.ledger]
    assert len(ids) == len(set(ids))  # duy nhất trong run, qua nhiều cụm
    assert out.run["policy_versions"] == {"web_scan": 6, "privilege_escalation": 4}
    assert out.run["context_tag"] == "context-v2"
    assert validate(out.run, "run") == [] and out.run["config"] == "D" and out.run["model"] is None


def test_outputs_are_written_and_round_trip(cmdb_env, tmp_path) -> None:
    out = run_clusters([WS_CLUSTER], make_env(cmdb_env), out_dir=tmp_path / "runs")
    folder = tmp_path / "runs" / out.run["run_id"]
    assert out.out_dir == folder
    assert json.loads((folder / "run.json").read_text(encoding="utf-8")) == out.run
    assert json.loads((folder / "verdict.json").read_text(encoding="utf-8")) == out.verdicts[0]
    ledger = [json.loads(line) for line in (folder / "ledger.jsonl").read_text(encoding="utf-8").splitlines()]
    assert ledger == out.ledger and all(validate(e, "evidence") == [] for e in ledger)
    assert [json.loads(line) for line in (folder / "verdicts.jsonl").read_text(encoding="utf-8").splitlines()] == out.verdicts


def test_several_clusters_write_verdicts_jsonl_but_no_single_verdict_file(cmdb_env, tmp_path) -> None:
    out = run_clusters([WS_CLUSTER, WS_BENIGN], make_env(cmdb_env), out_dir=tmp_path / "runs")
    folder = tmp_path / "runs" / out.run["run_id"]
    assert not (folder / "verdict.json").exists() and (folder / "verdicts.jsonl").exists()


def test_pipeline_error_is_raised_before_anything_is_written(cmdb_env, tmp_path, monkeypatch) -> None:
    import src.agents.triage.pipeline as pipeline

    monkeypatch.setattr(pipeline, "validate", lambda instance, name: ["hỏng"] if name == "run" else [])
    with pytest.raises(PipelineError, match="hỏng"):
        run_clusters([WS_CLUSTER], make_env(cmdb_env), out_dir=tmp_path / "runs")
    assert not (tmp_path / "runs").exists()


def test_verdict_reasoning_never_copies_log_text(cmdb_env) -> None:
    """Giá trị slot và dòng entailment thôi; User-Agent từ log (untrusted) không được lọt vào lý do."""
    v = run(WS_CLUSTER, make_env(cmdb_env))
    assert "wpscan.com" not in v["reasoning"] and "WPScan v3" not in v["reasoning"]
    assert "WPSCAN" in v["reasoning"]


def test_run_id_format() -> None:
    now = datetime(2026, 11, 21, 10, 15, 0, tzinfo=UTC)
    assert make_run_id("dev", "D", "cl-russellmitchell-1329", now=now) == "run-20261121-101500-dev-D-cl-russellmitchell-1329"
    assert make_run_id("dev", "D", now=now) == "run-20261121-101500-dev-D"
    assert make_run_id("dev", "D", "cl-" + "x" * 80, now=now) == "run-20261121-101500-dev-D"  # quá dài: bỏ hậu tố
