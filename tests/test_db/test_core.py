"""Nhóm 1 (spec §6.1): runs, clusters, evidence, verdicts, verdict_evidence."""

from __future__ import annotations

import pytest

from tests.test_db.fixtures import (
    insert_cluster,
    insert_evidence,
    insert_run,
    insert_verdict,
    load_example,
    make_cluster,
    make_run,
    rejected,
    seed_family_case,
)


def _refs(conn, verdict_id) -> list[str]:
    rows = conn.execute(
        "SELECT evidence_id FROM verdict_evidence WHERE verdict_id = %s ORDER BY evidence_id", (verdict_id,)
    ).fetchall()
    return [r[0] for r in rows]


def _seed_out_of_family(conn):
    insert_run(conn, make_run("run-20261116-dev-A-01", "A"))
    insert_cluster(conn, make_cluster("cl-shaw-7"))


# Ràng buộc phải bắt được từng ca — test đỏ nếu ràng buộc bị xoá hoặc bị ràng buộc khác che.
EXPECTED_CONSTRAINT = {
    "path ngoài enum": "ck_verdicts_path",
    "label ngoài enum": "ck_verdicts_label",
    "priority ngoài enum": "ck_verdicts_priority",
    "verifier ngoài enum": "ck_verdicts_verifier",
    "downgraded_from ngoài enum": "ck_verdicts_downgraded_from",
    "action ngoài enum": "ck_verdicts_action_type",
    "requires_approval ngoài enum": "ck_verdicts_requires_approval",
    "family có confidence": "ck_verdicts_family_path",
    "family thiếu family": "ck_verdicts_family_path",
    "family thiếu policy_version": "ck_verdicts_family_path",
    "family thiếu matched_row": "ck_verdicts_family_path",
    "TP thiếu priority": "ck_verdicts_tp_has_priority",
    "FP có priority": "ck_verdicts_benign_no_priority",
    "TP gợi ý đóng": "ck_verdicts_close_conditions",
    "NEEDS_EVIDENCE gợi ý đóng": "ck_verdicts_close_conditions",
    "downgraded_from với nhãn khác NEEDS_EVIDENCE": "ck_verdicts_downgrade_label",
    "gợi ý đóng nhưng action escalate": "ck_verdicts_close_iff_action",
    "action close nhưng không cho đóng": "ck_verdicts_close_iff_action",
    "gợi ý đóng khi verifier fail": "ck_verdicts_close_conditions",
    "block_ip duyệt bởi tier1": "ck_verdicts_destructive_needs_tier2",
    "lock_account duyệt bởi tier1": "ck_verdicts_destructive_needs_tier2",
    "cost âm": "ck_verdicts_cost",
    "latency âm": "ck_verdicts_latency",
    "matched_row = 0": "ck_verdicts_matched_row",
    "policy_version = 0": "ck_verdicts_policy_version",
    "out_of_family thiếu confidence": "ck_verdicts_out_of_family_path",
    "out_of_family có family": "ck_verdicts_out_of_family_path",
    "out_of_family có policy_version": "ck_verdicts_out_of_family_path",
    "out_of_family có matched_row": "ck_verdicts_out_of_family_path",
    "out_of_family gợi ý đóng": "ck_verdicts_close_conditions",
    "confidence > 1": "ck_verdicts_confidence_range",
    "confidence < 0": "ck_verdicts_confidence_range",
    "FOUND thiếu source": "ck_evidence_found_shape",
    "FOUND thiếu value": "ck_evidence_found_shape",
    "NONE có source": "ck_evidence_found_shape",
    "NONE có untrusted": "ck_evidence_found_shape",
    "SKIPPED_BUDGET có source": "ck_evidence_found_shape",
    "status ngoài enum": "ck_evidence_status",
    "evidence_id sai dạng": "ck_evidence_evidence_id",
    "host_alert_count âm": "ck_evidence_host_count",
    "query_hash quá ngắn": "ck_evidence_query_hash",
    "run_id sai dạng": "ck_runs_run_id",
    "config ngoài enum": "ck_runs_config",
    "split ngoài enum": "ck_runs_split",
    "git_sha sai dạng": "ck_runs_git_sha",
    "temperature khác 0": "ck_runs_temperature",
    "repeat_index = 0": "ck_runs_repeat_index",
    "cluster_id sai dạng": "ck_clusters_cluster_id",
    "last_ts trước first_ts": "ck_clusters_ts_order",
    "alert_count = 0": "ck_clusters_alert_count",
    "suppression ngoài enum": "ck_clusters_suppression",
}


# ---------- nạp ví dụ hợp đồng ----------


def test_contract_examples_load_and_verdict_evidence_is_derived(conn):
    verdict_id = seed_family_case(conn)

    assert _refs(conn, verdict_id) == ["ev-0001", "ev-0002", "ev-0003"]
    row = conn.execute(
        "SELECT label, priority, path, action_type, requires_approval, close_suggestion_allowed, policy_version,"
        " matched_row, cost_usd FROM verdicts WHERE id = %s",
        (verdict_id,),
    ).fetchone()
    assert row[:8] == ("TP", "CRITICAL", "family", "block_ip", "tier2", False, 1, 1)
    assert float(row[8]) == pytest.approx(0.0021)


def test_out_of_family_example_loads_without_evidence(conn):
    _seed_out_of_family(conn)

    verdict_id = insert_verdict(conn, load_example("verdict.out_of_family.valid.json"))

    assert _refs(conn, verdict_id) == []


def test_family_close_suggestion_is_accepted(conn):
    """Ca hợp lệ duy nhất được gợi ý đóng: family, FP/BTP, verifier pass, action close."""
    seed_family_case(conn)
    insert_run(conn, make_run("run-20261116-dev-D-02"))
    verdict = load_example("verdict.family.valid.json")
    verdict.update(
        run_id="run-20261116-dev-D-02", label="FP", priority=None, close_suggestion_allowed=True,
        recommended_action={"type": "close", "requires_approval": "tier1"},
        evidence_refs=[], fact_slots={}, answers=[],
    )

    insert_verdict(conn, verdict)


def test_invalid_contract_example_out_of_family_close_is_rejected(conn):
    seed_family_case(conn)
    insert_cluster(conn, make_cluster("cl-shaw-7"))

    rejected(conn, insert_verdict, load_example("invalid/verdict.out_of_family_close.json"))


def test_one_verdict_per_run_and_cluster(conn):
    seed_family_case(conn)

    rejected(conn, insert_verdict, load_example("verdict.family.valid.json"))


# ---------- verdict_evidence: lớp bảo vệ thứ hai ----------


def test_verdict_citing_unknown_evidence_is_rejected(conn):
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())
    for ev in load_example("evidence.valid.json"):
        insert_evidence(conn, ev)
    verdict = load_example("verdict.family.valid.json")
    verdict["evidence_refs"] = ["ev-0001", "ev-9999"]

    rejected(conn, insert_verdict, verdict)
    assert conn.execute("SELECT count(*) FROM verdicts").fetchone()[0] == 0


@pytest.mark.parametrize("where", ["fact_slots", "answers"])
def test_unknown_evidence_in_nested_refs_is_rejected(conn, where):
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())
    for ev in load_example("evidence.valid.json"):
        insert_evidence(conn, ev)
    verdict = load_example("verdict.family.valid.json")
    if where == "fact_slots":
        verdict["fact_slots"]["source_class"]["evidence"] = ["ev-9999"]
    else:
        verdict["answers"][0]["evidence"] = ["ev-9999"]

    rejected(conn, insert_verdict, verdict)


def test_verdict_citing_evidence_of_another_cluster_is_rejected(conn):
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())
    insert_cluster(conn, make_cluster("cl-russellmitchell-32"))
    for ev in load_example("evidence.valid.json"):
        insert_evidence(conn, ev)
    verdict = load_example("verdict.family.valid.json")
    verdict["cluster_id"] = "cl-russellmitchell-32"

    rejected(conn, insert_verdict, verdict)


def test_verdict_citing_evidence_of_another_run_is_rejected(conn):
    seed_family_case(conn)
    insert_run(conn, make_run("run-20261116-dev-D-02"))
    verdict = load_example("verdict.family.valid.json")
    verdict["run_id"] = "run-20261116-dev-D-02"

    rejected(conn, insert_verdict, verdict)


# ---------- CHECK của verdict (R12 + allOf của verdict.json) ----------


def _family(**changes):
    v = load_example("verdict.family.valid.json")
    v.update(changes)
    return v


def _oof(**changes):
    v = load_example("verdict.out_of_family.valid.json")
    v.update(changes)
    return v


FAMILY_VIOLATIONS = {
    "path ngoài enum": dict(path="mixed"),
    "label ngoài enum": dict(label="MAYBE"),
    "priority ngoài enum": dict(priority="MEDIUM"),
    "verifier ngoài enum": dict(verifier="unknown"),
    "downgraded_from ngoài enum": dict(label="NEEDS_EVIDENCE", downgraded_from="NEEDS_EVIDENCE"),
    "action ngoài enum": dict(recommended_action={"type": "reboot", "requires_approval": "tier2"}),
    "requires_approval ngoài enum": dict(recommended_action={"type": "escalate", "requires_approval": "tier3"}),
    "family có confidence": dict(confidence=0.5),
    "family thiếu family": dict(family=None),
    "family thiếu policy_version": dict(policy_version=None),
    "family thiếu matched_row": dict(matched_row=None),
    "TP thiếu priority": dict(priority=None),
    "FP có priority": dict(label="FP", priority="LOW", recommended_action={"type": "none", "requires_approval": "tier1"}),
    "TP gợi ý đóng": dict(close_suggestion_allowed=True, recommended_action={"type": "close", "requires_approval": "tier1"}),
    "NEEDS_EVIDENCE gợi ý đóng": dict(
        label="NEEDS_EVIDENCE", priority=None, close_suggestion_allowed=True,
        recommended_action={"type": "close", "requires_approval": "tier1"},
    ),
    "downgraded_from với nhãn khác NEEDS_EVIDENCE": dict(downgraded_from="FP"),
    "gợi ý đóng nhưng action escalate": dict(
        label="FP", priority=None, close_suggestion_allowed=True,
        recommended_action={"type": "escalate", "requires_approval": "tier1"},
    ),
    "action close nhưng không cho đóng": dict(
        label="FP", priority=None, recommended_action={"type": "close", "requires_approval": "tier1"},
    ),
    "gợi ý đóng khi verifier fail": dict(
        label="FP", priority=None, verifier="fail", close_suggestion_allowed=True,
        recommended_action={"type": "close", "requires_approval": "tier1"},
    ),
    "block_ip duyệt bởi tier1": dict(recommended_action={"type": "block_ip", "requires_approval": "tier1"}),
    "lock_account duyệt bởi tier1": dict(recommended_action={"type": "lock_account", "requires_approval": "tier1"}),
    "cost âm": dict(cost_usd=-0.01),
    "latency âm": dict(latency_ms=-1),
    "matched_row = 0": dict(matched_row=0),
    "policy_version = 0": dict(policy_version=0),
}

OOF_VIOLATIONS = {
    "out_of_family thiếu confidence": dict(confidence=None),
    "out_of_family có family": dict(family="web_scan"),
    "out_of_family có policy_version": dict(policy_version=1),
    "out_of_family có matched_row": dict(matched_row=1),
    "out_of_family gợi ý đóng": dict(
        label="FP", verifier="pass", close_suggestion_allowed=True,
        recommended_action={"type": "close", "requires_approval": "tier1"},
    ),
    "confidence > 1": dict(confidence=1.5),
    "confidence < 0": dict(confidence=-0.1),
}


@pytest.mark.parametrize("case", FAMILY_VIOLATIONS)
def test_family_verdict_violation_is_rejected(conn, case):
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())
    for ev in load_example("evidence.valid.json"):
        insert_evidence(conn, ev)

    err = rejected(conn, insert_verdict, _family(**FAMILY_VIOLATIONS[case]))
    assert err.diag.constraint_name == EXPECTED_CONSTRAINT[case]


@pytest.mark.parametrize("case", OOF_VIOLATIONS)
def test_out_of_family_verdict_violation_is_rejected(conn, case):
    _seed_out_of_family(conn)

    err = rejected(conn, insert_verdict, _oof(**OOF_VIOLATIONS[case]))
    assert err.diag.constraint_name == EXPECTED_CONSTRAINT[case]


def test_needs_evidence_with_downgraded_from_is_accepted(conn):
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())
    for ev in load_example("evidence.valid.json"):
        insert_evidence(conn, ev)

    insert_verdict(
        conn,
        _family(label="NEEDS_EVIDENCE", priority=None, downgraded_from="TP", verifier="fail",
                recommended_action={"type": "escalate", "requires_approval": "tier1"}),
    )


# ---------- evidence ----------


def _ev(**changes):
    ev = load_example("evidence.valid.json")[1]  # FOUND
    ev.update(changes)
    return ev


EVIDENCE_VIOLATIONS = {
    "FOUND thiếu source": dict(source=None),
    "FOUND thiếu value": dict(value=None),
    "NONE có source": dict(status="NONE"),
    "NONE có untrusted": dict(status="NONE", source=None, value=None, untrusted=True),
    "SKIPPED_BUDGET có source": dict(status="SKIPPED_BUDGET"),
    "status ngoài enum": dict(status="MAYBE", source=None, value=None, untrusted=False),
    "evidence_id sai dạng": dict(evidence_id="e-1"),
    "host_alert_count âm": dict(host_alert_count_in_window=-1),
    "query_hash quá ngắn": dict(query_hash="abc"),
}


@pytest.mark.parametrize("case", EVIDENCE_VIOLATIONS)
def test_evidence_violation_is_rejected(conn, case):
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())

    err = rejected(conn, insert_evidence, _ev(**EVIDENCE_VIOLATIONS[case]))
    assert err.diag.constraint_name == EXPECTED_CONSTRAINT[case]


def test_skipped_budget_evidence_is_stored(conn):
    # R21: câu hỏi bị bỏ vì hết ngân sách điều tra; không gọi tool nên không có source / value.
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())

    insert_evidence(
        conn,
        _ev(evidence_id="ev-0010", status="SKIPPED_BUDGET", source=None, value=None,
            host_alert_count_in_window=None, untrusted=False),
    )  # fmt: skip

    row = conn.execute("SELECT status FROM evidence WHERE evidence_id = 'ev-0010'").fetchone()
    assert row == ("SKIPPED_BUDGET",)


def test_found_evidence_with_json_null_value_is_rejected(conn):
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())

    rejected(
        conn,
        lambda c: c.execute(
            "INSERT INTO evidence (run_id, evidence_id, cluster_id, question_id, tool, query_template, params, status,"
            " source_index, source_doc_id, source_field, value, untrusted, query_hash, retrieved_at)"
            " VALUES ('run-20261116-dev-D-01','ev-x','cl-russellmitchell-31','q','log_search','t','{}','FOUND',"
            " 'i','d','f','null'::jsonb,false,'12345678',now())"
        ),
    )


def test_evidence_for_unknown_run_or_cluster_is_rejected(conn):
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())

    rejected(conn, insert_evidence, _ev(run_id="run-unknown-1"))
    rejected(conn, insert_evidence, _ev(cluster_id="cl-shaw-99"))


# ---------- runs, clusters ----------


RUN_VIOLATIONS = {
    "run_id sai dạng": dict(run_id="r-1"),
    "config ngoài enum": dict(config="E"),
    "split ngoài enum": dict(split="train"),
    "git_sha sai dạng": dict(git_sha="XYZ"),
    "temperature khác 0": dict(temperature=0.7),
    "repeat_index = 0": dict(repeat_index=0),
}


@pytest.mark.parametrize("case", RUN_VIOLATIONS)
def test_run_violation_is_rejected(conn, case):
    run = make_run()
    run.update(RUN_VIOLATIONS[case])

    err = rejected(conn, insert_run, run)
    assert err.diag.constraint_name == EXPECTED_CONSTRAINT[case]


def test_run_without_model_for_config_r_is_accepted(conn):
    run = make_run("run-20261116-dev-R-01", "R")
    run.update(model=None, temperature=None)

    insert_run(conn, run)


@pytest.mark.parametrize("effort", ["low", "medium", "high", "xhigh", "max", None])
def test_run_effort_is_preserved_with_default_temperature(conn, effort):
    run = make_run()
    run.update(effort=effort, temperature=None)

    insert_run(conn, run)

    payload, temperature = conn.execute("SELECT payload, temperature FROM runs WHERE run_id = %s", (run["run_id"],)).fetchone()
    assert payload["effort"] == effort
    assert temperature is None


def test_legacy_run_without_effort_is_accepted(conn):
    run = make_run()
    del run["effort"]
    run["temperature"] = 0

    insert_run(conn, run)


@pytest.mark.parametrize("effort", ["invalid", "", 1, True, [], {}])
def test_invalid_run_effort_is_rejected(conn, effort):
    run = make_run()
    run["effort"] = effort

    assert rejected(conn, insert_run, run).diag.constraint_name == "ck_runs_effort"


def test_cluster_without_src_ip_is_accepted(conn):
    cluster = make_cluster()
    cluster["key"]["src_ip"] = None

    insert_cluster(conn, cluster)


CLUSTER_VIOLATIONS = {
    "cluster_id sai dạng": dict(cluster_id="cluster-1"),
    "last_ts trước first_ts": dict(last_ts="2022-01-24T02:00:00Z"),
    "alert_count = 0": dict(alert_count=0),
    "suppression ngoài enum": dict(suppression="SUPPRESSED"),
}


@pytest.mark.parametrize("case", CLUSTER_VIOLATIONS)
def test_cluster_violation_is_rejected(conn, case):
    cluster = make_cluster()
    cluster.update(CLUSTER_VIOLATIONS[case])

    err = rejected(conn, insert_cluster, cluster)
    assert err.diag.constraint_name == EXPECTED_CONSTRAINT[case]


def test_cluster_queue_status_defaults_to_new_and_is_checked(conn):
    insert_cluster(conn, make_cluster())

    assert conn.execute("SELECT queue_status FROM clusters").fetchone()[0] == "new"
    rejected(conn, lambda c: c.execute("UPDATE clusters SET queue_status = 'done'"))


# ---------- chỉ ghi thêm ----------


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE evidence SET untrusted = true",
        "DELETE FROM evidence",
        "TRUNCATE evidence CASCADE",
        "UPDATE verdicts SET payload = payload",
        "DELETE FROM verdicts",
        "TRUNCATE verdicts CASCADE",
    ],
)
def test_ledger_and_verdicts_are_append_only(conn, statement):
    seed_family_case(conn)

    err = rejected(conn, lambda c: c.execute(statement))
    assert "chỉ ghi thêm" in str(err)
