"""0004 — toàn vẹn giữa các bản ghi (R17) và chặn sửa nguồn gốc eval (review PR #82 mục 1, 3, 5, 6, 7, 10)."""

from __future__ import annotations

import copy

import psycopg
import pytest
from psycopg.types.json import Jsonb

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

RUN_D = "run-20261116-dev-D-01"


def _constraint(conn, fn, *args) -> str:
    return rejected(conn, fn, *args).diag.constraint_name


def _insert_cluster_raw(conn, cluster: dict, payload: dict) -> None:
    """Cột lấy từ `cluster`, payload lấy từ `payload` (để tạo ca lệch)."""
    k = cluster["key"]
    conn.execute(
        """INSERT INTO clusters (cluster_id, cluster_config_version, scenario, split, rule_id, host, src_ip,
               first_ts, last_ts, alert_count, doc_ids, representative_doc_id, suricata_signatures,
               suppression, reopen, payload)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            cluster["cluster_id"],
            cluster["cluster_config_version"],
            cluster["scenario"],
            cluster["split"],
            k["rule_id"],
            k["host"],
            k["src_ip"],
            cluster["first_ts"],
            cluster["last_ts"],
            cluster["alert_count"],
            cluster["doc_ids"],
            cluster["representative_doc_id"],
            cluster["suricata_signatures"],
            cluster["suppression"],
            cluster["reopen"],
            Jsonb(payload),
        ),
    )


def _family_verdict(**updates) -> dict:
    verdict = load_example("verdict.family.valid.json")
    verdict.update(updates)
    return verdict


def _seed_run_cluster_ledger(conn) -> None:
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())
    for ev in load_example("evidence.valid.json"):
        insert_evidence(conn, ev)


# ---------- R17.1: run và cụm cùng split, cùng cluster_config_version ----------


def test_evidence_of_dev_run_on_test_cluster_is_rejected(conn):
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster("cl-fox-1", split="test"))
    ev = load_example("evidence.valid.json")[0]
    ev["cluster_id"] = "cl-fox-1"

    assert _constraint(conn, insert_evidence, ev) == "r17_1_run_cluster_scope"


def test_verdict_of_dev_run_on_test_cluster_is_rejected(conn):
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster("cl-fox-1", split="test"))
    verdict = load_example("verdict.out_of_family.valid.json")
    verdict.update(run_id=RUN_D, cluster_id="cl-fox-1")

    assert _constraint(conn, insert_verdict, verdict) == "r17_1_run_cluster_scope"


def test_cluster_config_version_must_match_run(conn):
    insert_run(conn, make_run())
    cluster = make_cluster("cl-shaw-9")
    cluster["cluster_config_version"] = "v2"
    insert_cluster(conn, cluster)
    ev = load_example("evidence.valid.json")[0]
    ev["cluster_id"] = "cl-shaw-9"

    assert _constraint(conn, insert_evidence, ev) == "r17_1_run_cluster_scope"


# ---------- R17.2 / R17.5 ----------


def test_family_verdict_must_use_run_policy_version(conn):
    _seed_run_cluster_ledger(conn)

    assert _constraint(conn, insert_verdict, _family_verdict(policy_version=2)) == "r17_2_policy_version"


def test_verdict_answer_owner_must_be_in_run(conn):
    _seed_run_cluster_ledger(conn)
    verdict = _family_verdict()
    verdict["answers"][0]["question_id"] = "dns_exfil#q1"

    assert _constraint(conn, insert_verdict, verdict) == "r17_5_question_owner"


def test_evidence_question_owner_must_be_in_run(conn):
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())
    ev = load_example("evidence.valid.json")[0]
    ev["question_id"] = "privilege_escalation#q1"

    assert _constraint(conn, insert_evidence, ev) == "r17_5_question_owner"


def test_question_owner_from_template_versions_is_accepted(conn):
    insert_run(conn, make_run())  # template_versions = {"wazuh-5503": 1}
    insert_cluster(conn, make_cluster())
    ev = load_example("evidence.valid.json")[0]
    ev["question_id"] = "wazuh-5503#q2"

    insert_evidence(conn, ev)


# ---------- clusters: kịch bản ↔ split, khớp payload, chỉ đổi hàng đợi ----------


def test_cluster_split_must_match_scenario(conn):
    assert _constraint(conn, insert_cluster, make_cluster(split="test")) == "fk_clusters_scenario_split"


def test_cluster_scenario_must_match_id(conn):
    cluster = make_cluster("cl-shaw-9")
    cluster["scenario"] = "russellmitchell"

    assert _constraint(conn, insert_cluster, cluster) == "ck_clusters_scenario_in_id"


@pytest.mark.parametrize(
    "field, value",
    [("alert_count", 99), ("cluster_config_version", "v2"), ("last_ts", "2022-01-24T05:00:00Z")],
)
def test_cluster_columns_must_match_payload(conn, field, value):
    cluster = make_cluster()
    payload = copy.deepcopy(cluster)
    payload[field] = value

    assert _constraint(conn, _insert_cluster_raw, cluster, payload) == "ck_clusters_payload_matches"


def test_cluster_key_must_match_payload(conn):
    cluster = make_cluster()
    payload = copy.deepcopy(cluster)
    payload["key"]["host"] = "HOST_999"

    assert _constraint(conn, _insert_cluster_raw, cluster, payload) == "ck_clusters_payload_matches"


@pytest.mark.parametrize("assignment", ["reopen = true", "host = 'HOST_999'", "doc_ids = '{x}'", "split = 'val'"])
def test_cluster_content_cannot_be_updated(conn, assignment):
    insert_cluster(conn, make_cluster())

    rejected(conn, lambda c: c.execute(f"UPDATE clusters SET {assignment}"))


def test_cluster_queue_fields_can_be_updated(conn):
    insert_cluster(conn, make_cluster())

    conn.execute("UPDATE clusters SET queue_status = 'in_review', assigned_to = NULL")


# ---------- runs: khớp payload, hình dạng payload, chỉ ghi finished_at một lần ----------


def _insert_run_raw(conn, run: dict, payload: dict) -> None:
    conn.execute(
        """INSERT INTO runs (run_id, config, split, git_sha, git_tag, cluster_config_version,
               context_tag, model, temperature, repeat_index, started_at, finished_at, payload)
           VALUES (%(run_id)s, %(config)s, %(split)s, %(git_sha)s, %(git_tag)s, %(cluster_config_version)s,
               %(context_tag)s, %(model)s, %(temperature)s, %(repeat_index)s, %(started_at)s,
               %(finished_at)s, %(payload)s)""",
        {
            **{
                k: run.get(k)
                for k in (
                    "run_id",
                    "config",
                    "split",
                    "git_sha",
                    "git_tag",
                    "cluster_config_version",
                    "context_tag",
                    "model",
                    "temperature",
                    "repeat_index",
                    "started_at",
                    "finished_at",
                )
            },
            "payload": Jsonb(payload),
        },
    )


@pytest.mark.parametrize(
    "field, value",
    [("config", "A"), ("split", "test"), ("git_sha", "ffffff0"), ("started_at", "2026-11-16T06:00:00Z")],
)
def test_run_columns_must_match_payload(conn, field, value):
    run = make_run()
    payload = copy.deepcopy(run)
    payload[field] = value

    assert _constraint(conn, _insert_run_raw, run, payload) == "ck_runs_payload_matches"


RUN_PAYLOAD_VIOLATIONS = {
    "policy_versions không phải map": ({"policy_versions": 5}, "ck_runs_payload_maps"),
    "policy_versions có version 0": ({"policy_versions": {"web_scan": 0}}, "ck_runs_payload_maps"),
    "template_versions là chuỗi": ({"template_versions": "wazuh-5503"}, "ck_runs_payload_maps"),
    "khoá lạ": ({"route": "tier1"}, "ck_runs_payload_keys"),
    "schema_version khác major 1": ({"schema_version": "9"}, "ck_runs_schema_version"),
}


@pytest.mark.parametrize("case", RUN_PAYLOAD_VIOLATIONS)
def test_run_payload_shape_is_checked(conn, case):
    updates, constraint = RUN_PAYLOAD_VIOLATIONS[case]
    run = make_run()
    run.update(updates)

    assert _constraint(conn, insert_run, run) == constraint


def test_run_semver_schema_version_is_accepted(conn):
    run = make_run()
    run["schema_version"] = "1.0.0"  # R16

    insert_run(conn, run)


def _finish(conn, run_id: str, ts: str) -> None:
    conn.execute(
        "UPDATE runs SET finished_at = %s, payload = jsonb_set(payload, '{finished_at}', to_jsonb(%s::text))"
        " WHERE run_id = %s",
        (ts, ts, run_id),
    )


def test_run_finished_at_can_be_set_once(conn):
    insert_run(conn, make_run())
    _finish(conn, RUN_D, "2026-11-16T06:00:00Z")

    rejected(conn, _finish, RUN_D, "2026-11-16T07:00:00Z")


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE runs SET split = 'test', payload = jsonb_set(payload, '{split}', '\"test\"')",
        "UPDATE runs SET config = 'A', payload = jsonb_set(payload, '{config}', '\"A\"')",
        "DELETE FROM runs",
        "TRUNCATE runs CASCADE",
    ],
)
def test_run_provenance_cannot_be_rewritten(conn, statement):
    insert_run(conn, make_run())

    rejected(conn, lambda c: c.execute(statement))


# ---------- verdicts: số an toàn (R17.7), khoá lạ, schema_version, R12 ----------


def test_integral_float_is_stored_as_integer(conn):
    _seed_run_cluster_ledger(conn)
    vid = insert_verdict(conn, _family_verdict(latency_ms=8400.0, matched_row=1.0))

    assert conn.execute("SELECT latency_ms, matched_row FROM verdicts WHERE id = %s", (vid,)).fetchone() == (8400, 1)


VERDICT_VIOLATIONS = {
    "latency_ms có phần lẻ": (dict(latency_ms=8400.5), "ck_verdicts_integer_fields"),
    # cột ra NULL nên ck_verdicts_family_path (đứng trước theo tên) báo trước; vẫn là lỗi ràng buộc
    "policy_version có phần lẻ": (dict(policy_version=1.5), "ck_verdicts_family_path"),
    "latency_ms tràn int4": (dict(latency_ms=1e12), "ck_verdicts_integer_fields"),
    "khoá route (D9)": (dict(route="tier1"), "ck_verdicts_payload_keys"),
    "schema_version khác major 1": (dict(schema_version="9"), "ck_verdicts_schema_version"),
}


@pytest.mark.parametrize("case", VERDICT_VIOLATIONS)
def test_verdict_payload_violation_is_rejected_cleanly(conn, case):
    """Lỗi phải là vi phạm ràng buộc (API trả 4xx), không phải lỗi ép kiểu (API ra 500)."""
    updates, constraint = VERDICT_VIOLATIONS[case]
    _seed_run_cluster_ledger(conn)

    err = rejected(conn, insert_verdict, _family_verdict(**updates))
    assert isinstance(err, psycopg.errors.IntegrityError)
    assert err.diag.constraint_name == constraint


def test_non_numeric_string_number_is_rejected_cleanly(conn):
    _seed_run_cluster_ledger(conn)

    err = rejected(conn, insert_verdict, _family_verdict(latency_ms="abc"))
    assert isinstance(err, psycopg.errors.IntegrityError)


def test_semver_verdict_is_accepted(conn):
    _seed_run_cluster_ledger(conn)

    insert_verdict(conn, _family_verdict(schema_version="1.0.0"))


def test_resolved_slot_without_evidence_is_rejected(conn):
    _seed_run_cluster_ledger(conn)
    verdict = _family_verdict()
    verdict["fact_slots"]["source_class"]["evidence"] = []

    assert _constraint(conn, insert_verdict, verdict) == "ck_verdicts_resolved_cited"


def test_answered_question_without_evidence_is_rejected(conn):
    _seed_run_cluster_ledger(conn)
    verdict = _family_verdict()
    verdict["answers"][0]["evidence"] = []

    assert _constraint(conn, insert_verdict, verdict) == "ck_verdicts_resolved_cited"


def test_unresolved_slot_and_unknown_answer_may_have_no_evidence(conn):
    _seed_run_cluster_ledger(conn)
    verdict = _family_verdict()
    verdict["fact_slots"]["source_class"] = {"value": "UNRESOLVED", "evidence": []}
    verdict["answers"][0] = {"question_id": "web_scan#q1", "answer": "UNKNOWN", "evidence": []}

    insert_verdict(conn, verdict)


# ---------- approvals: close chỉ khi verdict cho phép gợi ý đóng ----------


def _approval(conn, verdict_id: int, cluster_id: str = "cl-russellmitchell-31", action: str = "close") -> None:
    conn.execute(
        "INSERT INTO approvals (verdict_id, cluster_id, action_type, required_tier) VALUES (%s, %s, %s, 'tier1')",
        (verdict_id, cluster_id, action),
    )


def test_close_approval_for_non_closable_verdict_is_rejected(conn):
    vid = seed_family_case(conn)  # verdict TP, close_suggestion_allowed = false

    assert _constraint(conn, _approval, vid) == "ck_approvals_close_allowed"


def test_close_approval_for_closable_verdict_is_accepted(conn):
    seed_family_case(conn)
    insert_run(conn, make_run("run-20261116-dev-D-02"))
    vid = insert_verdict(
        conn,
        _family_verdict(
            run_id="run-20261116-dev-D-02",
            label="FP",
            priority=None,
            close_suggestion_allowed=True,
            recommended_action={"type": "close", "requires_approval": "tier1"},
            evidence_refs=[],
            fact_slots={},
            answers=[],
        ),
    )

    _approval(conn, vid)


def test_escalate_approval_is_not_restricted(conn):
    vid = seed_family_case(conn)

    _approval(conn, vid, action="escalate")
