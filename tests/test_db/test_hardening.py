"""0003 — vá các lỗ do final review tìm ra (JSON sai kiểu lách qua lớp bảo vệ thứ hai)."""

from __future__ import annotations

import pytest
from psycopg.types.json import Jsonb

from tests.test_db.fixtures import (
    insert_cluster,
    insert_evidence,
    insert_run,
    insert_user,
    insert_verdict,
    load_example,
    make_cluster,
    make_run,
    rejected,
    seed_family_case,
)


def _seed(conn):
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())
    for ev in load_example("evidence.valid.json"):
        insert_evidence(conn, ev)
    insert_run(conn, make_run("run-20261116-dev-A-01", "A"))
    insert_cluster(conn, make_cluster("cl-shaw-7"))


def _family(**changes):
    v = load_example("verdict.family.valid.json")
    v.update(changes)
    return v


def _oof(**changes):
    v = load_example("verdict.out_of_family.valid.json")
    v.update(changes)
    return v


def _missing(key):
    v = load_example("verdict.family.valid.json")
    del v[key]
    return v


def _slot_evidence_as_string():
    v = load_example("verdict.family.valid.json")
    v["fact_slots"]["source_class"]["evidence"] = "ev-ghost"
    return v


def _answer_evidence_as_string():
    v = load_example("verdict.family.valid.json")
    v["answers"][0]["evidence"] = "ev-ghost"
    return v


CASES = {
    # Important #1: cột generated phải khớp đúng kiểu JSON mà UI đọc
    "close_suggestion_allowed là chuỗi": (
        _family(close_suggestion_allowed="false"), "ck_verdicts_payload_types"),
    "latency_ms là chuỗi": (_family(latency_ms="12"), "ck_verdicts_payload_types"),
    "cost_usd là chuỗi": (_family(cost_usd="0.1"), "ck_verdicts_payload_types"),
    "confidence là chuỗi": (_oof(confidence="0.8"), "ck_verdicts_payload_types"),
    "policy_version là chuỗi": (_family(policy_version="1"), "ck_verdicts_payload_types"),
    "model là số": (_family(model=5), "ck_verdicts_payload_types"),
    "thiếu khoá answers": (_missing("answers"), "ck_verdicts_citation_shapes"),
    "thiếu khoá reasoning": (_missing("reasoning"), "ck_verdicts_payload_required_keys"),
    "thiếu khoá confidence": (_missing("confidence"), "ck_verdicts_payload_required_keys"),
    # Important #2: trích dẫn sai hình dạng không được coi là "không trích gì"
    "evidence_refs là chuỗi": (_family(evidence_refs="ev-ghost"), "ck_verdicts_citation_shapes"),
    "answers là object": (_family(answers={}), "ck_verdicts_citation_shapes"),
    "family có fact_slots null": (_family(fact_slots=None), "ck_verdicts_citation_shapes"),
    "out_of_family có fact_slots object": (_oof(fact_slots={}), "ck_verdicts_citation_shapes"),
    "evidence của slot là chuỗi": (_slot_evidence_as_string(), "ck_verdicts_citation_shapes"),
    "evidence của câu trả lời là chuỗi": (_answer_evidence_as_string(), "ck_verdicts_citation_shapes"),
}


@pytest.mark.parametrize("case", CASES)
def test_malformed_verdict_payload_is_rejected(conn, case):
    _seed(conn)
    verdict, constraint = CASES[case]

    assert rejected(conn, insert_verdict, verdict).diag.constraint_name == constraint


def test_contract_examples_still_load(conn):
    _seed(conn)

    insert_verdict(conn, load_example("verdict.family.valid.json"))
    insert_verdict(conn, load_example("verdict.out_of_family.valid.json"))


def test_feedback_copied_fields_cannot_be_forged_by_update(conn):
    verdict_id = seed_family_case(conn)
    user = insert_user(conn)
    fid = conn.execute(
        "INSERT INTO feedback (verdict_id, user_id, action, human_label, cluster_id, rule_id)"
        " VALUES (%s, %s, 'override', 'FP', 'x', 'x') RETURNING id",
        (verdict_id, user),
    ).fetchone()[0]

    conn.execute("UPDATE feedback SET family = 'forged', rule_id = '999', matched_row = 7 WHERE id = %s", (fid,))

    row = conn.execute("SELECT family, rule_id, matched_row FROM feedback WHERE id = %s", (fid,)).fetchone()
    assert row == ("web_scan", "31151", 1)


def test_non_found_evidence_with_json_null_value_is_stored_as_sql_null(conn):
    """psycopg Jsonb(None) gửi JSON 'null'; ghi thẳng từ hợp đồng không được bị từ chối."""
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())
    ev = load_example("evidence.valid.json")[0]  # NONE

    conn.execute(
        "INSERT INTO evidence (run_id, evidence_id, cluster_id, question_id, tool, query_template, params, status,"
        " value, untrusted, query_hash, retrieved_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (ev["run_id"], ev["evidence_id"], ev["cluster_id"], ev["question_id"], ev["tool"], ev["query_template"],
         Jsonb(ev["params"]), ev["status"], Jsonb(None), ev["untrusted"], ev["query_hash"], ev["retrieved_at"]),
    )

    assert conn.execute("SELECT value IS NULL FROM evidence").fetchone()[0]
