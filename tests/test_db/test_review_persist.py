"""C2.2: quyết định của analyst ghi `feedback` + đổi `clusters.queue_status` bằng role `alertsense_app`, có audit."""

from __future__ import annotations

import psycopg
import pytest

from src.api.review.rules import DecisionPlan
from src.api.triage.repository import DecisionConflictError, PostgresTriageRepository
from tests.test_db.test_triage_persist import actor, app_role, app_url, owner_url, record  # noqa: F401

CLUSTER = "cl-russellmitchell-31"  # verdict ví dụ: TP CRITICAL, web_scan, dòng 1


def _saved(conn, actor):  # noqa: F811
    repo = PostgresTriageRepository(conn)
    repo.save(record(), actor)
    entry = repo.latest_for(CLUSTER)
    assert entry is not None and entry["queue_status"] == "new" and entry["decision"] is None
    return repo, entry


def test_accept_writes_feedback_with_policy_fields_and_closes(app_url, owner_url, actor):  # noqa: F811
    with psycopg.connect(app_url) as conn:
        repo, entry = _saved(conn, actor)
        after = repo.decide(CLUSTER, entry["verdict_id"], DecisionPlan("accept", "TP", "CRITICAL", None, "closed", "new"),
                            actor)  # fmt: skip

    assert after["queue_status"] == "closed"
    assert (after["decision"]["action"], after["decision"]["label"], after["decision"]["priority"]) == (
        "accept", "TP", "CRITICAL")  # fmt: skip
    assert after["decision"]["decided_by"].endswith("@alertsense.local")
    with psycopg.connect(owner_url) as c:
        # trigger 0002 chép rule / family / dòng policy từ verdict, không lấy từ client (client gửi rule_id rỗng)
        row = c.execute("SELECT cluster_id, rule_id, family, policy_version, matched_row FROM feedback").fetchone()
        audit = c.execute(
            "SELECT entity_type, actor_id::text, request_id FROM audit_log "
            "WHERE entity_type IN ('feedback', 'clusters') AND action IN ('INSERT', 'UPDATE') ORDER BY id"
        ).fetchall()
    assert row[0] == CLUSTER and row[1] != "" and (row[2], row[4]) == ("web_scan", 1)
    assert [a[0] for a in audit][-2:] == ["feedback", "clusters"]
    assert {(a[1], a[2]) for a in audit[-2:]} == {(actor.id, "req-triage-1")}


def test_stale_queue_status_is_a_conflict_and_writes_nothing(app_url, owner_url, actor):  # noqa: F811
    with psycopg.connect(app_url) as conn:
        repo, entry = _saved(conn, actor)
        with pytest.raises(DecisionConflictError):
            repo.decide(CLUSTER, entry["verdict_id"], DecisionPlan("accept", "TP", "CRITICAL", None, "closed",
                                                                   "escalated"), actor)  # fmt: skip

    with psycopg.connect(owner_url) as c:
        assert c.execute("SELECT count(*) FROM feedback").fetchone()[0] == 0
        assert c.execute("SELECT queue_status FROM clusters").fetchone()[0] == "new"


def test_db_rejects_tp_without_priority_even_if_api_is_bypassed(app_url, actor):  # noqa: F811
    with psycopg.connect(app_url) as conn:
        repo, entry = _saved(conn, actor)
        with pytest.raises(DecisionConflictError, match="DB từ chối"):
            repo.decide(CLUSTER, entry["verdict_id"], DecisionPlan("override", "TP", None, "x", "closed", "new"), actor)


def test_escalate_then_tier2_closes(app_url, actor):  # noqa: F811
    with psycopg.connect(app_url) as conn:
        repo, entry = _saved(conn, actor)
        repo.decide(CLUSTER, entry["verdict_id"], DecisionPlan("escalate", None, None, "xem chuỗi", "escalated", "new"),
                    actor)  # fmt: skip
        closed = repo.decide(CLUSTER, entry["verdict_id"],
                             DecisionPlan("override", "BTP", None, "máy quét nội bộ", "closed", "escalated"), actor)  # fmt: skip
        everything = repo.latest()

    assert closed["queue_status"] == "closed" and closed["decision"]["label"] == "BTP"
    assert everything[CLUSTER]["decision"]["action"] == "override"  # quyết định gần nhất
    with psycopg.connect(app_url) as conn:
        [stat] = PostgresTriageRepository(conn).feedback_stats()
    assert (stat["family"], stat["accept"], stat["override"], stat["escalate"]) == ("web_scan", 0, 1, 1)
