"""Đọc audit log (C2.3): thấy ai triage / quyết định, chỉ trường cho phép, không bao giờ lộ password_hash."""

from __future__ import annotations

import json

import psycopg

from src.api.audit.repository import PostgresAuditRepository, summarize
from src.api.review.rules import DecisionPlan
from src.api.triage.repository import PostgresTriageRepository
from tests.test_db.test_triage_persist import actor, app_role, app_url, owner_url, record  # noqa: F401


def test_audit_shows_triage_and_decision_without_secrets(app_url, actor):  # noqa: F811
    with psycopg.connect(app_url) as conn:
        triage = PostgresTriageRepository(conn)
        triage.save(record(), actor)
        entry = triage.latest_for("cl-russellmitchell-31")
        triage.decide("cl-russellmitchell-31", entry["verdict_id"],
                      DecisionPlan("override", "BTP", None, "máy quét nội bộ", "closed", "new"), actor)  # fmt: skip
        total, items = PostgresAuditRepository(conn).list(entity_type=None, limit=200, offset=0)

    kinds = {(i["entity_type"], i["action"]) for i in items}
    # triage ghi qua routing_decisions (runs / verdicts / evidence không có trigger audit)
    assert {("routing_decisions", "INSERT"), ("feedback", "INSERT"), ("clusters", "UPDATE")} <= kinds
    assert total == len(items)
    triage_row = next(i for i in items if i["entity_type"] == "routing_decisions")
    assert triage_row["after"]["cluster_id"] == "cl-russellmitchell-31" and triage_row["actor"].endswith(".local")
    feedback = next(i for i in items if i["entity_type"] == "feedback")
    assert feedback["after"] == {"cluster_id": "cl-russellmitchell-31", "action": "override", "human_label": "BTP",
                                 "human_priority": None, "reason": "máy quét nội bộ"}  # fmt: skip
    assert feedback["actor"].endswith("@alertsense.local") and feedback["request_id"] == "req-triage-1"
    closed = next(i for i in items if i["entity_type"] == "clusters" and i["action"] == "UPDATE")
    assert (closed["before"], closed["after"]) == ({"queue_status": "new"}, {"queue_status": "closed"})
    assert "password_hash" not in json.dumps(items)


def test_users_rows_never_expose_password_hash():
    out = summarize("users", "INSERT", None, {"email": "a@x", "role": "tier1", "active": True, "password_hash": "$argon2"})

    assert out == {"before": None, "after": {"email": "a@x", "role": "tier1", "active": True}}


def test_unknown_table_shows_no_fields():
    assert summarize("pseudonym_map", "REVEAL", None, None) == {"before": None, "after": None}
    assert summarize("secret_table", "INSERT", None, {"value": "x"}) == {"before": None, "after": None}
