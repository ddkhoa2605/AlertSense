"""Nhóm 2–4 (spec §6.2–6.4, §7): thao tác của người, policy, bảo mật, audit."""

from __future__ import annotations

import hashlib

import psycopg
import pytest
from psycopg.types.json import Jsonb

from tests.test_db.fixtures import (
    act_as,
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

YAML = "family: web_scan\nversion: 2\n"
YAML_SHA = hashlib.sha256(YAML.encode()).hexdigest()


def _constraint(conn, fn, *args) -> str:
    return rejected(conn, fn, *args).diag.constraint_name


def _audit(conn, entity_type):
    return conn.execute(
        "SELECT action, entity_id, actor_id::text, actor_role, before, after, request_id"
        " FROM audit_log WHERE entity_type = %s ORDER BY id",
        (entity_type,),
    ).fetchall()


# ---------- users ----------


def test_user_email_is_unique_case_insensitive(conn):
    insert_user(conn, email="Analyst@AlertSense.local")

    assert _constraint(conn, insert_user, "tier2", "analyst@alertsense.local") == "ux_users_email"


def test_user_role_must_be_one_of_three(conn):
    assert _constraint(conn, insert_user, "lead") == "ck_users_role"


# ---------- routing_decisions ----------


THRESHOLDS = load_example("routing_decision.valid.json")["thresholds"]


def _route(
    c, run_id="run-20261116-dev-D-01", cluster_id="cl-russellmitchell-31", route="tier2", rule="approval_action"
):
    c.execute(
        "INSERT INTO routing_decisions (run_id, cluster_id, route, rule_applied, thresholds) VALUES (%s, %s, %s, %s, %s)",
        (run_id, cluster_id, route, rule, Jsonb(THRESHOLDS)),
    )


def _seed_verdict(conn, *, close_allowed: bool) -> None:
    """Cùng cụm, cùng evidence với ví dụ mẫu; verdict BTP gợi ý đóng hoặc TP escalate (không chặn IP)."""
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())
    for ev in load_example("evidence.valid.json"):
        insert_evidence(conn, ev)
    verdict = load_example("verdict.family.valid.json")
    if close_allowed:
        verdict.update(label="BTP", priority=None, matched_row=2, close_suggestion_allowed=True)
        verdict["recommended_action"] = {"type": "close", "requires_approval": "tier1"}
    else:
        verdict.update(priority="HIGH")
        verdict["recommended_action"] = {"type": "escalate", "requires_approval": "tier1"}
    insert_verdict(conn, verdict)


def test_routing_decision_for_existing_verdict_is_accepted(conn):
    seed_family_case(conn)

    _route(conn)


def test_routing_decision_without_verdict_is_rejected(conn):
    seed_family_case(conn)
    insert_cluster(conn, make_cluster("cl-shaw-7"))

    assert _constraint(conn, _route, "run-20261116-dev-D-01", "cl-shaw-7") == "fk_routing_decisions_verdict"


def test_routing_decision_is_one_per_verdict_and_route_checked(conn):
    seed_family_case(conn)
    _route(conn)

    assert _constraint(conn, _route) == "routing_decisions_pkey"
    assert _constraint(conn, _route, "run-20261116-dev-D-01", "cl-russellmitchell-31", "tier3") == (
        "ck_routing_decisions_route"
    )


def test_routing_rule_and_route_must_match(conn):
    """C1.4 (0007): tên quy tắc theo contracts/routing_decision.json, route khớp quy tắc."""
    seed_family_case(conn)

    assert _constraint(conn, _route, "run-20261116-dev-D-01", "cl-russellmitchell-31", "tier2", "R3") == (
        "ck_routing_decisions_rule"
    )
    assert _constraint(conn, _route, "run-20261116-dev-D-01", "cl-russellmitchell-31", "tier2", "default") == (
        "ck_routing_decisions_route_rule"
    )


def test_block_ip_verdict_cannot_be_routed_to_tier1(conn):
    """Quy tắc 1 kiểm cả ở DB: verdict mẫu đề xuất block_ip."""
    seed_family_case(conn)

    assert _constraint(conn, _route, "run-20261116-dev-D-01", "cl-russellmitchell-31", "tier1", "default") == (
        "routing_approval_action_tier2"
    )


def test_close_suggestion_requires_verdict_permission(conn):
    """Quy tắc 5 kiểm cả ở DB: verdict TP không được gợi ý đóng, kể cả khi engine sai."""
    _seed_verdict(conn, close_allowed=False)

    assert _constraint(conn, _route, "run-20261116-dev-D-01", "cl-russellmitchell-31", "tier1", "close_suggestion") == (
        "routing_close_requires_verdict"
    )
    _route(conn, route="tier1", rule="default")


def test_close_suggestion_for_allowed_family_verdict_is_accepted(conn):
    _seed_verdict(conn, close_allowed=True)

    _route(conn, route="tier1", rule="close_suggestion")
    row = conn.execute("SELECT rule_applied, thresholds FROM routing_decisions").fetchone()
    assert row == ("close_suggestion", THRESHOLDS)


def test_cost_cap_goes_to_tier1_only(conn):
    """C6.2 (0009): vượt ngân sách LLM ngày → hàng đợi người Tier-1; cost_cap ở Tier-2 là sai quy tắc."""
    _seed_verdict(conn, close_allowed=True)

    assert _constraint(conn, _route, "run-20261116-dev-D-01", "cl-russellmitchell-31", "tier2", "cost_cap") == (
        "ck_routing_decisions_route_rule"
    )
    _route(conn, route="tier1", rule="cost_cap")
    assert conn.execute("SELECT route, rule_applied FROM routing_decisions").fetchone() == ("tier1", "cost_cap")


def test_cost_cap_cannot_send_block_ip_verdict_to_tier1(conn):
    """Trigger 0007 vẫn giữ: verdict đề xuất chặn IP không vào Tier-1 dù quy tắc là cost_cap."""
    seed_family_case(conn)

    assert _constraint(conn, _route, "run-20261116-dev-D-01", "cl-russellmitchell-31", "tier1", "cost_cap") == (
        "routing_approval_action_tier2"
    )


def test_routing_thresholds_are_required(conn):
    seed_family_case(conn)

    def no_thresholds(c):
        c.execute(
            "INSERT INTO routing_decisions (run_id, cluster_id, route, rule_applied) "
            "VALUES ('run-20261116-dev-D-01', 'cl-russellmitchell-31', 'tier2', 'approval_action')"
        )

    assert isinstance(rejected(conn, no_thresholds), psycopg.errors.NotNullViolation)


# ---------- feedback ----------


def _feedback(c, verdict_id, user_id, action="override", label="FP", priority=None, family="web_scan"):
    return c.execute(
        "INSERT INTO feedback (verdict_id, user_id, action, human_label, human_priority, family, rule_id,"
        " cluster_id, policy_version, matched_row)"
        " VALUES (%s, %s, %s, %s, %s, %s, 'sai', 'cl-russellmitchell-31', 99, 99) RETURNING id",
        (verdict_id, user_id, action, label, priority, family),
    ).fetchone()[0]


def test_feedback_copies_policy_fields_from_verdict_overriding_sender(conn):
    verdict_id = seed_family_case(conn)
    user = insert_user(conn)

    fid = _feedback(conn, verdict_id, user, family="ghi-sai")

    row = conn.execute(
        "SELECT cluster_id, rule_id, family, policy_version, matched_row FROM feedback WHERE id = %s", (fid,)
    ).fetchone()
    assert row == ("cl-russellmitchell-31", "31151", "web_scan", 1, 1)


@pytest.mark.parametrize(
    ("action", "label", "priority", "constraint"),
    [
        ("override", None, None, "ck_feedback_override_label"),
        ("override", "TP", None, "ck_feedback_tp_priority"),
        ("override", "FP", "HIGH", "ck_feedback_benign_no_priority"),
        ("approve", None, None, "ck_feedback_action"),
        ("override", "NEEDS_EVIDENCE", None, "ck_feedback_human_label"),
    ],
)
def test_feedback_violation_is_rejected(conn, action, label, priority, constraint):
    verdict_id = seed_family_case(conn)
    user = insert_user(conn)

    assert _constraint(conn, _feedback, verdict_id, user, action, label, priority) == constraint


def test_feedback_accept_without_label_is_accepted(conn):
    verdict_id = seed_family_case(conn)

    _feedback(conn, verdict_id, insert_user(conn), "accept", None)


# ---------- approvals ----------


def _approval(
    c,
    action="block_ip",
    tier="tier2",
    status="pending",
    decided_by=None,
    verdict_id=None,
    cluster_id="cl-russellmitchell-31",
):
    return c.execute(
        "INSERT INTO approvals (verdict_id, cluster_id, action_type, target, required_tier, status, decided_by,"
        " decided_at) VALUES (%s, %s, %s, 'NET_EXT.122', %s, %s, %s, CASE WHEN %s::uuid IS NULL THEN NULL"
        " ELSE now() END) RETURNING id",
        (verdict_id, cluster_id, action, tier, status, decided_by, decided_by),
    ).fetchone()[0]


def test_destructive_approval_needs_tier2(conn):
    seed_family_case(conn)

    assert _constraint(conn, _approval, "lock_account", "tier1") == "ck_approvals_destructive_tier2"


def test_decided_approval_needs_decider(conn):
    seed_family_case(conn)

    assert _constraint(conn, _approval, "block_ip", "tier2", "approved") == "ck_approvals_decided"


def test_approval_verdict_and_cluster_must_match(conn):
    verdict_id = seed_family_case(conn)
    insert_cluster(conn, make_cluster("cl-shaw-7"))

    assert _constraint(conn, _approval, "block_ip", "tier2", "pending", None, verdict_id, "cl-shaw-7") == (
        "fk_approvals_verdict_cluster"
    )


def test_approval_without_verdict_is_accepted(conn):
    seed_family_case(conn)

    _approval(conn, "escalate", "tier1")


# ---------- policy_versions ----------


def _policy(c, version=2, status="draft", approver=None, sha=YAML_SHA):
    c.execute(
        "INSERT INTO policy_versions (family, version, content_yaml, sha256, status, source, approved_by,"
        " approved_at) VALUES ('web_scan', %s, %s, %s, %s, 'suggested', %s,"
        " CASE WHEN %s::uuid IS NULL THEN NULL ELSE now() END)",
        (version, YAML, sha, status, approver, approver),
    )


def test_only_one_approved_policy_version_per_family(conn):
    lead = insert_user(conn, "admin")
    _policy(conn, 1, "approved", lead)

    assert _constraint(conn, _policy, 2, "approved", lead) == "ux_policy_versions_one_approved"
    _policy(conn, 3, "draft")


def test_approved_policy_needs_approver(conn):
    assert _constraint(conn, _policy, 2, "approved") == "ck_policy_versions_approved"


def test_policy_sha256_must_match_content(conn):
    assert _constraint(conn, _policy, 2, "draft", None, "0" * 64) == "ck_policy_versions_sha256_matches"


# ---------- suppression_rules ----------


def _suppression(c, rule_id="31151", signature=None, active=True):
    c.execute(
        "INSERT INTO suppression_rules (rule_id, suricata_signature, reason, conditions, active)"
        " VALUES (%s, %s, 'quét nội bộ định kỳ', '{\"min_days\": 7}', %s)",
        (rule_id, signature, active),
    )


def test_one_active_suppression_per_rule_and_signature(conn):
    _suppression(conn)
    _suppression(conn, active=False)
    _suppression(conn, "86601", "ET SCAN Nmap")
    _suppression(conn, "86601", "ET SCAN WPScan")

    assert _constraint(conn, _suppression) == "ux_suppression_rules_active"
    assert _constraint(conn, _suppression, "86601", "ET SCAN Nmap") == "ux_suppression_rules_active"


# ---------- incidents ----------


def test_incident_groups_clusters_in_order(conn):
    insert_cluster(conn, make_cluster())
    conn.execute(
        "INSERT INTO incidents (incident_id, first_ts, last_ts, hosts, tactics)"
        " VALUES ('inc-1', '2022-01-24T03:00Z', '2022-01-24T04:00Z', '{HOST_004}', '{TA0043}')"
    )
    conn.execute("INSERT INTO incident_clusters VALUES ('inc-1', 'cl-russellmitchell-31', 1)")

    assert conn.execute("SELECT status FROM incidents").fetchone()[0] == "open"
    assert _constraint(conn, lambda c: c.execute("UPDATE incidents SET status = 'done'")) == "ck_incidents_status"


# ---------- pseudonym_map ----------


def _pseudonym(c, token, kind="IP", lookup=b"h1"):
    c.execute(
        "INSERT INTO pseudonym_map (token, kind, lookup_hash, original_encrypted) VALUES (%s, %s, %s, 'gAAAA')",
        (token, kind, lookup),
    )


def test_pseudonym_lookup_hash_is_unique_and_kind_checked(conn):
    _pseudonym(conn, "IP_001")

    assert _constraint(conn, _pseudonym, "IP_002") == "ux_pseudonym_map_lookup_hash"
    assert _constraint(conn, _pseudonym, "MAC_001", "MAC", b"h2") == "ck_pseudonym_map_kind"


# ---------- audit_log ----------


def test_audit_records_actor_and_before_after(conn):
    seed_family_case(conn)
    tier2 = insert_user(conn, "tier2")
    approval_id = _approval(conn)
    act_as(conn, tier2, "tier2", "req-42")

    conn.execute(
        "UPDATE approvals SET status = 'approved', decided_by = %s, decided_at = now() WHERE id = %s",
        (tier2, approval_id),
    )

    action, entity_id, actor_id, actor_role, before, after, request_id = _audit(conn, "approvals")[-1]
    assert (action, entity_id, actor_id, actor_role, request_id) == (
        "UPDATE",
        str(approval_id),
        tier2,
        "tier2",
        "req-42",
    )
    assert (before["status"], after["status"]) == ("pending", "approved")


def test_audit_without_actor_is_system(conn):
    seed_family_case(conn)

    _approval(conn)

    _, _, actor_id, actor_role, before, _, _ = _audit(conn, "approvals")[-1]
    assert (actor_id, actor_role, before) == (None, "system", None)


def test_audit_never_stores_secrets(conn):
    insert_user(conn, "tier2", "t2@alertsense.local")
    _pseudonym(conn, "IP_001")

    ((_, _, _, _, _, user_after, _),) = _audit(conn, "users")
    ((_, entity_id, _, _, _, map_after, _),) = _audit(conn, "pseudonym_map")
    assert "password_hash" not in user_after and user_after["email"] == "t2@alertsense.local"
    assert "original_encrypted" not in map_after and entity_id == "IP_001"


def test_audit_entity_id_joins_composite_keys(conn):
    lead = insert_user(conn, "admin")
    _policy(conn, 2, "approved", lead)

    assert _audit(conn, "policy_versions")[-1][1] == "web_scan:2"


def test_cluster_audit_only_on_queue_changes(conn):
    insert_cluster(conn, make_cluster())
    conn.execute("UPDATE clusters SET updated_at = now()")  # không đổi hàng đợi: không sinh log
    assert _audit(conn, "clusters") == []

    conn.execute("UPDATE clusters SET queue_status = 'in_review'")

    rows = _audit(conn, "clusters")
    assert len(rows) == 1 and rows[0][1] == "cl-russellmitchell-31"
    assert "payload" not in rows[0][5]


def test_cluster_updated_at_moves_on_update(conn):
    insert_cluster(conn, make_cluster())
    conn.execute("UPDATE clusters SET updated_at = '2000-01-01'")

    conn.execute("UPDATE clusters SET queue_status = 'in_review'")

    assert conn.execute("SELECT updated_at > '2001-01-01' FROM clusters").fetchone()[0]


def test_audit_role_must_be_known(conn):
    seed_family_case(conn)
    act_as(conn, insert_user(conn), "hacker")

    assert _constraint(conn, _approval) == "ck_audit_log_actor_role"


@pytest.mark.parametrize(
    "statement",
    ["UPDATE audit_log SET actor_role = 'admin'", "DELETE FROM audit_log", "TRUNCATE audit_log"],
)
def test_audit_log_is_append_only(conn, statement):
    insert_user(conn)

    err = rejected(conn, lambda c: c.execute(statement))
    assert "chỉ ghi thêm" in str(err)
