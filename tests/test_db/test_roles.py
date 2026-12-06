"""0005 — role ứng dụng (review PR #82 mục 2, 4): app không vượt được lớp bảo vệ, xem giá trị gốc có dấu vết.

Kết nối bằng user `alertsense_app_test` thuộc role `alertsense_app`, giống cách API sẽ kết nối.
"""

from __future__ import annotations

import psycopg
import pytest
from psycopg.conninfo import make_conninfo

from tests.test_db.fixtures import (
    act_as,
    insert_cluster,
    insert_user,
    make_cluster,
    rejected,
    seed_family_case,
)

APP_USER, APP_PASSWORD = "alertsense_app_test", "test-only-not-a-secret"


@pytest.fixture(scope="session")
def app_url(db_url, admin_url) -> str:
    """User đăng nhập thuộc role alertsense_app (role là đối tượng của cả cluster nên tạo nếu chưa có)."""
    with psycopg.connect(admin_url, autocommit=True) as c:
        c.execute(
            f"""DO $$ BEGIN
                  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_USER}') THEN
                    CREATE ROLE {APP_USER} LOGIN PASSWORD '{APP_PASSWORD}' IN ROLE alertsense_app;
                  END IF;
                END $$"""
        )
    return make_conninfo(db_url, user=APP_USER, password=APP_PASSWORD)


@pytest.fixture
def app(app_url):
    with psycopg.connect(app_url) as c:
        c.execute("SELECT 1")
        try:
            yield c
        finally:
            c.rollback()


def denied(conn, statement: str, params=None) -> None:
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with conn.transaction():
            conn.execute(statement, params)


def test_app_role_is_not_owner_or_superuser(app):
    row = app.execute("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone()
    assert row == (False, False)
    owners = app.execute("SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname = 'public'").fetchall()
    assert (APP_USER,) not in owners


def test_app_runs_the_normal_flow(app):
    """Quyền tối thiểu vẫn đủ cho luồng thật: run → cụm → evidence → verdict (trigger ghi verdict_evidence)."""
    vid = seed_family_case(app)
    tier1 = insert_user(app, "tier1")
    act_as(app, tier1, "tier1")
    app.execute("INSERT INTO feedback (verdict_id, user_id, action) VALUES (%s, %s, 'accept')", (vid, tier1))
    app.execute("UPDATE clusters SET queue_status = 'in_review', assigned_to = %s", (tier1,))

    assert app.execute("SELECT count(*) FROM verdict_evidence WHERE verdict_id = %s", (vid,)).fetchone()[0] == 3
    assert app.execute("SELECT count(*) FROM audit_log").fetchone()[0] >= 2


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM verdicts",
        "UPDATE evidence SET untrusted = true",
        "TRUNCATE verdicts CASCADE",
        "TRUNCATE audit_log",
        "INSERT INTO audit_log (actor_role, action, entity_type, entity_id) VALUES ('tier2', 'INSERT', 'x', 'y')",
        "DELETE FROM audit_log",
        "INSERT INTO verdict_evidence SELECT 1, 'run-20261116-dev-D-01', 'cl-russellmitchell-31', 'ev-0001'",
        "ALTER TABLE verdicts DISABLE TRIGGER trg_verdicts_append_only",
        "SET session_replication_role = replica",
        "UPDATE clusters SET host = 'HOST_999'",
        "UPDATE runs SET split = 'test'",
        "DELETE FROM runs",
        "UPDATE users SET id = gen_random_uuid()",
    ],
)
def test_app_cannot_bypass_protection(app, statement):
    seed_family_case(app)

    denied(app, statement)


def test_app_cannot_read_encrypted_originals(app):
    denied(app, "SELECT original_encrypted FROM pseudonym_map")
    denied(app, "SELECT * FROM pseudonym_map")
    app.execute("SELECT token, kind FROM pseudonym_map")


# ---------- audit: actor bắt buộc, role khớp users.role ----------


def _approval(conn):
    conn.execute(
        "INSERT INTO approvals (cluster_id, action_type, required_tier) VALUES ('cl-russellmitchell-31', 'escalate', 'tier1')"
    )


def test_human_role_without_actor_id_is_rejected(app):
    insert_cluster(app, make_cluster())
    app.execute("SELECT set_config('app.actor_role', 'tier2', true)")

    assert rejected(app, _approval).diag.constraint_name == "ck_audit_log_actor_required"


def test_claimed_role_must_match_user_role(app):
    insert_cluster(app, make_cluster())
    act_as(app, insert_user(app, "tier1"), "tier2")

    assert rejected(app, _approval).diag.constraint_name == "ck_audit_log_actor_matches_user"


def test_unknown_actor_is_rejected(app):
    insert_cluster(app, make_cluster())
    act_as(app, "00000000-0000-0000-0000-000000000000", "admin")

    assert rejected(app, _approval).diag.constraint_name == "ck_audit_log_actor_matches_user"


def test_system_actions_without_actor_are_logged_as_system(app):
    insert_cluster(app, make_cluster())
    _approval(app)

    assert app.execute("SELECT actor_role FROM audit_log WHERE entity_type = 'approvals'").fetchone()[0] == "system"


# ---------- reveal_pseudonym: chỉ tier2, mỗi lần xem có audit ----------


def _token(conn) -> None:
    conn.execute(
        "INSERT INTO pseudonym_map (token, kind, lookup_hash, original_encrypted)"
        " VALUES ('USER_001', 'USER', '\\x01', '\\xdeadbeef')"
    )


def test_tier2_reveal_returns_ciphertext_and_is_audited(app):
    _token(app)
    tier2 = insert_user(app, "tier2")
    act_as(app, tier2, "tier2", "req-reveal-1")

    assert app.execute("SELECT reveal_pseudonym('USER_001')").fetchone()[0] == b"\xde\xad\xbe\xef"
    row = app.execute(
        "SELECT actor_id::text, actor_role, action, entity_id, request_id FROM audit_log WHERE action = 'REVEAL'"
    ).fetchone()
    assert row == (tier2, "tier2", "REVEAL", "USER_001", "req-reveal-1")


@pytest.mark.parametrize("who", ["tier1", "admin", "inactive_tier2", "no_actor"])
def test_reveal_is_denied_to_others(app, who):
    _token(app)
    if who == "inactive_tier2":
        uid = insert_user(app, "tier2")
        app.execute("UPDATE users SET active = false WHERE id = %s", (uid,))
        act_as(app, uid, "tier2")
    elif who != "no_actor":
        act_as(app, insert_user(app, who), who)

    denied(app, "SELECT reveal_pseudonym('USER_001')")
    assert app.execute("SELECT count(*) FROM audit_log WHERE action = 'REVEAL'").fetchone()[0] == 0


def test_reveal_unknown_token_fails(app):
    act_as(app, insert_user(app, "tier2"), "tier2")

    with pytest.raises(psycopg.errors.NoDataFound):
        with app.transaction():
            app.execute("SELECT reveal_pseudonym('USER_999')")
