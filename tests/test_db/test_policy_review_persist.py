"""6.8 trên Postgres (role `alertsense_app`): feedback thật → gợi ý → duyệt → policy_versions, audit, khoá theo family."""

from __future__ import annotations

import hashlib
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest
import yaml

from src.agents.triage.policy import load_policies
from src.api.auth.rbac import Actor, Role
from src.api.policy.repository import PolicyConflictError, PostgresPolicyRepository
from src.api.policy.service import approve, review, sync_policies
from src.api.review.rules import DecisionPlan
from src.api.triage.repository import PostgresTriageRepository
from src.api.triage.service import TriageService
from tests.test_api.test_policy_review import unique_run_ids  # noqa: F401  (autouse)
from tests.test_api.test_triage import service  # noqa: F401  (fixture dùng chung)
from tests.test_db.fixtures import insert_user
from tests.test_db.test_triage_persist import actor, app_role, app_url, owner_url  # noqa: F401

V = load_policies()["web_scan"]["version"]


def _triage(conn, service, actor, cluster="cl-shaw-2"):  # noqa: F811
    record = service.triage(cluster)
    PostgresTriageRepository(conn).save(record, actor)
    return record


def _override(conn, owner_url, service, actor, cluster="cl-shaw-2", label="TP"):  # noqa: F811
    triage = PostgresTriageRepository(conn)
    for _ in range(3):
        _triage(conn, service, actor, cluster)
        plan = DecisionPlan("override", label, "HIGH" if label == "TP" else None, "sai", "closed", "new")
        triage.decide(cluster, triage.latest_for(cluster)["verdict_id"], plan, actor)
        with psycopg.connect(owner_url) as c:  # mở lại cụm để khỏi dựng ba cụm giống nhau
            c.execute("UPDATE clusters SET queue_status = 'new'")


def _suggestion(conn, service):  # noqa: F811
    [sg] = next(f for f in review(service, PostgresPolicyRepository(conn)) if f["family"] == "web_scan")["suggestions"]
    return sg


def _lead(owner_url) -> Actor:  # noqa: F811
    with psycopg.connect(owner_url) as c:
        return Actor(insert_user(c, "tier2", f"lead-{uuid.uuid4().hex[:6]}@alertsense.local"), Role.TIER2, "req-policy-1")


@pytest.fixture
def seeded(app_url, owner_url, service, actor):  # noqa: F811
    with psycopg.connect(app_url) as conn:
        _override(conn, owner_url, service, actor)
        return _suggestion(conn, service)


def _versions(owner_url):  # noqa: F811
    with psycopg.connect(owner_url) as c:
        return c.execute("SELECT version, status FROM policy_versions ORDER BY version").fetchall()


def test_approve_writes_version_and_audit_and_next_triage_is_tightened(app_url, owner_url, service, actor, seeded):  # noqa: F811
    lead = _lead(owner_url)
    with psycopg.connect(app_url) as conn:
        repo = PostgresPolicyRepository(conn)
        out = approve(service, repo, "web_scan", seeded["suggestion_id"], V, lead)
        record = _triage(conn, service, actor)
        item = next(f for f in review(service, repo) if f["family"] == "web_scan")

    assert out["version"] == V + 1
    assert record.verdict["policy_version"] == V + 1 and record.verdict["close_suggestion_allowed"] is False
    assert (item["source"], item["history"][0]["status"]) == ("db", "approved")
    assert item["history"][0]["approved_by"].startswith("lead-")
    with psycopg.connect(owner_url) as c:
        [row] = c.execute("SELECT version, status, source, created_by::text, approved_by::text, approved_at IS NOT NULL, "
                          "content_yaml, sha256 FROM policy_versions").fetchall()  # fmt: skip
        audit = c.execute("SELECT action, entity_id, actor_id::text, actor_role, request_id FROM audit_log "
                          "WHERE entity_type = 'policy_versions'").fetchall()  # fmt: skip
    assert row[:6] == (V + 1, "approved", "suggested", lead.id, lead.id, True)
    assert row[7] == hashlib.sha256(row[6].encode()).hexdigest()
    assert yaml.safe_load(row[6]) == service.env.policies["web_scan"]
    assert audit == [("INSERT", f"web_scan:{V + 1}", lead.id, "tier2", "req-policy-1")]


def test_second_version_retires_the_first_and_both_are_audited(app_url, owner_url, service, actor, seeded):  # noqa: F811
    lead = _lead(owner_url)
    with psycopg.connect(app_url) as conn:
        repo = PostgresPolicyRepository(conn)
        approve(service, repo, "web_scan", seeded["suggestion_id"], V, lead)
        _override(conn, owner_url, service, actor, "cl-shaw-1", "BTP")
        sg = _suggestion(conn, service)
        assert approve(service, repo, "web_scan", sg["suggestion_id"], V + 1, lead)["version"] == V + 2
        record = _triage(conn, service, actor, "cl-shaw-1")

    assert record.verdict["label"] == "NEEDS_EVIDENCE"  # DB nhận verdict của dòng TP đã siết
    assert _versions(owner_url) == [(V + 1, "retired"), (V + 2, "approved")]
    with psycopg.connect(owner_url) as c:
        audit = c.execute("SELECT action, after ->> 'status', actor_id::text FROM audit_log "
                          "WHERE entity_type = 'policy_versions' ORDER BY id").fetchall()  # fmt: skip
    assert audit == [("INSERT", "approved", lead.id), ("UPDATE", "retired", lead.id), ("INSERT", "approved", lead.id)]


def test_two_leads_on_two_connections_create_one_version(app_url, owner_url, service, seeded):  # noqa: F811
    leads = [_lead(owner_url), _lead(owner_url)]
    barrier = threading.Barrier(2)

    def click(lead):
        with psycopg.connect(app_url) as conn:
            barrier.wait()
            try:
                return str(approve(service, PostgresPolicyRepository(conn), "web_scan", seeded["suggestion_id"], V, lead)["version"])
            except PolicyConflictError:
                return "409"

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(click, leads))

    assert sorted(results) == sorted([str(V + 1), "409"])
    assert _versions(owner_url) == [(V + 1, "approved")]


def test_second_lead_waits_for_the_family_lock(app_url, owner_url, service, seeded):  # noqa: F811
    """Người thứ hai phải chờ khoá rồi mới đọc lại trạng thái, không đọc trước rồi ghi sau."""
    first, second = _lead(owner_url), _lead(owner_url)
    result: list[str] = []

    def click():
        with psycopg.connect(app_url) as conn:
            try:
                approve(service, PostgresPolicyRepository(conn), "web_scan", seeded["suggestion_id"], V, second)
                result.append("ok")
            except PolicyConflictError:
                result.append("409")

    with psycopg.connect(app_url) as conn:
        repo = PostgresPolicyRepository(conn)
        with repo.locked("web_scan", first):
            thread = threading.Thread(target=click, daemon=True)
            thread.start()
            thread.join(0.5)
            assert thread.is_alive() and result == []
            repo.replace_approved("web_scan", V + 1, yaml.safe_dump({**service.file_policies["web_scan"], "version": V + 1}),
                                  first)  # fmt: skip
    thread.join(10)

    assert result == ["409"] and _versions(owner_url) == [(V + 1, "approved")]


def test_duplicate_primary_key_is_a_conflict_and_rolls_back_the_retire(app_url, owner_url, service, seeded):  # noqa: F811
    lead = _lead(owner_url)
    with psycopg.connect(app_url) as conn:
        repo = PostgresPolicyRepository(conn)
        approve(service, repo, "web_scan", seeded["suggestion_id"], V, lead)
        with pytest.raises(PolicyConflictError):
            with repo.locked("web_scan", lead):
                repo.replace_approved("web_scan", V + 1, "a: 1", lead)

    assert _versions(owner_url) == [(V + 1, "approved")]


def test_restart_reads_db_version_and_broken_row_falls_back(app_url, owner_url, service, seeded):  # noqa: F811
    lead = _lead(owner_url)
    files = service.env
    with psycopg.connect(app_url) as conn:
        repo = PostgresPolicyRepository(conn)
        approve(service, repo, "web_scan", seeded["suggestion_id"], V, lead)
        restarted = TriageService(files, service.store)
        sync_policies(restarted, repo)
        assert restarted.env.policies["web_scan"]["version"] == V + 1
        with repo.locked("web_scan", lead):
            repo.replace_approved("web_scan", V + 2, "a: [1", lead)
        sync_policies(restarted, repo)

    assert restarted.env.policies["web_scan"]["version"] == V


def test_reads_leave_no_open_transaction(app_url, service):  # noqa: F811
    """Đọc ngoài `conn.transaction()` sẽ mở transaction ngầm, và actor_transaction sau đó chỉ là savepoint, không commit."""
    with psycopg.connect(app_url) as conn:
        repo = PostgresPolicyRepository(conn)
        sync_policies(service, repo)
        review(service, repo)
        assert conn.info.transaction_status == psycopg.pq.TransactionStatus.IDLE
