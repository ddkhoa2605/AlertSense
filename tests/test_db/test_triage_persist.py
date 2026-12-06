"""C2.1: lưu kết quả triage vào Postgres bằng role `alertsense_app` (như API), đọc lại cho hàng đợi.

DB riêng cho module này. Dữ liệu là ví dụ hợp đồng (`contracts/examples/`): run D, cụm russellmitchell-31, ledger 3
entry, verdict family TP đề xuất block_ip.
"""

from __future__ import annotations

import copy
import json
import uuid
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb

from src.agents.triage.contracts import validate
from src.api.auth.rbac import Actor, Role
from src.api.triage.repository import PostgresTriageRepository, TriageConflictError, TriageRecord
from tests.test_db.fixtures import (
    insert_cluster,
    insert_evidence,
    insert_run,
    insert_user,
    load_example,
    make_cluster,
    make_run,
)

APP_USER, APP_PASSWORD = "alertsense_app_triage", "test-only-not-a-secret"
THRESHOLDS = load_example("routing_decision.valid.json")["thresholds"]


@pytest.fixture(scope="module")
def app_role(admin_url) -> None:
    with psycopg.connect(admin_url, autocommit=True) as c:
        c.execute(
            f"""DO $$ BEGIN
                  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_USER}') THEN
                    CREATE ROLE {APP_USER} LOGIN PASSWORD '{APP_PASSWORD}' IN ROLE alertsense_app;
                  END IF;
                END $$"""
        )


@pytest.fixture
def owner_url(create_db, migrate_mod, app_role) -> str:
    """DB mới cho mỗi test: runs / evidence / verdicts bất biến (chặn cả TRUNCATE), nên không dọn được giữa các test."""
    url = create_db()
    migrate_mod.migrate(url)
    return url


@pytest.fixture
def app_url(owner_url) -> str:
    return make_conninfo(owner_url, user=APP_USER, password=APP_PASSWORD)


@pytest.fixture
def actor(owner_url) -> Actor:
    with psycopg.connect(owner_url) as c:
        user_id = insert_user(c, "tier2", f"t2-{uuid.uuid4().hex[:6]}@alertsense.local")
    return Actor(user_id, Role.TIER2, "req-triage-1")


def record(run_id: str = "run-20261116-dev-D-01", *, route: str = "tier2", rule: str = "approval_action"):
    run = make_run(run_id)
    ledger = [{**e, "run_id": run_id} for e in load_example("evidence.valid.json")]
    verdict = {**load_example("verdict.family.valid.json"), "run_id": run_id}
    routing = {"schema_version": "1", "run_id": run_id, "cluster_id": verdict["cluster_id"], "route": route,
               "rule_applied": rule, "thresholds": THRESHOLDS}  # fmt: skip
    return TriageRecord(run, make_cluster(), ledger, verdict, routing)


def _count(url: str, table: str) -> int:
    with psycopg.connect(url) as c:
        return c.execute(f"SELECT count(*) FROM {table}").fetchone()[0]


def test_save_and_read_back_as_contracts(app_url, actor):
    rec = record()
    with psycopg.connect(app_url) as conn:
        repo = PostgresTriageRepository(conn)
        repo.save(rec, actor)
        latest = repo.latest()
        one = repo.latest_for("cl-russellmitchell-31")
        run = repo.get_run(rec.run["run_id"])
        ledger = repo.get_ledger(rec.run["run_id"])

    entry = latest["cl-russellmitchell-31"]
    assert (entry["verdict"], entry["routing"]) == (rec.verdict, rec.routing) and list(latest) == ["cl-russellmitchell-31"]
    assert (entry["queue_status"], entry["decision"]) == ("new", None)  # C2.2: chưa có quyết định
    created = datetime.fromisoformat(entry["created_at"])  # D13: snapshot_at của Investigation Summary = verdicts.created_at
    assert entry["created_at"].endswith("Z") and created.tzinfo is not None
    assert one["created_at"] == entry["created_at"]
    assert run == {"run": rec.run, "verdicts": [rec.verdict], "routing": [rec.routing]}
    assert len(ledger) == len(rec.ledger) and all(validate(e, "evidence") == [] for e in ledger)
    original = {e["evidence_id"]: e for e in rec.ledger}
    for entry in ledger:  # dựng lại từ cột: cùng dữ kiện, chỉ khác cách viết thời gian
        want = copy.deepcopy(original[entry["evidence_id"]])
        assert {k: v for k, v in entry.items() if k != "retrieved_at"} == {
            k: v for k, v in want.items() if k != "retrieved_at"
        }


def test_unknown_run_reads_as_none(app_url):
    with psycopg.connect(app_url) as conn:
        repo = PostgresTriageRepository(conn)
        assert repo.get_run("run-nope-0000") is None and repo.get_ledger("run-nope-0000") is None


def test_audit_records_who_triaged(app_url, owner_url, actor):
    with psycopg.connect(app_url) as conn:
        PostgresTriageRepository(conn).save(record(), actor)

    with psycopg.connect(owner_url) as c:
        rows = c.execute(
            "SELECT actor_id::text, actor_role, request_id FROM audit_log "
            "WHERE entity_type = 'routing_decisions' AND action = 'INSERT'"
        ).fetchall()
    assert rows[-1] == (actor.id, "tier2", "req-triage-1")


def test_db_rejection_leaves_nothing_behind(app_url, owner_url, actor):
    """Trigger 0007: verdict đề xuất block_ip không được vào Tier-1. Cả lần lưu bị huỷ, không còn run dở."""
    with psycopg.connect(app_url) as conn:
        with pytest.raises(TriageConflictError, match="Tier-2"):
            PostgresTriageRepository(conn).save(record(route="tier1", rule="default"), actor)

    assert [_count(owner_url, t) for t in ("runs", "clusters", "evidence", "verdicts", "routing_decisions")] == [0] * 5


def test_retriage_reuses_cluster_and_latest_is_newest(app_url, owner_url, actor):
    first, second = record("run-20261116-dev-D-01"), record("run-20261116-dev-D-02")
    with psycopg.connect(app_url) as conn:
        repo = PostgresTriageRepository(conn)
        repo.save(first, actor)
        repo.save(second, actor)
        latest = repo.latest()
        one, missing = repo.latest_for("cl-russellmitchell-31"), repo.latest_for("cl-shaw-1")

    assert _count(owner_url, "clusters") == 1 and _count(owner_url, "runs") == 2
    assert latest["cl-russellmitchell-31"]["verdict"]["run_id"] == "run-20261116-dev-D-02"
    assert one == latest["cl-russellmitchell-31"] and missing is None


def test_duplicate_run_id_is_a_conflict(app_url, actor):
    with psycopg.connect(app_url) as conn:
        repo = PostgresTriageRepository(conn)
        repo.save(record(), actor)
        with pytest.raises(TriageConflictError):
            repo.save(record(), actor)


def test_saved_payload_round_trips_as_json(app_url, owner_url, actor):
    with psycopg.connect(app_url) as conn:
        PostgresTriageRepository(conn).save(record(), actor)
    with psycopg.connect(owner_url) as c:
        thresholds = c.execute("SELECT thresholds FROM routing_decisions").fetchone()[0]
    assert json.dumps(thresholds, sort_keys=True) == json.dumps(THRESHOLDS, sort_keys=True)


# ----------------------------------------------------------------- trần chi phí LLM (C6.2)
def test_llm_cost_since_sums_only_verdicts_from_the_given_moment(app_url, owner_url, actor):
    """Chi phí đã tiêu = tổng verdicts.cost_usd có created_at ≥ mốc (nửa đêm giờ địa phương, do CostGuard tính)."""
    old = record("run-20261116-dev-D-01")
    old.verdict["cost_usd"] = 5.0
    with psycopg.connect(owner_url) as c:  # verdict hôm qua: chỉ owner ghi được created_at tuỳ ý
        insert_run(c, old.run)
        insert_cluster(c, old.cluster)
        for ev in old.ledger:
            insert_evidence(c, ev)
        c.execute("INSERT INTO verdicts (payload, created_at) VALUES (%s, now() - interval '1 day')",
                  (Jsonb(old.verdict),))  # fmt: skip
    today = [record("run-20261116-dev-D-02"), record("run-20261116-dev-D-03")]
    today[1].verdict["cost_usd"] = 0.25
    with psycopg.connect(app_url) as conn:
        repo = PostgresTriageRepository(conn)
        assert repo.llm_cost_since(datetime.now(UTC) - timedelta(hours=1)) == 0.0  # chưa có verdict nào hôm nay
        for rec in today:
            repo.save(rec, actor)
        since_hour = repo.llm_cost_since(datetime.now(UTC) - timedelta(hours=1))
        since_two_days = repo.llm_cost_since(datetime.now(UTC) - timedelta(days=2))
        future = repo.llm_cost_since(datetime.now(UTC) + timedelta(hours=1))

    assert since_hour == pytest.approx(0.0021 + 0.25) and isinstance(since_hour, float)
    assert since_two_days == pytest.approx(5.0 + 0.0021 + 0.25)
    assert future == 0.0


# ----------------------------------------------------------------- sự cố (D2.1)
def _incident(incident_id: str, cluster_ids: list[str], tactics: list[str]):
    from datetime import UTC, datetime

    from src.correlation.engine import Incident

    ts = datetime(2022, 1, 24, 3, 0, tzinfo=UTC)
    return Incident(incident_id, incident_id.split("-")[1], ts, ts, tactics, cluster_ids, hosts=["HOST_A"])


def test_incidents_load_with_member_clusters_and_reload_replaces(app_url, owner_url):
    from src.correlation.db import save_incidents

    cluster = make_cluster()  # cl-russellmitchell-31
    other = {**make_cluster("cl-shaw-7"), "scenario": "shaw"}
    clusters = {cluster["cluster_id"]: cluster, other["cluster_id"]: other}
    with psycopg.connect(app_url) as conn:
        save_incidents(conn, [_incident("inc-shaw-1", ["cl-shaw-7"], ["TA0043"])], clusters, ["shaw"])
        save_incidents(conn, [_incident("inc-russellmitchell-1", ["cl-russellmitchell-31"], ["TA0043", "TA0004"])],
                       clusters, ["russellmitchell"])  # fmt: skip
        # tính lại russellmitchell: thay sự cố cũ của kịch bản đó, không đụng shaw
        save_incidents(conn, [_incident("inc-russellmitchell-1", ["cl-russellmitchell-31"], ["TA0004"])],
                       clusters, ["russellmitchell"])  # fmt: skip

    with psycopg.connect(owner_url) as c:
        rows = c.execute("SELECT incident_id, tactics, status FROM incidents ORDER BY incident_id").fetchall()
        members = c.execute("SELECT incident_id, cluster_id, position FROM incident_clusters ORDER BY 1").fetchall()
    assert rows == [("inc-russellmitchell-1", ["TA0004"], "open"), ("inc-shaw-1", ["TA0043"], "open")]
    assert members == [("inc-russellmitchell-1", "cl-russellmitchell-31", 1), ("inc-shaw-1", "cl-shaw-7", 1)]
    assert _count(owner_url, "clusters") == 2
