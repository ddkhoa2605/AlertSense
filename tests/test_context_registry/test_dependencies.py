"""M6: dependency tracking, hàng đợi re-triage bền, re-triage giữ lịch sử."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from src.context_registry.dependencies import DependencyDb, apply_retriage, sync_events
from src.context_registry.keys import natural_key
from src.context_registry.lifecycle import content_hash
from tests.test_context_registry.test_store import OWNER, PROPOSER, T0, approved, iso, make, world  # noqa: F401


def _record(db, store, cluster="c1", verdict="v1"):
    db.record(verdict, cluster, [{"kind": "CONTEXT", "context_id": "ctx-1", "context_version": 1}, {"kind": "COVERAGE_EVIDENCE", "evidence_id": "cov-1"}], store.registry_seq)


def test_revoke_enqueues_exactly_affected_clusters_and_is_idempotent(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock)
    db = DependencyDb()
    _record(db, store, "c1", "v1")
    _record(db, store, "c2", "v2")
    db.record("v3", "c3", [{"kind": "CONTEXT", "context_id": "other", "context_version": 1}], store.registry_seq)
    since = store.registry_seq
    store.revoke("ctx-1", OWNER, "sai")
    first = sync_events(store, db, since, clock.now)
    assert first.enqueued == 2
    again = sync_events(store, db, since, clock.now)
    assert (again.enqueued, again.duplicates) == (0, 2)  # không trùng
    got = {db.lease("w", clock.now)["cluster_id"], db.lease("w", clock.now)["cluster_id"]}
    assert got == {"c1", "c2"} and db.lease("w", clock.now) is None


def test_evidence_correction_and_missing_context_approval(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock)
    db = DependencyDb()
    _record(db, store, "c1")
    since = store.registry_seq
    store.correct_evidence("ctx-1", "ev-1", OWNER)
    assert sync_events(store, db, since, clock.now).enqueued == 1
    # cụm thiếu context: khi context đó được duyệt thì vào hàng đợi re-triage
    item = make("ctx-2", "lin-2")
    key = natural_key("package_repository", item["claim"])
    db.record("v9", "c9", [{"kind": "MISSING_CONTEXT", "missing": {"kind": "package_repository", "claim_natural_key": key, "reason": "UNAPPROVED"}}], store.registry_seq)
    got = store.propose(item, PROPOSER)
    store.submit("ctx-2", PROPOSER)
    since = store.registry_seq
    store.approve("ctx-2", OWNER, content_hash(got), iso(clock.now + timedelta(days=5)))
    assert sync_events(store, db, since, clock.now).enqueued == 1
    leased = {db.lease("w", clock.now)["cluster_id"], db.lease("w", clock.now)["cluster_id"]}
    assert leased == {"c1", "c9"}


def test_priority_loss_of_validity_before_opportunity(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock)
    db = DependencyDb()
    db.record("vA", "cA", [{"kind": "MISSING_CONTEXT", "missing": {"kind": "package_repository", "claim_natural_key": natural_key("package_repository", make()["claim"])}}], 0)
    _record(db, store, "cB", "vB")
    db.enqueue("e-open", "cA", "APPROVED", clock.now, priority=5)
    db.enqueue("e-loss", "cB", "REVOKED", clock.now, priority=1)
    assert db.lease("w", clock.now)["cluster_id"] == "cB"


def test_queue_survives_restart_and_lease_expiry(tmp_path: Path, world) -> None:  # noqa: F811
    _, clock, _ = world
    path = tmp_path / "q.sqlite"
    db = DependencyDb(path)
    db.enqueue("e1", "c1", "REVOKED", clock.now)
    leased = db.lease("w1", clock.now, ttl=timedelta(minutes=1))
    assert leased["attempts"] == 1
    db.close()
    db2 = DependencyDb(path)  # khởi động lại: sự kiện không mất
    assert db2.counts() == {"LEASED": 1}
    assert db2.lease("w2", clock.now) is None  # lease còn hạn
    again = db2.lease("w2", clock.now + timedelta(minutes=2))  # worker chết: lease hết hạn, người khác nhận
    assert again["cluster_id"] == "c1" and again["attempts"] == 2


def test_retry_backoff_then_dead_letter_with_alert(world) -> None:  # noqa: F811
    _, clock, _ = world
    db = DependencyDb()
    db.enqueue("e1", "c1", "REVOKED", clock.now)
    now = clock.now
    for attempt in range(1, 5):
        item = db.lease("w", now)
        assert item is not None and item["attempts"] == attempt
        assert db.fail("e1", "c1", "w", now, "boom", max_attempts=5) == "PENDING"
        assert db.lease("w", now) is None  # chưa tới giờ retry
        now += timedelta(seconds=30 * 2 ** (attempt - 1))
    db.lease("w", now)
    assert db.fail("e1", "c1", "w", now, "boom", max_attempts=5) == "DEAD"
    assert db.counts() == {"DEAD": 1} and db.lease("w", now + timedelta(days=1)) is None
    assert db.dead_letters()[0]["last_error"] == "boom"  # cảnh báo vận hành


def test_backoff_is_capped(world) -> None:  # noqa: F811
    _, clock, _ = world
    db = DependencyDb()
    db.enqueue("e1", "c1", "REVOKED", clock.now)
    now = clock.now
    for _ in range(9):
        assert db.lease("w", now) is not None
        db.fail("e1", "c1", "w", now, "x", max_attempts=50, base_backoff=timedelta(minutes=10), max_backoff=timedelta(minutes=30))
        now += timedelta(minutes=31)
    assert db.lease("w", now) is not None  # luôn nhận lại trong 31 phút dù số lần thử tăng


def test_ack_is_bound_to_lease_holder(world) -> None:  # noqa: F811
    _, clock, _ = world
    db = DependencyDb()
    db.enqueue("e1", "c1", "REVOKED", clock.now)
    a = db.lease("wA", clock.now, ttl=timedelta(minutes=1))
    b = db.lease("wB", clock.now + timedelta(minutes=2))  # lease của A đã hết, B nhận
    assert b["worker"] == "wB"
    late = clock.now + timedelta(minutes=2, seconds=1)
    assert db.ack(a["event_id"], a["cluster_id"], "wA", late) is False  # ack muộn của A không đóng mục của B
    assert db.fail("e1", "c1", "wA", late, "x") is None and db.counts() == {"LEASED": 1}
    assert db.ack("e1", "c1", "wB", late) is True and db.counts() == {"DONE": 1}
    assert db.fail("e1", "c1", "wB", late, "x") is None  # không kéo mục DONE về PENDING
    assert db.fail("khong", "co", "w", late, "x") is None  # dòng không tồn tại không ném
    assert db.ack("e1", "c1", "wB", late) is False
    assert db.enqueue("e1", "c1", "REVOKED", late) is False  # enqueue lại sau DONE vẫn bị bỏ qua


def test_poison_item_goes_dead_when_worker_keeps_dying(world) -> None:  # noqa: F811
    _, clock, _ = world
    db = DependencyDb()
    db.enqueue("e1", "c1", "REVOKED", clock.now)
    now = clock.now
    for _ in range(5):  # worker chết trước khi fail: lease hết hạn mỗi lần
        assert db.lease("w", now, ttl=timedelta(minutes=1), max_attempts=5) is not None
        now += timedelta(minutes=2)
    assert db.lease("w", now, ttl=timedelta(minutes=1), max_attempts=5) is None
    assert db.counts() == {"DEAD": 1}


def test_two_connections_do_not_double_lease(tmp_path: Path, world) -> None:  # noqa: F811
    _, clock, _ = world
    path = tmp_path / "q.sqlite"
    one, two = DependencyDb(path), DependencyDb(path)
    one.enqueue("e1", "c1", "REVOKED", clock.now)
    got = [one.lease("a", clock.now), two.lease("b", clock.now)]
    assert sum(g is not None for g in got) == 1


def test_late_verdict_does_not_lose_events_between_start_and_record(world) -> None:  # noqa: F811
    from src.context_registry.dependencies import record_and_check

    store, clock, _ = world
    approved(store, clock)
    db = DependencyDb()
    started = store.registry_seq
    store.revoke("ctx-1", OWNER, "giữa lúc triage")
    sync_events(store, db, started, clock.now)  # sync chạy trước khi verdict được ghi: chưa có cụm nào
    result = record_and_check(store, db, "v1", "c1", [{"kind": "CONTEXT", "context_id": "ctx-1", "context_version": 1}], started, clock.now)
    assert result.enqueued == 1 and db.lease("w", clock.now)["cluster_id"] == "c1"


def test_sync_uses_priority_and_covers_superseded_invalidated_and_evidence(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock)
    db = DependencyDb()
    db.record("v1", "c-ctx", [{"kind": "CONTEXT", "context_id": "ctx-1", "context_version": 1}], 0)
    db.record("v2", "c-ev", [{"kind": "COVERAGE_EVIDENCE", "evidence_id": "ev-1"}], 0)
    since = store.registry_seq
    store.correct_evidence("ctx-1", "ev-1", OWNER)
    store.invalidate("ctx-1", "đổi")
    res = sync_events(store, db, since, clock.now)
    assert res.enqueued == 3  # c-ev (evidence), c-ctx (corrected), c-ctx (invalidated)
    first = db.lease("w", clock.now)
    assert first["reason"] == "INVALIDATED"  # mất hiệu lực lên trước
    assert {db.lease("w", clock.now)["cluster_id"], first["cluster_id"]} >= {"c-ctx"}
    other = approved_other(store, clock)
    assert other  # APPROVED của khóa khác không enqueue cụm đang thiếu khóa này
    db.record("v3", "c-miss", [{"kind": "MISSING_CONTEXT", "missing": {"kind": "package_repository", "claim_natural_key": "apt:zzz:/"}}], store.registry_seq)
    since = store.registry_seq
    store.revoke("ctx-1", OWNER, "x")
    sync_events(store, db, since, clock.now)
    assert "c-miss" not in {r[0] for r in db._db.execute("SELECT cluster_id FROM queue")}  # noqa: SLF001


def approved_other(store, clock):
    item = make("ctx-z", "lin-z")
    item["claim"] = {**item["claim"], "hostnames": ["zzz.example.test"]}
    got = store.propose(item, PROPOSER)
    store.submit("ctx-z", PROPOSER)
    store.approve("ctx-z", OWNER, content_hash(got), iso(clock.now + timedelta(days=5)))
    return True


def test_retriage_keeps_history_and_never_auto_acts_on_handled_incident() -> None:
    db = DependencyDb()
    db.add_decision("c1", {"verdict": "FP", "close_suggestion": True})
    fresh = apply_retriage(db, "c1", {"verdict": "NEEDS_EVIDENCE", "close_suggestion": False}, "REVOKED:ctx-1", analyst_handled=False, event_id="e1")
    assert fresh["n"] == 2 and fresh["proposal_only"] is False and fresh["verdict"] == "NEEDS_EVIDENCE"
    handled = apply_retriage(db, "c1", {"verdict": "FP", "close_suggestion": True, "closed": True, "reopen": True, "status": "CLOSED", "route": "auto"}, "APPROVED:ctx-2", analyst_handled=True, event_id="e2")
    assert handled["proposal_only"] is True and handled["close_suggestion"] is False and handled["suggested_close"] is True
    assert not ({"closed", "reopen", "status", "route"} & set(handled)) and not ({"closed", "reopen", "status", "route"} & set(handled["proposal"]))  # allowlist
    assert db.current_decision("c1")["verdict"] == "NEEDS_EVIDENCE"  # đề xuất không thành quyết định hiện hành
    history = db.decisions("c1")
    assert [d.get("verdict") for d in history[:2]] == ["FP", "NEEDS_EVIDENCE"] and history[0]["close_suggestion"] is True


def test_retriage_is_idempotent_by_event_and_handles_missing_flag() -> None:
    db = DependencyDb()
    first = apply_retriage(db, "c1", {"verdict": "NEEDS_EVIDENCE"}, "REVOKED", False, event_id="e1")
    again = apply_retriage(db, "c1", {"verdict": "NEEDS_EVIDENCE"}, "REVOKED", False, event_id="e1")  # retry sau crash giữa add và ack
    assert first["created"] is True and again["created"] is False and again["n"] == first["n"] and len(db.decisions("c1")) == 1
    assert first["close_suggestion"] is False  # thiếu cờ -> False, không None


def test_record_replaces_dependency_set_and_rolls_back_on_error(world) -> None:  # noqa: F811
    store, _, _ = world
    db = DependencyDb()
    _record(db, store, "c1", "v1")
    db.record("v1", "c1", [{"kind": "CONTEXT", "context_id": "ctx-9", "context_version": 1}], 1)
    assert db.clusters_for_context("ctx-1") == set() and db.clusters_for_context("ctx-9") == {"c1"}
    with pytest.raises(KeyError):  # phần tử thứ hai thiếu `kind`
        db.record("v1", "c1", [{"kind": "CONTEXT", "context_id": "ctx-5", "context_version": 1}, {"context_id": "bad"}], 2)
    assert db.clusters_for_context("ctx-9") == {"c1"} and db.clusters_for_context("ctx-5") == set()  # trạng thái cũ còn nguyên
