"""M2: vòng đời, hiệu lực thực theo as_of, quyền, băm nội dung, commit nguyên tử, race."""

from __future__ import annotations

import copy
import json
import threading
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from src.agents.triage.contracts import CONTRACTS_DIR
from src.context_registry.authority import AuthorityTable, PermissionDeniedError
from src.context_registry.lifecycle import LifecycleError, Request, content_hash
from src.context_registry.store import ConflictError, InMemoryRegistryStore, ValidationFailedError

T0 = datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
BASE = json.loads((CONTRACTS_DIR / "examples" / "context_item.candidate.valid.json").read_text(encoding="utf-8"))
ENV = "synthetic-lab"
PROPOSER = "user:analyst-1"
OWNER = "user:owner-1"
OWNER2 = "user:owner-2"
GOOD = Request(host_id="host-a", identity_state="RESOLVED", observation_point="sensor-1", path="/ubuntu")


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now

    def tick(self, **kw: int) -> datetime:
        self.now += timedelta(**kw)
        return self.now


def iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def make(item_id: str = "ctx-1", lineage: str = "lin-1", **over: Any) -> dict[str, Any]:
    item = copy.deepcopy(BASE)
    item.update(id=item_id, lineage_id=lineage, **over)
    return item


@pytest.fixture
def world() -> tuple[InMemoryRegistryStore, Clock, AuthorityTable]:
    clock = Clock()
    auth = AuthorityTable(admins={"root", "root2"})
    for user in ("analyst-1",):
        auth.grant("root", user, "context:propose", ENV)
    auth.grant("root", "extractor:apt_sources@1", "context:propose", ENV)
    for user in ("owner-1", "owner-2"):
        auth.grant("root", user, "context:approve", ENV, kinds={"package_repository", "asset_identity"})
        auth.grant("root", user, "context:revoke", ENV, kinds={"package_repository", "asset_identity"})
        auth.grant("root", user, "context:read", ENV)
        auth.grant("root", user, "context:propose", ENV)
    auth.grant("root2", "root", "context:revoke_emergency", ENV)
    auth.grant("root", "system:invalidation", "context:revoke", ENV)
    return InMemoryRegistryStore(auth, clock), clock, auth


def approved(store: InMemoryRegistryStore, clock: Clock, item_id: str = "ctx-1", lineage: str = "lin-1", days: int = 30) -> dict[str, Any]:
    item = store.propose(make(item_id, lineage), PROPOSER)
    store.submit(item_id, PROPOSER)
    clock.tick(minutes=5)
    return store.approve(item_id, OWNER, content_hash(item), iso(clock.now + timedelta(days=days)))


def test_full_lifecycle_and_effective(world) -> None:
    store, clock, _ = world
    item = approved(store, clock)
    assert item["status"] == "APPROVED" and item["approved_by"] == OWNER
    assert store.effective("ctx-1", GOOD, clock.now).authorized
    assert store.verify_audit_chain()


def test_propose_cannot_smuggle_approval(world) -> None:
    store, clock, _ = world
    forged = make(status="APPROVED", provenance_class="APPROVED", approved_by=OWNER, approved_at=iso(T0), expires_at=iso(T0 + timedelta(days=10)))
    item = store.propose(forged, PROPOSER)
    assert item["status"] == "CANDIDATE" and "approved_by" not in item
    assert not store.effective("ctx-1", GOOD, clock.now).authorized


def test_effective_respects_as_of_and_self_enforcing_expiry(world) -> None:
    store, clock, _ = world
    approved(store, clock, days=30)
    before = T0 + timedelta(minutes=1)
    assert store.effective("ctx-1", GOOD, before).reasons == ["STATUS_UNDER_REVIEW"]
    inside = clock.now + timedelta(days=1)
    assert store.effective("ctx-1", GOOD, inside).authorized
    after = clock.now + timedelta(days=31)  # hết hạn mà không có worker nào chạy
    eff = store.effective("ctx-1", GOOD, after)
    assert not eff.authorized and "EXPIRED" in eff.reasons


def test_revocation_after_as_of_and_future_records_are_ignored(world) -> None:
    store, clock, _ = world
    approved(store, clock)
    as_of = clock.now
    clock.tick(hours=2)
    store.revoke("ctx-1", OWNER, "sai")
    assert store.effective("ctx-1", GOOD, as_of).authorized  # không dùng thông tin ghi sau as_of
    assert not store.effective("ctx-1", GOOD, clock.now).authorized
    assert store.get("ctx-1", T0 - timedelta(days=1)) is None  # chưa được ghi lúc đó


def test_old_alert_uses_decision_time_not_event_time(world) -> None:
    store, clock, _ = world
    approved(store, clock, days=2)
    clock.tick(days=3)
    old_alert = Request(host_id="host-a", identity_state="RESOLVED", observation_point="sensor-1", path="/ubuntu", event_time=T0)
    assert not store.effective("ctx-1", old_alert, clock.now).authorized


@pytest.mark.parametrize(
    "request_",
    [
        Request(host_id="host-z", identity_state="RESOLVED", observation_point="sensor-1"),
        Request(host_id="host-a", identity_state="AMBIGUOUS", observation_point="sensor-1"),
        Request(host_id="host-a", identity_state="UNKNOWN", observation_point="sensor-1"),
        Request(host_id="host-a", identity_state="RESOLVED", observation_point="other"),
        Request(host_id="host-a", identity_state="RESOLVED", observation_point="sensor-1", path="/other"),
    ],
    ids=["host", "ambiguous", "unknown", "point", "path"],
)
def test_scope_and_identity_gate(world, request_) -> None:
    store, clock, _ = world
    approved(store, clock)
    assert not store.effective("ctx-1", request_, clock.now).authorized


def test_self_approval_and_missing_permission(world) -> None:
    store, clock, auth = world
    item = store.propose(make(), PROPOSER)
    store.submit("ctx-1", PROPOSER)
    with pytest.raises(PermissionDeniedError):
        store.approve("ctx-1", PROPOSER, content_hash(item), iso(clock.now + timedelta(days=5)))
    with pytest.raises(PermissionDeniedError):
        store.approve("ctx-1", "user:root", content_hash(item), iso(clock.now + timedelta(days=5)))  # Admin không duyệt
    with pytest.raises(PermissionDeniedError):
        auth.grant("root", "root", "context:approve", ENV)  # Admin không tự gán


def test_proposer_with_approve_permission_still_cannot_self_approve(world) -> None:
    store, clock, auth = world
    auth.grant("root", "analyst-1", "context:approve", ENV)
    item = store.propose(make(), PROPOSER)
    store.submit("ctx-1", PROPOSER)
    with pytest.raises(ValidationFailedError, match="tự duyệt"):
        store.approve("ctx-1", PROPOSER, content_hash(item), iso(clock.now + timedelta(days=5)))


def test_content_hash_binds_approval_and_candidate_generator_limits(world) -> None:
    store, clock, _ = world
    item = store.propose(make(), PROPOSER)
    store.submit("ctx-1", PROPOSER)
    seen = content_hash(item)
    extra = copy.deepcopy(item["evidence"][0])
    extra.update(evidence_id="ev-2", locator="fixture://synthetic/host-a/other")
    store.update_candidate_evidence("ctx-1", [*item["evidence"], extra], "extractor:apt_sources@1")
    with pytest.raises(ConflictError):
        store.approve("ctx-1", OWNER, seen, iso(clock.now + timedelta(days=5)))
    fresh = content_hash(store.get("ctx-1", clock.now))
    store.approve("ctx-1", OWNER, fresh, iso(clock.now + timedelta(days=5)))
    with pytest.raises(LifecycleError):  # Candidate Generator không sửa mục đã duyệt
        store.update_candidate_evidence("ctx-1", item["evidence"], "extractor:apt_sources@1")


def test_expiry_cap_enforced_on_approval(world) -> None:
    store, clock, _ = world
    item = store.propose(make(), PROPOSER)
    store.submit("ctx-1", PROPOSER)
    with pytest.raises(ValidationFailedError, match="vượt trần"):
        store.approve("ctx-1", OWNER, content_hash(item), iso(clock.now + timedelta(days=200)))


def test_emergency_revoke_is_a_separate_permission(world) -> None:
    store, clock, auth = world
    approved(store, clock)
    with pytest.raises(PermissionDeniedError):
        store.revoke("ctx-1", "user:analyst-1", "x")
    with pytest.raises(PermissionDeniedError):
        store.revoke("ctx-1", "user:root", "x", emergency=False)  # có quyền khẩn nhưng không có quyền thu hồi thường
    store.revoke("ctx-1", "user:root", "sự cố", emergency=True)
    assert not store.effective("ctx-1", GOOD, clock.now).authorized
    with pytest.raises(PermissionDeniedError):
        auth.require("root", "context:approve", ENV, "package_repository", {"hosts": ["host-a"]})  # khẩn không kèm approve


def test_read_is_scope_checked(world) -> None:
    store, clock, auth = world
    approved(store, clock)
    assert store.read_authorized("owner-1", "ctx-1", clock.now) is not None
    with pytest.raises(PermissionDeniedError):
        store.read_authorized("stranger", "ctx-1", clock.now)
    auth.grant("root", "narrow", "context:read", ENV, hosts={"host-x"})
    with pytest.raises(PermissionDeniedError):
        store.read_authorized("narrow", "ctx-1", clock.now)


def test_new_version_supersedes_old(world) -> None:
    store, clock, _ = world
    approved(store, clock, "ctx-1", "lin-1")
    v2 = store.propose(make("ctx-1b", "lin-1", version=2), PROPOSER)
    store.submit("ctx-1b", PROPOSER)
    clock.tick(minutes=1)
    store.approve("ctx-1b", OWNER2, content_hash(v2), iso(clock.now + timedelta(days=5)))
    assert store.get("ctx-1", clock.now)["status"] == "SUPERSEDED"
    assert not store.effective("ctx-1", GOOD, clock.now).authorized
    assert store.effective("ctx-1b", GOOD, clock.now).authorized


def test_invalidation_needs_review_and_reapproval(world) -> None:
    store, clock, _ = world
    approved(store, clock)
    store.invalidate("ctx-1", "config_fingerprint đổi")
    assert store.get("ctx-1", clock.now)["status"] == "NEEDS_REVIEW"
    assert not store.effective("ctx-1", GOOD, clock.now).authorized
    store.submit("ctx-1", OWNER2)  # NEEDS_REVIEW -> UNDER_REVIEW
    assert store.get("ctx-1", clock.now)["status"] == "UNDER_REVIEW"
    with pytest.raises(LifecycleError):
        store.revoke("ctx-1", OWNER, "không hợp lệ từ UNDER_REVIEW")


def test_evidence_correction_removes_effect(world) -> None:
    store, clock, _ = world
    approved(store, clock)
    store.correct_evidence("ctx-1", "ev-1", "user:owner-1")
    eff = store.effective("ctx-1", GOOD, clock.now)
    assert not eff.authorized and "EVIDENCE_CORRECTED" in eff.reasons


def test_evidence_added_by_update_can_be_corrected(world) -> None:
    """Evidence thêm qua EVIDENCE_UPDATED phải sửa được (trước đây chỉ kiểm theo evidence gốc)."""
    store, clock, _ = world
    item = store.propose(make(), PROPOSER)
    extra = copy.deepcopy(item["evidence"][0])
    extra.update(evidence_id="ev-2", locator="fixture://synthetic/host-a/other")
    store.update_candidate_evidence("ctx-1", [*item["evidence"], extra], "extractor:apt_sources@1")
    store.submit("ctx-1", PROPOSER)
    store.approve("ctx-1", OWNER, content_hash(store.get("ctx-1", clock.now)), iso(clock.now + timedelta(days=5)))
    store.correct_evidence("ctx-1", "ev-2", "user:owner-1")
    assert "EVIDENCE_CORRECTED" in store.effective("ctx-1", GOOD, clock.now).reasons
    with pytest.raises(ValueError):
        store.correct_evidence("ctx-1", "ev-khong-ton-tai", "user:owner-1")


def test_dependency_must_be_effective(world) -> None:
    store, clock, _ = world
    dep_item = make("ctx-dep", "lin-dep", requires=[{"kind": "asset_identity", "selector": {"host_id": "host-a"}}])
    item = store.propose(dep_item, PROPOSER)
    store.submit("ctx-dep", PROPOSER)
    store.approve("ctx-dep", OWNER, content_hash(item), iso(clock.now + timedelta(days=5)))
    assert "DEPENDENCY_NOT_EFFECTIVE:asset_identity" in store.effective("ctx-dep", GOOD, clock.now).reasons
    ident = make("ctx-id", "lin-id", kind="asset_identity", scope={"hosts": ["host-a"]})
    ident["claim"] = {"host_id": "host-a", "hostnames": ["host-a"], "addresses": [{"ip": "10.0.0.5", "role": "internal", "valid_from": "2026-01-01T00:00:00Z"}]}
    ident["evidence"][0]["covers"] = {"host_ids": ["host-a"]}
    got = store.propose(ident, PROPOSER)
    store.submit("ctx-id", PROPOSER)
    store.approve("ctx-id", OWNER, content_hash(got), iso(clock.now + timedelta(days=5)))
    assert store.effective("ctx-dep", GOOD, clock.now).authorized


def test_commit_downgrades_close_suggestion_when_revoked_midflight(world) -> None:
    store, clock, _ = world
    approved(store, clock)
    started = store.registry_seq
    store.revoke("ctx-1", OWNER, "thu hồi giữa lúc triage")
    result = store.commit_if_valid({"cluster_id": "c1", "close_suggestion": True}, ["ctx-1"], started, GOOD)
    assert not result.committed and store.verdicts[-1]["close_suggestion"] is False and store.verdicts[-1]["stale"] is True


def test_commit_allows_valid_close_and_tp_is_unaffected(world) -> None:
    store, clock, _ = world
    approved(store, clock)
    assert store.commit_if_valid({"cluster_id": "c1", "close_suggestion": True}, ["ctx-1"], store.registry_seq, GOOD).committed
    started = store.registry_seq
    store.revoke("ctx-1", OWNER, "x")
    tp = {"cluster_id": "c2", "verdict": "TP", "close_suggestion": False}
    assert store.commit_if_valid(tp, ["ctx-1"], started, GOOD).committed  # TP có bằng chứng dương không bị chặn
    assert store.verdicts[-1].get("stale") is None


def test_stored_close_suggestion_is_rechecked_on_read_without_worker(world) -> None:
    store, clock, _ = world
    approved(store, clock, days=2)
    verdict = {"cluster_id": "c1", "close_suggestion": True}
    assert store.commit_if_valid(verdict, ["ctx-1"], store.registry_seq, GOOD).committed
    assert store.read_verdict_suggestion(verdict, ["ctx-1"], GOOD)
    clock.tick(days=3)  # hết hạn, không worker nào chạy
    assert not store.read_verdict_suggestion(verdict, ["ctx-1"], GOOD)


def test_race_revoke_vs_commits_never_publishes_close_after_revoke(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock)
    first_close = threading.Event()
    barrier = threading.Barrier(9)

    def committer(i: int) -> None:
        barrier.wait()
        for n in range(200):
            result = store.commit_if_valid({"cluster_id": f"c{i}-{n}", "close_suggestion": True}, ["ctx-1"], store.registry_seq, GOOD)
            if result.committed:
                first_close.set()

    def revoker() -> None:
        barrier.wait()
        first_close.wait(timeout=5)  # đảm bảo có gợi ý đóng hợp lệ TRƯỚC khi thu hồi
        store.revoke("ctx-1", OWNER, "race")

    threads = [threading.Thread(target=committer, args=(i,)) for i in range(8)] + [threading.Thread(target=revoker)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    revoked = next(e for e in store.events_for("ctx-1") if e["type"] == "REVOKED")["seq"]
    closes = [v for v in store.verdicts if v["close_suggestion"]]
    assert closes, "ca này vô nghĩa nếu không có gợi ý đóng nào được commit trước khi thu hồi"
    assert all(v["committed_seq"] < revoked for v in closes)
    stale = [v for v in store.verdicts if not v["close_suggestion"]]
    assert stale and all(v["stale"] and v["verdict"] == "NEEDS_EVIDENCE" for v in stale)


def test_audit_chain_detects_tampering(world) -> None:
    store, clock, _ = world
    approved(store, clock)
    assert store.verify_audit_chain()
    store._log[1]["hash"] = "0" * 64  # noqa: SLF001
    assert not store.verify_audit_chain()


def test_snapshot_is_deterministic_and_ignores_future(world) -> None:
    from src.agents.triage.contracts import validate
    from src.context_registry.snapshot import build_snapshot

    store, clock, _ = world
    approved(store, clock)
    as_of = clock.now
    snap = build_snapshot(store, as_of)
    assert validate(snap, "context_snapshot") == []
    assert build_snapshot(store, as_of)["context_snapshot_id"] == snap["context_snapshot_id"]
    clock.tick(hours=1)
    store.revoke("ctx-1", OWNER, "sau")
    again = build_snapshot(store, as_of)  # thu hồi ghi sau as_of không đổi snapshot cũ
    assert again["context_snapshot_id"] == snap["context_snapshot_id"] and again["items"][0]["status"] == "APPROVED"
    assert build_snapshot(store, clock.now)["context_snapshot_id"] != snap["context_snapshot_id"]


def test_invalidation_on_fingerprint_change(world) -> None:
    from src.context_registry.invalidation import invalidate_changed

    store, clock, _ = world
    approved(store, clock, days=30)
    fp = dict(BASE["config_fingerprint"])
    assert not invalidate_changed(store, "ctx-1", fp)
    assert store.get("ctx-1", clock.now)["status"] == "APPROVED"
    assert invalidate_changed(store, "ctx-1", {k: "f" * 64 for k in fp})
    assert store.get("ctx-1", clock.now)["status"] == "NEEDS_REVIEW"


# --- Hồi quy từ review M2 -------------------------------------------------------------------------------------------


def test_identity_aliases_cannot_bypass_self_approval(world) -> None:  # noqa: F811
    store, clock, auth = world
    auth.grant("root", "Analyst-1", "context:approve", ENV)  # chuẩn hóa: cùng một người với user:analyst-1
    item = store.propose(make(), "user:analyst-1")
    store.submit("ctx-1", "analyst-1")
    for alias in ("analyst-1", "USER:Analyst-1", " analyst-1 "):
        with pytest.raises(ValidationFailedError, match="tự duyệt"):
            store.approve("ctx-1", alias, content_hash(item), iso(clock.now + timedelta(days=5)))


def test_admin_cannot_grant_to_self_or_approve_to_admins_or_emergency_to_users(world) -> None:  # noqa: F811
    _, _, auth = world
    with pytest.raises(PermissionDeniedError):
        auth.grant("Root", "root", "context:read", ENV)  # hoa/thường không lách được
    with pytest.raises(PermissionDeniedError):
        auth.grant("root", "root2", "context:approve", ENV)  # chéo giữa hai Admin
    with pytest.raises(PermissionDeniedError):
        auth.grant("root", "owner-1", "context:revoke_emergency", ENV)
    with pytest.raises(PermissionDeniedError):
        auth.grant("owner-1", "owner-2", "context:approve", ENV)  # không phải Admin
    assert all("at" in e for e in auth.audit)


def test_grant_revocation_and_host_restricted_coverage(world) -> None:  # noqa: F811
    store, clock, auth = world
    auth.grant("root", "limited", "context:read", ENV, hosts={"host-a", "host-b"})
    assert auth.can("limited", "context:read", ENV, "package_repository", {"hosts": ["host-a"]})
    assert not auth.can("limited", "context:read", ENV, "package_repository", {"hosts": ["host-a", "host-z"]})  # giao khác rỗng chưa đủ
    assert not auth.can("limited", "context:read", ENV, "package_repository", {"observation_points": ["s"]})  # scope không có host
    assert auth.revoke_grant("root", "limited", "context:read", ENV) == 1
    assert not auth.can("limited", "context:read", ENV, "package_repository", {"hosts": ["host-a"]})


def test_dependency_cycles_and_empty_selectors_fail_closed(world) -> None:  # noqa: F811
    store, clock, _ = world
    selfref = make("ctx-s", "lin-s", requires=[{"kind": "package_repository", "selector": {"suite": "bionic"}}])
    got = store.propose(selfref, PROPOSER)
    store.submit("ctx-s", PROPOSER)
    store.approve("ctx-s", OWNER, content_hash(got), iso(clock.now + timedelta(days=5)))
    eff = store.effective("ctx-s", GOOD, clock.now)  # không RecursionError
    assert not eff.authorized and any("DEPENDENCY_NOT_EFFECTIVE" in r for r in eff.reasons)
    empty = make("ctx-e", "lin-e", requires=[{"kind": "package_repository", "selector": {"x": 1}}])
    assert store.propose(empty, PROPOSER)
    # selector host_id khác host của yêu cầu không được thỏa
    other = make("ctx-o", "lin-o", requires=[{"kind": "package_repository", "selector": {"host_id": "host-z"}}])
    got = store.propose(other, PROPOSER)
    store.submit("ctx-o", PROPOSER)
    store.approve("ctx-o", OWNER, content_hash(got), iso(clock.now + timedelta(days=5)))
    assert not store.effective("ctx-o", GOOD, clock.now).authorized


def test_revoked_dependency_removes_dependent_effect(world) -> None:  # noqa: F811
    store, clock, _ = world
    test_dependency_must_be_effective(world)
    store.revoke("ctx-id", OWNER, "sai")
    assert "DEPENDENCY_NOT_EFFECTIVE:asset_identity" in store.effective("ctx-dep", GOOD, clock.now).reasons


def test_audit_chain_recomputes_hashes(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock)
    log = store._log  # noqa: SLF001
    log[-1]["actor"] = "user:mallory"  # sửa sự kiện CUỐI, giữ nguyên hash
    assert not store.verify_audit_chain()
    log[-1]["actor"] = "user:owner-1"
    assert store.verify_audit_chain()
    log[0]["payload"]["content_hash"] = "0" * 64  # nội dung base nằm trong chuỗi hash qua PROPOSED
    assert not store.verify_audit_chain()


def test_evidence_update_keeps_history_for_old_as_of(world) -> None:  # noqa: F811
    from src.context_registry.snapshot import build_snapshot

    store, clock, _ = world
    item = store.propose(make(), PROPOSER)
    store.submit("ctx-1", PROPOSER)
    before = clock.now
    snap_before = build_snapshot(store, before)
    clock.tick(minutes=10)
    extra = copy.deepcopy(item["evidence"][0])
    extra.update(evidence_id="ev-2")
    store.update_candidate_evidence("ctx-1", [*item["evidence"], extra], "extractor:apt_sources@1")
    assert len(store.get("ctx-1", before)["evidence"]) == 1  # as_of cũ vẫn thấy evidence cũ
    assert build_snapshot(store, before)["context_snapshot_id"] == snap_before["context_snapshot_id"]
    assert len(store.get("ctx-1", clock.now)["evidence"]) == 2
    with pytest.raises(PermissionDeniedError):
        store.update_candidate_evidence("ctx-1", item["evidence"], "user:stranger")


def test_write_paths_require_permission(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock)
    for call in (
        lambda: store.correct_evidence("ctx-1", "ev-1", "user:stranger"),
        lambda: store.invalidate("ctx-1", "x", "user:stranger"),
        lambda: store.submit("ctx-1", "user:stranger"),
        lambda: store.reject("ctx-1", "user:stranger", "x"),
    ):
        with pytest.raises(PermissionDeniedError):
            call()
    assert store.effective("ctx-1", GOOD, clock.now).authorized  # không ai phá được hiệu lực khi không có quyền
    with pytest.raises(PermissionDeniedError):
        store.read_authorized("owner-1", "khong-ton-tai", clock.now)  # không lộ sự tồn tại


def test_supersede_cannot_cross_environment_or_downgrade_version(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock, "ctx-1", "lin-1")
    old = make("ctx-0", "lin-1", version=1)
    got = store.propose(old, PROPOSER)
    store.submit("ctx-0", PROPOSER)
    with pytest.raises(ValidationFailedError, match="lớn hơn"):
        store.approve("ctx-0", OWNER2, content_hash(got), iso(clock.now + timedelta(days=5)))  # rollback về version thấp/bằng
    assert store.get("ctx-1", clock.now)["status"] == "APPROVED"  # không ghi gì dở dang
    other_env = make("ctx-x", "lin-1", version=2, environment="other-env")
    with pytest.raises(PermissionDeniedError):
        store.propose(other_env, PROPOSER)


def test_supersede_requires_authority_on_replaced_item(world) -> None:  # noqa: F811
    store, clock, auth = world
    approved(store, clock, "ctx-1", "lin-1")
    auth.grant("root", "narrow-owner", "context:approve", ENV, hosts={"host-x"})
    auth.grant("root", "narrow-owner", "context:propose", ENV)
    v2 = make("ctx-2", "lin-1", version=2)
    v2["scope"]["hosts"], v2["evidence"][0]["covers"]["host_ids"] = ["host-x"], ["host-x"]
    got = store.propose(v2, PROPOSER)
    store.submit("ctx-2", PROPOSER)
    with pytest.raises(PermissionDeniedError):  # có quyền trên host-x nhưng không trên mục host-a bị thay
        store.approve("ctx-2", "narrow-owner", content_hash(got), iso(clock.now + timedelta(days=5)))


def test_invalidate_then_reapprove_requires_new_fingerprint(world) -> None:  # noqa: F811
    from src.context_registry.invalidation import invalidate_changed

    store, clock, _ = world
    approved(store, clock, days=30)
    changed = {k: "f" * 64 for k in BASE["config_fingerprint"]}
    assert invalidate_changed(store, "ctx-1", changed)
    assert not invalidate_changed(store, "ctx-1", changed)  # đã NEEDS_REVIEW: không ném, không ghi lại
    store.submit("ctx-1", OWNER2)
    seen = content_hash(store.get("ctx-1", clock.now))
    with pytest.raises(ValidationFailedError, match="fingerprint"):
        store.approve("ctx-1", OWNER, seen, iso(clock.now + timedelta(days=5)))
    store.approve("ctx-1", OWNER, seen, iso(clock.now + timedelta(days=5)), new_fingerprint=changed)
    assert not invalidate_changed(store, "ctx-1", changed)  # không còn vòng vô hiệu hóa vô tận
    assert store.effective("ctx-1", GOOD, clock.now).authorized


def test_commit_inputs_are_validated_and_coverage_is_checked(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock)
    with pytest.raises(ValueError, match="started_seq"):
        store.commit_if_valid({"close_suggestion": True}, ["ctx-1"], -1, GOOD)
    with pytest.raises(ValueError, match="started_seq"):
        store.commit_if_valid({"close_suggestion": True}, ["ctx-1"], store.registry_seq + 5, GOOD)
    res = store.commit_if_valid({"cluster_id": "c", "verdict": "FP", "close_suggestion": True}, ["ctx-1", "ghost"], store.registry_seq, GOOD)
    assert not res.committed and "UNKNOWN_REF:ghost" in res.reasons
    last = store.verdicts[-1]
    assert last["verdict"] == "NEEDS_EVIDENCE" and last["original_verdict"] == "FP" and last["close_suggestion"] is False
    assert not store.commit_if_valid({"close_suggestion": True}, ["ctx-1"], store.registry_seq, GOOD, coverage_evidence_ids=("cov-1",)).committed  # không có bộ kiểm: fail-closed
    assert store.commit_if_valid({"close_suggestion": True}, ["ctx-1"], store.registry_seq, GOOD, ("cov-1",), lambda e: e == "cov-1").committed
    assert not store.commit_if_valid({"close_suggestion": True}, ["ctx-1"], store.registry_seq, GOOD, ("cov-1",), lambda e: False).committed


def test_commit_scans_events_since_start_even_if_item_is_valid_again(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock, days=30)
    started = store.registry_seq
    store.invalidate("ctx-1", "đổi")
    store.submit("ctx-1", OWNER2)
    seen = content_hash(store.get("ctx-1", clock.now))
    store.approve("ctx-1", OWNER, seen, iso(clock.now + timedelta(days=5)), new_fingerprint={"host-a:sources.list": "f" * 64})
    assert store.effective("ctx-1", GOOD, clock.now).authorized  # hiệu lực có lại...
    res = store.commit_if_valid({"close_suggestion": True}, ["ctx-1"], started, GOOD)
    assert not res.committed and any(r.startswith("EVENT_INVALIDATED") for r in res.reasons)  # ...nhưng vẫn bị hạ vì có sự kiện giữa chừng


def test_stale_hook_receives_downgraded_verdict(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock)
    seen: list[tuple] = []
    store.on_stale = lambda v, reasons: seen.append((v["cluster_id"], reasons))
    started = store.registry_seq
    store.revoke("ctx-1", OWNER, "x")
    store.commit_if_valid({"cluster_id": "c7", "close_suggestion": True}, ["ctx-1"], started, GOOD)
    assert seen and seen[0][0] == "c7"


def test_expiry_boundary_and_clock_never_goes_backwards(world) -> None:  # noqa: F811
    store, clock, _ = world
    item = approved(store, clock, days=30)
    expiry = datetime.fromisoformat(item["expires_at"].replace("Z", "+00:00"))
    assert store.effective("ctx-1", GOOD, expiry - timedelta(seconds=1)).authorized
    assert not store.effective("ctx-1", GOOD, expiry).authorized  # tại đúng expires_at đã hết hạn
    clock.now -= timedelta(days=1)  # đồng hồ lùi
    store.revoke("ctx-1", OWNER, "x")
    times = [e["recorded_at"] for e in store.log_snapshot()]
    assert times == sorted(times)


def test_path_scoped_item_not_authorized_without_path_and_event_window(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock)
    no_path = Request(host_id="host-a", identity_state="RESOLVED", observation_point="sensor-1")
    assert "PATH_REQUIRED" in store.effective("ctx-1", no_path, clock.now).reasons
    naive = Request(host_id="host-a", identity_state="RESOLVED", observation_point="sensor-1", path="/ubuntu", event_time=datetime(2026, 12, 5, 10, 0))
    assert "EVENT_TIME_NAIVE" in store.effective("ctx-1", naive, clock.now).reasons


def test_asset_identity_event_time_window(world) -> None:  # noqa: F811
    store, clock, _ = world
    ident = make("ctx-id", "lin-id", kind="asset_identity", scope={"hosts": ["host-a"]})
    ident["claim"] = {"host_id": "host-a", "hostnames": ["host-a"], "addresses": [{"ip": "10.0.0.5", "role": "internal", "valid_from": "2026-12-01T00:00:00Z", "valid_to": "2026-12-05T10:30:00Z"}]}
    ident["evidence"][0]["covers"] = {"host_ids": ["host-a"]}
    got = store.propose(ident, PROPOSER)
    store.submit("ctx-id", PROPOSER)
    store.approve("ctx-id", OWNER, content_hash(got), iso(clock.now + timedelta(days=5)))
    base = {"host_id": "host-a", "identity_state": "RESOLVED"}
    assert store.effective("ctx-id", Request(**base, event_time=T0), clock.now).authorized
    late = store.effective("ctx-id", Request(**base, event_time=T0 + timedelta(hours=2)), clock.now)
    assert "EVENT_TIME_OUTSIDE_VALIDITY" in late.reasons


def test_content_hash_covers_scope_and_claim(world) -> None:  # noqa: F811
    item = make()
    base_hash = content_hash(item)
    for mutate in (lambda d: d["scope"].update(hosts=["host-b"]), lambda d: d["claim"].update(suite="focal"), lambda d: d.update(kind="dns_resolver"), lambda d: d.update(environment="x")):
        changed = copy.deepcopy(item)
        mutate(changed)
        assert content_hash(changed) != base_hash


def test_scope_paths_are_directory_prefixes_not_exact_strings(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock)  # scope.paths = ["/ubuntu"]
    for path, ok in (("/ubuntu", True), ("/ubuntu/", True), ("/ubuntu/dists/bionic/InRelease", True), ("/ubuntu-evil/x", False), ("/other", False), ("/ubunt", False)):
        eff = store.effective("ctx-1", Request(host_id="host-a", identity_state="RESOLVED", observation_point="sensor-1", path=path), clock.now)
        assert eff.authorized is ok, path
