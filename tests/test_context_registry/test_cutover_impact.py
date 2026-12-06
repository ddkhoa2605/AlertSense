"""M5/M7: cờ cutover, quyết định theo chế độ (shadow không đổi verdict), rollback an toàn, tác động hai tầng."""

from __future__ import annotations

from datetime import timedelta

import pytest

from src.context_registry.cutover import ACCEPTANCE_GATES, CutoverError, CutoverFlags, decide, rollback_export
from src.context_registry.impact import FAST_LABEL, StoredCluster, fast_estimate, verified_what_if
from src.context_registry.keys import natural_key
from tests.test_context_registry.test_store import ENV, OWNER, T0, approved, make, world  # noqa: F401

ALL_GATES = dict.fromkeys(ACCEPTANCE_GATES, True)


def test_gate_list_is_pinned_and_each_gate_is_required() -> None:
    assert ACCEPTANCE_GATES == ("flags_off_equivalent", "empty_registry_fail_safe", "counterexamples_green", "revoke_during_triage", "shadow_diff_explained", "dependency_tracking", "security_review", "eval_final_unchanged", "rollback_rehearsed")
    for gate in ACCEPTANCE_GATES:
        flags = CutoverFlags()
        flags.transition("asset_identity", "SHADOW", "root", T0)
        with pytest.raises(CutoverError, match=gate):
            flags.transition("asset_identity", "ACTIVE", "root", T0, {**ALL_GATES, gate: False})
    flags = CutoverFlags()
    flags.transition("asset_identity", "SHADOW", "root", T0)
    with pytest.raises(CutoverError):
        flags.transition("asset_identity", "ACTIVE", "root", T0, {**ALL_GATES, "security_review": "false"})  # chuỗi/số không phải True
    with pytest.raises(CutoverError, match="SHADOW"):
        CutoverFlags().transition("asset_identity", "ACTIVE", "root", T0, ALL_GATES)  # đủ cổng nhưng chưa qua SHADOW
    with pytest.raises(CutoverError, match="đã ở"):
        CutoverFlags().transition("asset_identity", "LEGACY", "root", T0)


def test_audit_records_gates_and_confirmers() -> None:
    flags = CutoverFlags()
    flags.transition("asset_identity", "SHADOW", "root", T0)
    flags.transition("asset_identity", "ACTIVE", "root", T0, ALL_GATES, confirmed_by=("user:duong", "user:owner"))
    assert flags.audit[-1]["gates"] == ALL_GATES and flags.audit[-1]["confirmed_by"] == ["user:duong", "user:owner"]


def test_default_is_legacy_and_active_needs_gates_and_shadow_first() -> None:
    flags = CutoverFlags()
    assert set(flags.modes.values()) == {"LEGACY"}
    with pytest.raises(CutoverError, match="cổng"):
        flags.transition("asset_identity", "ACTIVE", "root", T0)
    flags.transition("asset_identity", "SHADOW", "root", T0)
    with pytest.raises(CutoverError, match="cổng"):
        flags.transition("asset_identity", "ACTIVE", "root", T0, {**ALL_GATES, "security_review": False})
    flags.transition("asset_identity", "ACTIVE", "root", T0, ALL_GATES)
    assert flags.audit[-1]["to"] == "ACTIVE"


def test_activation_order_follows_dependencies_and_rollback_order_reverses() -> None:
    flags = CutoverFlags()
    for kind in ("package_repository", "dns_resolver"):
        flags.transition(kind, "SHADOW", "root", T0)
    with pytest.raises(CutoverError, match="phụ thuộc"):
        flags.transition("package_repository", "ACTIVE", "root", T0, ALL_GATES)
    for kind in ("asset_identity",):
        flags.transition(kind, "SHADOW", "root", T0)
        flags.transition(kind, "ACTIVE", "root", T0, ALL_GATES)
    flags.transition("dns_resolver", "ACTIVE", "root", T0, ALL_GATES)
    flags.transition("package_repository", "ACTIVE", "root", T0, ALL_GATES)
    with pytest.raises(CutoverError, match="rollback"):
        flags.transition("dns_resolver", "SHADOW", "root", T0)
    flags.transition("package_repository", "SHADOW", "root", T0)


def test_shadow_never_changes_the_verdict_and_records_diffs() -> None:
    diffs: list[dict] = []
    assert decide("SHADOW", lambda: True, lambda: False, diffs.append) is True
    assert decide("SHADOW", lambda: False, lambda: True, diffs.append) is False
    assert decide("SHADOW", lambda: True, lambda: True, diffs.append) is True
    assert [d["category"] for d in diffs] == ["REGISTRY_WOULD_BLOCK", "REGISTRY_WOULD_OPEN", "SAME"]

    def boom() -> bool:
        raise RuntimeError("registry down")

    assert decide("SHADOW", lambda: True, boom, diffs.append) is True  # lỗi shadow không hỏng đường chính
    assert diffs[-1]["category"] == "REGISTRY_ERROR"


def test_shadow_isolates_failing_diff_sink_and_active_alerts_on_error() -> None:
    def bad_sink(_: dict) -> None:
        raise OSError("db down")

    assert decide("SHADOW", lambda: True, lambda: False, bad_sink) is True  # ghi diff hỏng không đổi verdict
    errors: list[Exception] = []

    def boom() -> bool:
        raise RuntimeError("registry down")

    assert decide("ACTIVE", lambda: True, boom, on_registry_error=errors.append) is False and len(errors) == 1  # cảnh báo vận hành
    assert decide("ACTIVE", lambda: None, lambda: None) is False  # rỗng -> không đóng, ép bool
    with pytest.raises(CutoverError):
        decide("WEIRD", lambda: True, lambda: True)


def test_active_has_no_fallback_to_legacy_and_legacy_mode_ignores_registry() -> None:
    def boom() -> bool:
        raise RuntimeError("registry down")

    assert decide("ACTIVE", lambda: True, boom) is False  # không fallback sang legacy đang cho đóng
    assert decide("ACTIVE", lambda: True, lambda: False) is False
    assert decide("LEGACY", lambda: True, boom) is True


def test_rollback_export_never_restores_revoked_expired_or_unmatched(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock, "ctx-1", "lin-1", days=30)
    key = natural_key("package_repository", make()["claim"])
    legacy = [{"claim_natural_key": key, "id": "m1"}, {"claim_natural_key": "apt:other:/", "id": "m2"}, {"id": "m3"}]
    kept, dropped = rollback_export(store, ENV, "package_repository", legacy, clock.now)
    assert [e["id"] for e in kept] == ["m1"] and {d["reason"] for d in dropped} == {"NO_MATCHING_REGISTRY_KEY"}
    store.revoke("ctx-1", OWNER, "x")
    kept, dropped = rollback_export(store, ENV, "package_repository", legacy[:1], clock.now)
    assert kept == [] and dropped[0]["reason"] == "REGISTRY_REVOKED"


def test_rollback_export_drops_expired(world) -> None:  # noqa: F811
    store, clock, _ = world
    approved(store, clock, "ctx-1", "lin-1", days=5)
    key = natural_key("package_repository", make()["claim"])
    kept, dropped = rollback_export(store, ENV, "package_repository", [{"claim_natural_key": key}], clock.now + timedelta(days=6))
    assert kept == [] and dropped[0]["reason"] == "REGISTRY_EXPIRED"


def test_fast_estimate_groups_are_exclusive_labeled_and_exclude_tp() -> None:
    a, b = ("package_repository", "apt:a:/"), ("dns_resolver", "h:recursive")
    clusters = [
        StoredCluster("c1", frozenset({a})),
        StoredCluster("c2", frozenset({a, b})),
        StoredCluster("c3", frozenset({a}), coverage_blocked=True),
        StoredCluster("c4", frozenset(), coverage_blocked=True),
        StoredCluster("c5", frozenset({b}), coverage_blocked=True),
        StoredCluster("c6", frozenset()),
        StoredCluster("c7", frozenset({a}), positive_tp=True),
    ]
    est = fast_estimate(clusters, {a})
    assert est["label"] == FAST_LABEL and est["operating_result"] is False
    assert est["groups"] == {"opened_by_context": 1, "still_missing_other_context": 1, "only_coverage_missing": 2, "context_and_coverage_missing": 1, "already_closable": 1, "tp_excluded": 1}
    assert sum(est["groups"].values()) == est["total"]  # mỗi cụm đúng một nhóm


def test_verified_what_if_is_never_an_operating_result() -> None:
    out = verified_what_if(lambda: {"needs_evidence": 3483}, "snap-1", "CONTEXT_APPROVAL_WHAT_IF")
    assert out["operating_result"] is False and out["what_if"] is True and out["context_snapshot_id"] == "snap-1"


@pytest.mark.parametrize("target", ["CANDIDATE", "UNDER_REVIEW", "REJECTED", "NEEDS_REVIEW"])
def test_rollback_keeps_only_valid_approved(world, target) -> None:  # noqa: F811
    from src.context_registry.lifecycle import content_hash

    store, clock, auth = world
    item = store.propose(make("ctx-1", "lin-1"), "user:analyst-1")
    key = natural_key("package_repository", item["claim"])
    legacy = [{"claim_natural_key": key}]
    if target != "CANDIDATE":
        store.submit("ctx-1", "user:analyst-1")
    if target == "REJECTED":
        store.reject("ctx-1", OWNER, "no")
    if target == "NEEDS_REVIEW":
        store.approve("ctx-1", OWNER, content_hash(store.get("ctx-1", clock.now)), (clock.now + timedelta(days=5)).isoformat())
        store.invalidate("ctx-1", "x")
    kept, dropped = rollback_export(store, ENV, "package_repository", legacy, clock.now)
    assert kept == [] and dropped and dropped[0]["reason"].startswith("REGISTRY_")


def test_rollback_uses_latest_version_per_key_not_id_order(world) -> None:  # noqa: F811
    from src.context_registry.lifecycle import content_hash

    store, clock, _ = world
    approved(store, clock, "z-old", "lin-1", days=30)  # id lớn nhất theo thứ tự chữ nhưng version 1
    v2 = store.propose(make("a-new", "lin-1", version=2), "user:analyst-1")
    store.submit("a-new", "user:analyst-1")
    store.approve("a-new", OWNER, content_hash(v2), (clock.now + timedelta(days=5)).isoformat())
    key = natural_key("package_repository", v2["claim"])
    kept, _ = rollback_export(store, ENV, "package_repository", [{"claim_natural_key": key}], clock.now)
    assert kept == [{"claim_natural_key": key}]  # bản mới nhất APPROVED quyết định; bản cũ SUPERSEDED không kéo xuống
    store.revoke("a-new", OWNER, "x")
    kept, dropped = rollback_export(store, ENV, "package_repository", [{"claim_natural_key": key}], clock.now)
    assert kept == [] and dropped[0]["reason"] == "REGISTRY_REVOKED"


def test_rollback_expiry_boundary_is_exclusive(world) -> None:  # noqa: F811
    store, clock, _ = world
    item = approved(store, clock, "ctx-1", "lin-1", days=5)
    from datetime import datetime

    expiry = datetime.fromisoformat(item["expires_at"].replace("Z", "+00:00"))
    key = natural_key("package_repository", make()["claim"])
    assert rollback_export(store, ENV, "package_repository", [{"claim_natural_key": key}], expiry - timedelta(seconds=1))[0]
    assert not rollback_export(store, ENV, "package_repository", [{"claim_natural_key": key}], expiry)[0]


def test_fast_estimate_rejects_duplicates_and_what_if_cannot_claim_operating() -> None:
    with pytest.raises(ValueError, match="lặp"):
        fast_estimate([StoredCluster("c1", frozenset()), StoredCluster("c1", frozenset())], set())
    assert fast_estimate([], set())["estimate"] is True
    out = verified_what_if(lambda: {"operating_result": True, "label": "kết quả vận hành"}, "snap", "CONTEXT_APPROVAL_WHAT_IF")
    assert out["operating_result"] is False and "cận trên" in out["label"]  # runner không ghi đè được nhãn
    tp = StoredCluster("c1", frozenset({("k", "x")}), coverage_blocked=True, positive_tp=True)
    assert fast_estimate([tp], set())["groups"] == {"tp_excluded": 1}
