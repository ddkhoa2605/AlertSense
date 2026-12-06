"""M3: Asset Identity Resolution (dữ liệu synthetic)."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from src.context_registry.identity import resolve_traffic_ip
from src.context_registry.lifecycle import content_hash
from tests.test_context_registry.test_store import ENV, OWNER, PROPOSER, T0, Clock, iso, make, world  # noqa: F401


def identity(store, clock, item_id: str, host: str, ip: str, role: str = "internal", points: list[str] | None = None, valid_from: str = "2026-01-01T00:00:00Z", valid_to: str | None = None) -> None:
    item: dict[str, Any] = make(item_id, f"lin-{item_id}", kind="asset_identity", scope={"hosts": [host]})
    address: dict[str, Any] = {"ip": ip, "role": role, "valid_from": valid_from}
    if valid_to:
        address["valid_to"] = valid_to
    if points:
        address["observed_at_points"] = points
    item["claim"] = {"host_id": host, "hostnames": [host], "addresses": [address]}
    item["evidence"][0]["covers"] = {"host_ids": [host]}
    got = store.propose(item, PROPOSER)
    store.submit(item_id, PROPOSER)
    store.approve(item_id, OWNER, content_hash(got), iso(clock.now + timedelta(days=30)))


def test_unique_address_resolves(world) -> None:  # noqa: F811
    store, clock, _ = world
    identity(store, clock, "id-a", "host-a", "10.0.0.5")
    r = resolve_traffic_ip(store, ENV, "10.0.0.5", T0 + timedelta(minutes=1), clock.now)
    assert (r.state, r.host_id) == ("RESOLVED", "host-a")


def test_unknown_when_no_match_or_no_approval(world) -> None:  # noqa: F811
    store, clock, _ = world
    assert resolve_traffic_ip(store, ENV, "10.0.0.9", T0, clock.now).state == "UNKNOWN"
    item = make("id-c", "lin-c", kind="asset_identity", scope={"hosts": ["host-c"]})
    item["claim"] = {"host_id": "host-c", "hostnames": ["c"], "addresses": [{"ip": "10.0.0.7", "role": "internal", "valid_from": "2026-01-01T00:00:00Z"}]}
    item["evidence"][0]["covers"] = {"host_ids": ["host-c"]}
    store.propose(item, PROPOSER)  # chỉ CANDIDATE: không hiệu lực
    assert resolve_traffic_ip(store, ENV, "10.0.0.7", T0, clock.now).state == "UNKNOWN"


def test_two_hosts_same_ip_is_ambiguous_not_first_match(world) -> None:  # noqa: F811
    store, clock, _ = world
    identity(store, clock, "id-a", "host-a", "10.0.0.5")
    identity(store, clock, "id-b", "host-b", "10.0.0.5")
    r = resolve_traffic_ip(store, ENV, "10.0.0.5", T0, clock.now)
    assert r.state == "AMBIGUOUS" and r.host_id is None and r.candidates == ("host-a", "host-b")


def test_address_validity_window_and_event_time(world) -> None:  # noqa: F811
    store, clock, _ = world
    identity(store, clock, "id-a", "host-a", "10.0.0.5", valid_from="2026-12-01T00:00:00Z", valid_to="2026-12-05T10:30:00Z")
    assert resolve_traffic_ip(store, ENV, "10.0.0.5", T0, clock.now).state == "RESOLVED"
    assert resolve_traffic_ip(store, ENV, "10.0.0.5", T0 - timedelta(days=30), clock.now).state == "UNKNOWN"
    assert resolve_traffic_ip(store, ENV, "10.0.0.5", T0 + timedelta(hours=2), clock.now).state == "UNKNOWN"


def test_nat_address_only_at_declared_observation_point(world) -> None:  # noqa: F811
    store, clock, _ = world
    identity(store, clock, "id-n", "host-a", "203.0.113.7", role="nat", points=["sensor-1"])
    assert resolve_traffic_ip(store, ENV, "203.0.113.7", T0, clock.now, "sensor-1").state == "RESOLVED"
    assert resolve_traffic_ip(store, ENV, "203.0.113.7", T0, clock.now, "sensor-2").state == "UNKNOWN"
    assert resolve_traffic_ip(store, ENV, "203.0.113.7", T0, clock.now).state == "UNKNOWN"


def test_revoked_identity_no_longer_resolves_and_old_as_of_still_does(world) -> None:  # noqa: F811
    store, clock, _ = world
    identity(store, clock, "id-a", "host-a", "10.0.0.5")
    earlier = clock.now
    clock.tick(hours=1)
    store.revoke("id-a", OWNER, "sai ánh xạ")
    assert resolve_traffic_ip(store, ENV, "10.0.0.5", T0, clock.now).state == "UNKNOWN"
    assert resolve_traffic_ip(store, ENV, "10.0.0.5", T0, earlier).state == "RESOLVED"


def test_other_environment_does_not_leak(world) -> None:  # noqa: F811
    store, clock, _ = world
    identity(store, clock, "id-a", "host-a", "10.0.0.5")
    assert resolve_traffic_ip(store, ENV + "-2", "10.0.0.5", T0, clock.now).state == "UNKNOWN"


def test_agent_ip_is_not_a_parameter() -> None:
    import inspect

    assert "agent_ip" not in inspect.signature(resolve_traffic_ip).parameters


@pytest.mark.parametrize("state", ["AMBIGUOUS", "UNKNOWN"])
def test_ambiguous_or_unknown_gives_no_host_for_scope(world, state) -> None:  # noqa: F811
    """Không có host_id thì không có yêu cầu hiệu lực cho kind phụ thuộc host (Request.identity_state không RESOLVED)."""
    from src.context_registry.lifecycle import Request

    store, clock, _ = world
    item = make("ctx-p", "lin-p")
    got = store.propose(item, PROPOSER)
    store.submit("ctx-p", PROPOSER)
    store.approve("ctx-p", OWNER, content_hash(got), iso(clock.now + timedelta(days=5)))
    eff = store.effective("ctx-p", Request(host_id=None, identity_state=state, observation_point="sensor-1"), clock.now)
    assert not eff.authorized and f"IDENTITY_{state}" in eff.reasons
