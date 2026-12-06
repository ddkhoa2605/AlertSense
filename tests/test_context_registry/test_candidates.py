"""M4: bộ trích, importer, Candidate Generator."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from src.agents.triage.contracts import validate
from src.context_registry.candidates import MissingContext, generate
from src.context_registry.extract.apt import parse_sources_list
from src.context_registry.extract.guard import ForbiddenSourceError, assert_extractable
from src.context_registry.importer import import_allowlist
from src.context_registry.keys import natural_key
from src.context_registry.lifecycle import content_hash
from tests.test_context_registry.test_store import ENV, OWNER, PROPOSER, T0, iso, make, world  # noqa: F401

CLAIM = {"ecosystem": "apt", "hostnames": ["archive.example.test"], "networks": ["203.0.113.0/24"], "paths": ["/ubuntu"], "suite": "bionic", "personal_archive": False}
SEEN = iso(T0)


def miss(cluster: str, state: str = "RESOLVED", host: str | None = "host-a", point: str | None = "sensor-1", requires=()) -> MissingContext:
    return MissingContext(cluster, "package_repository", CLAIM, state, host if state == "RESOLVED" else None, point, requires)


def test_parse_sources_list_keeps_only_allowlisted_fields() -> None:
    text = "# comment\ndeb http://user:secret@archive.ubuntu.com/ubuntu bionic main\ndeb [arch=amd64] http://ppa.launchpad.net/oisf/suricata-stable/ubuntu bionic main\nnot a line\n"
    claims = parse_sources_list(text, "gather/monitoring/apt/sources.list")
    assert [c["hostnames"] for c in claims] == [["archive.ubuntu.com"], ["ppa.launchpad.net"]]
    assert claims[1]["personal_archive"] is True and claims[0]["personal_archive"] is False
    assert "secret" not in repr(claims)
    assert set(claims[0]) <= {"ecosystem", "hostnames", "networks", "suite", "personal_archive", "paths"}


@pytest.mark.parametrize("locator", ["data/labels/test/x.json", "server_configs/attacker/y.yaml", "rules/a.yml", "x/dataset.yaml", "processing/z"])
def test_guard_rejects_ground_truth_locators(locator: str) -> None:
    with pytest.raises(ForbiddenSourceError):
        assert_extractable(locator)
    with pytest.raises(ForbiddenSourceError):
        parse_sources_list("deb http://a.test/ x main", locator)


def test_guard_rejects_ground_truth_keys() -> None:
    with pytest.raises(ForbiddenSourceError):
        assert_extractable("gather/h/facts.json", ["hostname", "attacker"])


def test_importer_is_idempotent_and_never_authorizes(tmp_path: Path) -> None:
    path = tmp_path / "allowlist.yaml"
    path.write_text('mirrors:\n  - id: m1\n    assurance: AUTHORIZED\n    provenance: "ai đó"\n    hostnames: [archive.example.test, "*.archive.example.test"]\n    networks: [203.0.113.0/24]\n', encoding="utf-8")
    first, second = import_allowlist(path), import_allowlist(path)
    assert first == second and len(first) == 1  # chỉ tên cụ thể, bỏ ký tự đại diện; không trùng
    draft = first[0]
    assert draft["authorization"] == "NONE" and draft["provenance_class"] == "INFERRED" and draft["needs_scope"] is True
    assert draft["claim_natural_key"] == natural_key("package_repository", draft["claim"])


def test_generator_groups_dedupes_and_validates(world) -> None:  # noqa: F811
    store, clock, _ = world
    res = generate(store, ENV, [miss("c1"), miss("c2"), miss("c3", point="sensor-2", requires=(("asset_identity", "host-a"),))], SEEN)
    assert len(res.candidates) == 1
    cand = res.candidates[0]
    assert cand["cluster_ids"] == ["c1", "c2", "c3"] and cand["scope"] == {"hosts": ["host-a"], "observation_points": ["sensor-1", "sensor-2"]}
    assert cand["dependencies"] == [{"kind": "asset_identity", "selector": {"host_id": "host-a"}}]
    assert validate(cand, "context_candidate") == []
    again = generate(store, ENV, [miss("c1"), miss("c2"), miss("c3", point="sensor-2", requires=(("asset_identity", "host-a"),))], SEEN)
    assert again.candidates == res.candidates  # idempotent


def test_generator_never_infers_host_for_unknown_or_ambiguous(world) -> None:  # noqa: F811
    store, _, _ = world
    res = generate(store, ENV, [miss("c1"), miss("c2", "UNKNOWN"), miss("c3", "AMBIGUOUS")], SEEN)
    by_id = {c["candidate_id"].rsplit(":", 1)[1]: c for c in res.candidates}
    assert by_id["resolved"]["scope"]["hosts"] == ["host-a"] and by_id["resolved"]["cluster_ids"] == ["c1"]
    unresolved = by_id["unresolved"]
    assert "hosts" not in unresolved["scope"] and unresolved["identity_state"] == "UNKNOWN" and unresolved["cluster_ids"] == ["c2", "c3"]
    assert validate(unresolved, "context_candidate") == []
    assert any(d["kind"] == "asset_identity" for d in unresolved["dependencies"])


def test_generator_updates_evidence_only_of_unapproved_and_never_edits_approved(world) -> None:  # noqa: F811
    store, clock, _ = world
    item = store.propose(make("ctx-1", "lin-1"), PROPOSER)
    store.submit("ctx-1", PROPOSER)
    # make() dùng claim ví dụ có cùng khóa tự nhiên
    cand = generate(store, ENV, [miss("c1")], SEEN)
    assert cand.actions[0] == {"action": "EVIDENCE_ONLY_UPDATE", "item_id": "ctx-1", "clusters": ["c1"]}
    store.approve("ctx-1", OWNER, content_hash(item), iso(clock.now + timedelta(days=5)))
    before = store.get("ctx-1", clock.now)
    after = generate(store, ENV, [miss("c9", host="host-z")], SEEN)
    assert after.actions[0]["action"] == "NEW_VERSION_REQUIRED"
    assert store.get("ctx-1", clock.now) == before  # mục đã duyệt không bị sửa
