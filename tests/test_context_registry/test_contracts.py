"""M1: ví dụ Context Registry hợp lệ qua schema; mỗi ràng buộc có một ca âm."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any

import pytest

from src.agents.triage.contracts import CONTRACTS_DIR, check_policy, validate
from src.context_registry.contract import check_context_item

EX = CONTRACTS_DIR / "examples"


def _j(name: str) -> Any:
    return json.loads((EX / name).read_text(encoding="utf-8"))


def _mut(base: dict[str, Any], fn: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    d = copy.deepcopy(base)
    fn(d)
    return d


APPROVED = _j("context_item.package_repository.approved.valid.json")
CANDIDATE = _j("context_item.candidate.valid.json")


@pytest.mark.parametrize(
    ("name", "contract"),
    [
        ("context_item.candidate.valid.json", "context_item"),
        ("context_item.package_repository.approved.valid.json", "context_item"),
        ("observation_evidence.valid.json", "observation_evidence"),
        ("coverage_requirement.valid.json", "coverage_requirement"),
        ("context_snapshot.valid.json", "context_snapshot"),
        ("context_dependency.context.valid.json", "context_dependency"),
        ("context_dependency.missing.valid.json", "context_dependency"),
        ("context_candidate.valid.json", "context_candidate"),
    ],
)
def test_valid_examples_pass(name: str, contract: str) -> None:
    assert validate(_j(name), contract) == []


def test_valid_items_pass_cross_checks() -> None:
    assert check_context_item(CANDIDATE) == []
    assert check_context_item(APPROVED) == []


_SCHEMA_NEGATIVES = {
    "approved-without-expiry": lambda d: d.pop("expires_at"),
    "approved-without-approver": lambda d: d.pop("approved_by"),
    "approved-with-observed-provenance": lambda d: d.update(provenance_class="OBSERVED"),
    "revoked-without-reason": lambda d: d.update(status="REVOKED", revoked_by="user:a", revoked_at="2026-12-06T00:00:00Z"),
    "package-repository-without-observation-points": lambda d: d["scope"].pop("observation_points"),
    "package-repository-without-hosts": lambda d: d["scope"].pop("hosts"),
    "empty-scope": lambda d: d.update(scope={}),
    "empty-evidence": lambda d: d.update(evidence=[]),
    "bad-fingerprint": lambda d: d.update(config_fingerprint={"x": "zz"}),
    "unknown-kind": lambda d: d.update(kind="firewall"),
    "claim-missing-field": lambda d: d["claim"].pop("suite"),
    "claim-extra-field": lambda d: d["claim"].update(note="x"),
    "naive-timestamp": lambda d: d.update(recorded_at="2026-12-05T10:01:00"),
    "bad-proposer": lambda d: d.update(proposed_by="bob"),
}


@pytest.mark.parametrize("mutate", _SCHEMA_NEGATIVES.values(), ids=_SCHEMA_NEGATIVES.keys())
def test_schema_rejects(mutate: Callable[[dict[str, Any]], None]) -> None:
    assert validate(_mut(APPROVED, mutate), "context_item") != []


def test_asset_identity_ambiguous_candidate_cannot_carry_hosts() -> None:
    cand = _j("context_candidate.valid.json")
    assert validate(cand, "context_candidate") == []
    bad = _mut(cand, lambda d: d.update(identity_state="UNKNOWN"))
    assert validate(bad, "context_candidate") != []
    ok = _mut(bad, lambda d: d.update(scope={"observation_points": ["sensor-1"]}))
    assert validate(ok, "context_candidate") == []


_CROSS_NEGATIVES = {
    "expires-before-approval": (lambda d: d.update(expires_at="2026-12-05T10:00:00Z"), "sau approved_at"),
    "expiry-over-default-cap": (lambda d: d.update(expires_at="2027-03-10T11:00:00Z"), "vượt trần"),
    "personal-archive-30-day-cap": (lambda d: (d["claim"].update(personal_archive=True), d.update(expires_at="2027-02-04T11:00:00Z")), "vượt trần 30"),
    "self-approval": (lambda d: d.update(proposed_by="user:owner-1", approved_by="user:owner-1"), "tự duyệt"),
    "candidate-with-approved-provenance": (lambda d: d.update(status="CANDIDATE", provenance_class="APPROVED"), "provenance_class APPROVED"),
    "scope-host-not-covered": (lambda d: d["scope"].update(hosts=["host-a", "host-b"]), "scope.hosts vượt"),
    "scope-path-not-covered": (lambda d: d["scope"].update(paths=["/ubuntu", "/other"]), "scope.paths vượt"),
    "valid-window-reversed": (lambda d: d.update(valid_from="2026-12-06T00:00:00Z", valid_to="2026-12-05T00:00:00Z"), "valid_to"),
    "revoked-before-approved": (lambda d: d.update(status="REVOKED", revoked_by="user:a", revoked_at="2026-12-04T00:00:00Z", revoke_reason="x"), "revoked_at"),
}


@pytest.mark.parametrize("case", _CROSS_NEGATIVES.values(), ids=_CROSS_NEGATIVES.keys())
def test_cross_checks_reject(case: tuple[Callable[[dict[str, Any]], None], str]) -> None:
    mutate, fragment = case
    errors = check_context_item(_mut(APPROVED, mutate))
    assert any(fragment in e for e in errors), errors


def test_personal_archive_needs_paths() -> None:
    def mutate(d: dict[str, Any]) -> None:
        d["claim"]["personal_archive"] = True
        d["claim"]["paths"] = []
        d["scope"].pop("paths")
        d["expires_at"] = "2027-01-04T11:00:00Z"

    assert any("scope.paths bắt buộc" in e for e in check_context_item(_mut(APPROVED, mutate)))


def _asset(**scope: Any) -> dict[str, Any]:
    item = _mut(CANDIDATE, lambda d: None)
    item.update(kind="asset_identity", scope={"hosts": ["host-a"], **scope})
    item["claim"] = {"host_id": "host-a", "hostnames": ["host-a"], "addresses": [{"ip": "10.0.0.5", "role": "internal", "valid_from": "2026-01-01T00:00:00Z"}]}
    return item


def test_asset_identity_host_must_match_claim() -> None:
    assert check_context_item(_asset()) == []
    item = _asset()
    item["claim"]["host_id"] = "host-z"
    assert any("host_id của claim" in e for e in check_context_item(item))
    item = _asset()
    item["claim"]["addresses"][0]["valid_to"] = "2025-01-01T00:00:00Z"
    assert any("valid_to không sau" in e for e in check_context_item(item))


def test_dns_resolver_and_application_host_consistency() -> None:
    dns = _mut(CANDIDATE, lambda d: None)
    dns.update(kind="dns_resolver", claim={"host_id": "host-b", "role": "recursive"})
    assert any("dns_resolver" in e for e in check_context_item(dns))
    app = _mut(CANDIDATE, lambda d: None)
    app.update(kind="known_application_behavior", claim={"application": "app", "version": "1", "host_ids": ["host-z"], "endpoint": {"method": "GET", "path_pattern": "/x"}, "rationale": "r"})
    assert any("claim.host_ids" in e for e in check_context_item(app))


# --- Policy: coverage_requirements ------------------------------------------


@pytest.fixture
def policy() -> dict[str, Any]:
    import yaml

    return yaml.safe_load((EX / "family_policy.valid.yaml").read_text(encoding="utf-8"))


def _closing_row(policy: dict[str, Any]) -> dict[str, Any]:
    return next(r for r in policy["entailment"] if r.get("close_suggestion"))


def test_policy_accepts_requirement_on_closing_row(policy: dict[str, Any]) -> None:
    row = _closing_row(policy)
    slot = next(iter(row["when"]))
    req = _mut(_j("coverage_requirement.valid.json"), lambda d: d.update(for_slot=slot))
    row["coverage_requirements"] = [req]
    assert validate(policy, "family_policy") == []
    assert check_policy(policy) == []


def test_policy_rejects_bad_requirements(policy: dict[str, Any]) -> None:
    row = _closing_row(policy)
    slot = next(iter(row["when"]))
    base = _mut(_j("coverage_requirement.valid.json"), lambda d: d.update(for_slot=slot))

    def with_req(req: dict[str, Any]) -> dict[str, Any]:
        p = copy.deepcopy(policy)
        _closing_row(p)["coverage_requirements"] = [req]
        return p

    assert check_policy(with_req(_mut(base, lambda d: d.update(for_slot="khong_co_slot")))) != []
    assert check_policy(with_req(_mut(base, lambda d: d.update(layers=["operational"])))) != []  # proves_any_of khác layers
    assert validate(with_req(_mut(base, lambda d: d.update(sources=[]))), "family_policy") != []  # nguồn rỗng
    assert validate(with_req(_mut(base, lambda d: d["window"].update(no_future=False))), "family_policy") != []
    dup = copy.deepcopy(policy)
    _closing_row(dup)["coverage_requirements"] = [base, copy.deepcopy(base)]
    assert any("id trùng" in e for e in check_policy(dup))


def test_policy_rejects_requirement_on_non_closing_row(policy: dict[str, Any]) -> None:
    row = next(r for r in policy["entailment"] if not r.get("close_suggestion"))
    slot = next(iter(row["when"]), None) or next(iter(policy["fact_slots"]))
    row["coverage_requirements"] = [_mut(_j("coverage_requirement.valid.json"), lambda d: d.update(for_slot=slot))]
    assert validate(policy, "family_policy") != []


# --- Bổ sung sau review: ca âm cho các hợp đồng còn lại và các lỗ hổng đã tái hiện ---------

from src.context_registry.contract import check_observation_evidence  # noqa: E402

EVID = _j("observation_evidence.valid.json")
REQ = _j("coverage_requirement.valid.json")
SNAP = _j("context_snapshot.valid.json")
DEP_CTX = _j("context_dependency.context.valid.json")
DEP_MISSING = _j("context_dependency.missing.valid.json")


def test_observation_evidence_checks() -> None:
    assert check_observation_evidence(EVID) == []
    assert any("không thuộc lớp" in e for e in check_observation_evidence(_mut(EVID, lambda d: d.update(proves=["COLLECTOR_DELIVERY"]))))
    assert any("source_id" in e for e in check_observation_evidence(_mut(EVID, lambda d: d["scope"].update(source_id="khac"))))
    assert any("supersedes_id" in e for e in check_observation_evidence(_mut(EVID, lambda d: d.update(supersedes_id=d["id"]))))
    assert any("interval.to" in e for e in check_observation_evidence(_mut(EVID, lambda d: d["interval"].update(to="2026-12-05T08:00:00Z"))))
    assert check_observation_evidence(_mut(EVID, lambda d: d.update(result="MAYBE"))) != []


def test_coverage_requirement_schema_negatives() -> None:
    assert validate(_mut(REQ, lambda d: d["proves_any_of"].update(operational=["COLLECTOR_DELIVERY"])), "coverage_requirement") != []
    assert validate(_mut(REQ, lambda d: d["window"].update(before="0s")), "coverage_requirement") != []
    assert validate(_mut(REQ, lambda d: d.update(claim="ANYTHING")), "coverage_requirement") != []
    assert validate(_mut(REQ, lambda d: d.update(sources=[{"source_type": "suricata", "relation": "everything"}])), "coverage_requirement") != []


def test_snapshot_and_dependency_negatives() -> None:
    assert validate(_mut(SNAP, lambda d: d["items"][0].update(status="WHATEVER")), "context_snapshot") != []
    assert validate(_mut(SNAP, lambda d: d.update(context_snapshot_id="x")), "context_snapshot") != []
    assert validate(_mut(DEP_CTX, lambda d: d.pop("context_id")), "context_dependency") != []
    assert validate(_mut(DEP_CTX, lambda d: d.update(evidence_id="e")), "context_dependency") != []
    assert validate(_mut(DEP_MISSING, lambda d: d.pop("missing")), "context_dependency") != []
    assert validate(_mut(DEP_MISSING, lambda d: d["missing"].update(reason="BECAUSE")), "context_dependency") != []


def test_review_regressions() -> None:
    # tự duyệt qua biến thể hoa/thường, hoặc người duyệt không phải user
    assert any("tự duyệt" in e for e in check_context_item(_mut(APPROVED, lambda d: d.update(proposed_by="user:Owner-1", approved_by="user:owner-1"))))
    assert validate(_mut(APPROVED, lambda d: d.update(approved_by="system:auto")), "context_item") != []
    # evidence đã bị thay không còn bao phủ scope
    assert any("vượt phần evidence" in e for e in check_context_item(_mut(APPROVED, lambda d: d["evidence"][0].update(superseded_by="ev-2"))))
    # scope rỗng và zones không bị evidence bao phủ
    assert validate(_mut(APPROVED, lambda d: d["scope"].update(paths=[])), "context_item") != []
    assert any("zones" in e for e in check_context_item(_mut(APPROVED, lambda d: d["scope"].update(zones=["lan"]))))
    # kind dành sẵn không được duyệt
    reserved = _mut(CANDIDATE, lambda d: d.update(kind="authorized_scanner", claim={}, scope={"zones": ["lan"]}, status="APPROVED", provenance_class="APPROVED", approved_by="user:o", approved_at="2026-12-05T11:00:00Z", expires_at="2027-01-04T11:00:00Z"))
    assert validate(reserved, "context_item") != []
    # trường thu hồi chỉ đi với REVOKED; EXPIRED cần expires_at
    assert validate(_mut(APPROVED, lambda d: d.update(revoked_at="2026-12-06T00:00:00Z")), "context_item") != []
    assert validate(_mut(CANDIDATE, lambda d: d.update(status="EXPIRED")), "context_item") != []
    # `z` thường không làm crash
    asset = _asset()
    asset["claim"]["addresses"][0]["valid_to"] = "2027-01-01T00:00:00z"
    assert isinstance(check_context_item(asset), list)
    # đảo thứ tự expected_from/expected_to của sensor
    sensor = _mut(CANDIDATE, lambda d: None)
    sensor.update(kind="sensor_declaration", scope={"zones": ["lan"]}, evidence=[{**sensor["evidence"][0], "covers": {"zones": ["lan"]}}])
    sensor["claim"] = {"sources": [{"source_id": "s1", "source_type": "suricata", "placement": {"host_id": "h"}, "monitored_scope": {"zones": ["lan"]}, "expected_from": "2026-12-06T00:00:00Z", "expected_to": "2026-12-05T00:00:00Z"}]}
    assert any("expected_to" in e for e in check_context_item(sensor))
