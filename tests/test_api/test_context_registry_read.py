"""Q1: các endpoint đọc của Context Registry gọi lõi in-memory; quyền theo (environment, kind, scope) cho cả danh sách lẫn chi tiết."""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from src.agents.triage.contracts import CONTRACTS_DIR
from src.api.context_registry.service import Registry, get_registry
from src.context_registry.authority import AuthorityTable
from src.context_registry.lifecycle import content_hash
from src.context_registry.store import InMemoryRegistryStore
from src.main import app
from tests.test_api.conftest import USERS, login

BASE = "/api/v1/context"
ENV = "synthetic-lab"
ITEM = json.loads((CONTRACTS_DIR / "examples" / "context_item.candidate.valid.json").read_text(encoding="utf-8"))
T0 = datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
TIER1, TIER2 = (f"user:{USERS[r].id}" for r in ("tier1", "tier2"))
OWNER = "user:owner-1"


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now


def iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def make(item_id: str, lineage: str, **over: Any) -> dict[str, Any]:
    item = copy.deepcopy(ITEM)
    item.update(id=item_id, lineage_id=lineage, **over)
    return item


@pytest.fixture
def registry(ctx) -> Registry:
    """Tier-2 đọc mọi kind ở ENV; Tier-1 chỉ đọc package_repository trên host-a. Ba mục: đã duyệt, đang chờ duyệt (bó b-1), ứng viên khác host."""
    clock = Clock()
    auth = AuthorityTable(admins={"root"})
    auth.grant("root", TIER2, "context:read", ENV)
    auth.grant("root", TIER1, "context:read", ENV, kinds={"package_repository"}, hosts={"host-a"})
    auth.grant("root", "proposer", "context:propose", ENV)
    auth.grant("root", OWNER, "context:approve", ENV)
    store = InMemoryRegistryStore(auth, clock)

    approved = store.propose(make("ctx-a", "lin-a"), "proposer")
    store.submit("ctx-a", "proposer")
    clock.now += timedelta(minutes=5)
    store.approve("ctx-a", OWNER, content_hash(approved), iso(clock.now + timedelta(days=30)))

    clock.now += timedelta(minutes=5)
    store.propose(make("ctx-b", "lin-b", bundle_id="b-1"), "proposer")
    store.submit("ctx-b", "proposer")

    clock.now += timedelta(minutes=5)
    other = make("ctx-c", "lin-c")
    other["scope"] = {**other["scope"], "hosts": ["host-z"]}
    for ev in other["evidence"]:
        ev["covers"] = {**ev["covers"], "host_ids": ["host-z"]}
    store.propose(other, "proposer")

    reg = Registry(store, auth, candidates=[
        {"candidate_id": "cand-1", "environment": ENV, "kind": "package_repository", "scope": {"hosts": ["host-a"]}, "identity_state": "RESOLVED",
         "context_item_id": "ctx-b", "fast_estimate": {"label": "ước tính, chưa kiểm chứng", "groups": {"opened_by_context": 3}}},
        {"candidate_id": "cand-2", "environment": ENV, "kind": "asset_identity", "scope": {"hosts": ["host-a"]}, "identity_state": "AMBIGUOUS"},
    ])  # fmt: skip
    app.dependency_overrides[get_registry] = lambda: reg
    return reg


def _ids(body: dict[str, Any]) -> list[str]:
    return [e["item"]["id"] for e in body["items"]]


def test_reads_need_context_read_role_admin_has_none(ctx, registry):
    api, *_ = ctx
    for path in ("/items?environment=" + ENV, "/items/ctx-a", "/items/ctx-a/history", "/candidates?environment=" + ENV, "/queue?environment=" + ENV, "/audit"):
        assert api.get(BASE + path).status_code == 401
        assert api.get(BASE + path, headers=login(api, "admin")).status_code == 403, path


def test_list_only_returns_items_the_caller_has_authority_to_read(ctx, registry):
    api, *_ = ctx
    tier2 = api.get(BASE + "/items", params={"environment": ENV}, headers=login(api, "tier2")).json()
    assert _ids(tier2) == ["ctx-c", "ctx-b", "ctx-a"]  # mới nhất trước
    tier1 = api.get(BASE + "/items", params={"environment": ENV}, headers=login(api, "tier1")).json()
    assert _ids(tier1) == ["ctx-b", "ctx-a"]  # ctx-c ở host-z, ngoài grant host-a
    assert api.get(BASE + "/items", params={"environment": "other"}, headers=login(api, "tier2")).json()["items"] == []


def test_list_filters_status_host_and_paginates(ctx, registry):
    api, *_ = ctx
    h = login(api, "tier2")
    get = lambda **p: api.get(BASE + "/items", params={"environment": ENV, **p}, headers=h).json()  # noqa: E731
    assert _ids(get(status="UNDER_REVIEW")) == ["ctx-b"]
    assert _ids(get(status="APPROVED")) == ["ctx-a"]
    assert _ids(get(host="host-z")) == ["ctx-c"]
    assert _ids(get(effective_at=iso(T0 + timedelta(days=1)))) == ["ctx-a"]
    assert _ids(get(effective_at=iso(T0 + timedelta(days=60)))) == []  # đã quá expires_at
    first = get(limit=2)
    assert len(first["items"]) == 2 and first["next_cursor"] == "2"
    assert _ids(get(limit=2, cursor=first["next_cursor"])) == ["ctx-a"]


def test_expired_is_computed_at_read_time(ctx, registry):
    api, *_ = ctx
    registry.store._clock.now = T0 + timedelta(days=60)  # type: ignore[attr-defined]
    body = api.get(BASE + "/items", params={"environment": ENV, "status": "EXPIRED"}, headers=login(api, "tier2")).json()
    assert _ids(body) == ["ctx-a"] and body["items"][0]["item"]["status"] == "APPROVED"  # status là trạng thái GHI


def test_detail_has_content_hash_etag_and_effective_authorization(ctx, registry):
    api, *_ = ctx
    h = login(api, "tier2")
    plain = api.get(BASE + "/items/ctx-a", headers=h)
    assert plain.status_code == 200 and plain.json()["effective_authorization"] is None
    assert plain.headers["etag"] == f'"{plain.json()["content_hash"]}"'
    assert "_corrected_evidence" not in plain.json()["item"]

    at = iso(T0 + timedelta(days=1))
    good = api.get(BASE + "/items/ctx-a", params={"as_of": at, "host": "host-a", "observation_point": "sensor-1", "path": "/ubuntu/dists"}, headers=h).json()
    assert good["effective_authorization"] == {"authorized": True, "reasons": [], "as_of": at}
    bad = api.get(BASE + "/items/ctx-a", params={"as_of": at, "host": "host-z", "observation_point": "sensor-1", "path": "/ubuntu"}, headers=h).json()
    assert bad["effective_authorization"]["authorized"] is False and "HOST_OUT_OF_SCOPE" in bad["effective_authorization"]["reasons"]
    assert api.get(BASE + "/items/ctx-a", params={"as_of": "2026-12-05T10:00:00"}, headers=h).status_code == 422  # thiếu múi giờ


def test_unknown_and_forbidden_ids_return_the_same_404(ctx, registry):
    api, *_ = ctx
    h = login(api, "tier1")
    missing = api.get(BASE + "/items/khong-co", headers=h)
    forbidden = api.get(BASE + "/items/ctx-c", headers=h)  # có thật nhưng ngoài grant host-a
    assert missing.status_code == forbidden.status_code == 404
    assert missing.json() == forbidden.json()
    assert api.get(BASE + "/items/ctx-c/history", headers=h).json() == missing.json()


def test_history_lists_immutable_events_in_order(ctx, registry):
    api, *_ = ctx
    events = api.get(BASE + "/items/ctx-a/history", headers=login(api, "tier2")).json()
    assert [e["type"] for e in events] == ["PROPOSED", "SUBMITTED", "APPROVED"]
    assert events[2]["actor"] == OWNER and events[2]["payload"]["content_hash"]


def test_candidates_are_filtered_by_authority_and_identity_state(ctx, registry):
    api, *_ = ctx
    params = {"environment": ENV}
    tier2 = api.get(BASE + "/candidates", params=params, headers=login(api, "tier2")).json()
    assert [c["candidate"]["candidate_id"] for c in tier2] == ["cand-1", "cand-2"]
    tier1 = api.get(BASE + "/candidates", params=params, headers=login(api, "tier1")).json()
    assert [c["candidate"]["candidate_id"] for c in tier1] == ["cand-1"]  # asset_identity ngoài grant
    ambiguous = api.get(BASE + "/candidates", params={**params, "identity_state": "AMBIGUOUS"}, headers=login(api, "tier2")).json()
    assert [c["candidate"]["candidate_id"] for c in ambiguous] == ["cand-2"]


def test_queue_groups_under_review_items_by_bundle_with_estimate(ctx, registry):
    api, *_ = ctx
    [bundle] = api.get(BASE + "/queue", params={"environment": ENV}, headers=login(api, "tier2")).json()
    assert bundle["bundle_id"] == "b-1"
    [entry] = bundle["items"]
    assert entry["item"]["id"] == "ctx-b" and entry["content_hash"]
    assert entry["fast_estimate"]["label"] == "ước tính, chưa kiểm chứng"


def test_audit_hides_events_of_unreadable_items_and_reports_chain(ctx, registry):
    api, *_ = ctx
    tier2 = api.get(BASE + "/audit", headers=login(api, "tier2")).json()
    assert tier2["chain_valid"] is True and len(tier2["items"]) == 6
    assert [e["seq"] for e in tier2["items"]] == sorted((e["seq"] for e in tier2["items"]), reverse=True)
    tier1 = api.get(BASE + "/audit", headers=login(api, "tier1")).json()
    assert {e["item_id"] for e in tier1["items"]} == {"ctx-a", "ctx-b"}
    by_owner = api.get(BASE + "/audit", params={"actor": "USER:Owner-1"}, headers=login(api, "tier2")).json()
    assert [e["type"] for e in by_owner["items"]] == ["APPROVED"]  # actor chuẩn hóa như principal()
    only_a = api.get(BASE + "/audit", params={"item_id": "ctx-a", "limit": 2}, headers=login(api, "tier2")).json()
    assert len(only_a["items"]) == 2 and only_a["next_cursor"] == "2"


def test_schemas_serve_contract_files_only(ctx, registry):
    api, *_ = ctx
    h = login(api, "tier1")
    assert api.get(BASE + "/schemas/context_item", headers=h).json()["title"] == "ContextItem"
    assert api.get(BASE + "/schemas/..%2Fopenapi", headers=h).status_code == 404
    assert api.get(BASE + "/schemas/routing_decision", headers=h).status_code == 404


def test_default_registry_is_empty_legacy(ctx):
    api, *_ = ctx
    app.dependency_overrides.pop(get_registry, None)
    body = api.get(BASE + "/items", params={"environment": ENV}, headers=login(api, "tier2")).json()
    assert body == {"items": [], "next_cursor": None}
