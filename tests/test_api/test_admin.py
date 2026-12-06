"""Trang quản trị: chỉ admin xem được, chỉ số đếm và cấu hình, khớp dữ liệu triage."""

from __future__ import annotations

from typing import Any

import pytest

from src.api.admin.router import get_suppression_path
from src.api.audit.router import get_audit_repository
from src.main import app
from src.routing.engine import DEFAULT_THRESHOLDS, RULES
from tests.test_api.conftest import login
from tests.test_api.test_triage import _triage, api, repo, service  # noqa: F401  (fixture dùng chung)

BASE = "/api/v1/admin"


@pytest.mark.parametrize("path", ["/system", "/routing", "/suppression", "/policies", "/audit"])
def test_admin_pages_are_admin_only(api, path):  # noqa: F811
    app.dependency_overrides[get_audit_repository] = lambda: FakeAudit([])
    assert api.get(BASE + path).status_code == 401
    for role in ("tier1", "tier2"):
        assert api.get(BASE + path, headers=login(api, role)).status_code == 403
    assert api.get(BASE + path, headers=login(api, "admin")).status_code == 200


def test_system_counts_data_triage_users_and_budget(api):  # noqa: F811
    _triage(api, "cl-shaw-2")
    body = api.get(BASE + "/system", headers=login(api, "admin")).json()

    assert body["data"]["clusters"] == 4 and body["data"]["triaged"] == 1
    assert body["data"]["last_triage_at"].endswith("Z")
    [scenario] = body["data"]["scenarios"]
    assert (scenario["scenario"], scenario["split"], scenario["clusters"]) == ("shaw", "dev", 4)
    assert body["extractor"]["mode"] == "deterministic"
    assert body["users"] == {"total": 3, "active": 3, "by_role": {"tier1": 1, "tier2": 1, "admin": 1}}
    assert body["budget"]["capped"] is False and body["budget"]["spent_today_usd"] == 0
    assert "password" not in str(body).lower()


def test_routing_lists_rules_in_engine_order_and_counts_latest_decisions(api):  # noqa: F811
    _triage(api, "cl-shaw-2")  # gợi ý đóng → Tier-1
    _triage(api, "cl-shaw-3")  # CRITICAL → Tier-2
    body = api.get(BASE + "/routing", headers=login(api, "admin")).json()

    assert body["thresholds"] == DEFAULT_THRESHOLDS.as_dict()
    assert [r["rule"] for r in body["rules"]] == [str(rule) for rule, _, _ in RULES]
    counts = {r["rule"]: r["clusters"] for r in body["rules"]}
    assert (counts["close_suggestion"], counts["high_severity"]) == (1, 1)
    assert body["routed"] == 2 and body["by_route"] == {"tier1": 1, "tier2": 1}
    assert body["stale_thresholds"] == 0


def test_suppression_counts_closed_and_held_clusters(api, service, tmp_path):  # noqa: F811
    config = tmp_path / "suppression.yaml"
    config.write_text('rules:\n  - id: web_noise\n    rule_ids: ["31101"]\n    why: "thử"\n', encoding="utf-8")
    app.dependency_overrides[get_suppression_path] = lambda: config
    clusters = service.clusters()
    first = next(c for c in clusters if c["key"]["rule_id"] == "31101")
    marked = [{**c, "suppression": "AUTO_BENIGN_CANDIDATE"} if c is first else c for c in clusters]
    service.clusters = lambda: marked  # type: ignore[method-assign]

    body = api.get(BASE + "/suppression", headers=login(api, "admin")).json()
    [rule] = body["rules"]
    same_rule = sum(c["key"]["rule_id"] == "31101" for c in clusters)
    assert (rule["id"], rule["rule_ids"], rule["why"]) == ("web_noise", ["31101"], "thử")
    assert (rule["suppressed_clusters"], rule["held_clusters"]) == (1, same_rule - 1)
    assert rule["suppressed_alerts"] == first["alert_count"]
    assert body["total_suppressed"] == 1


def test_policies_flag_outdated_verdicts_per_family(api, service):  # noqa: F811
    _triage(api, "cl-shaw-2")
    url = BASE + "/policies"
    web = next(p for p in api.get(url, headers=login(api, "admin")).json()["policies"] if p["family"] == "web_scan")
    running = service.env.policies["web_scan"]["version"]
    assert (web["version"], web["triaged"], web["outdated"], web["source"]) == (running, 1, 0, "file")
    assert web["in_family_clusters"] >= 1

    service.env.policies["web_scan"] = {**service.env.policies["web_scan"], "version": running + 1}
    body = api.get(url, headers=login(api, "admin")).json()
    web = next(p for p in body["policies"] if p["family"] == "web_scan")
    assert (web["version"], web["outdated"], web["source"]) == (running + 1, 1, "approved")
    assert body["outdated_total"] == 1


class FakeAudit:
    def __init__(self, items: list[dict[str, Any]]):
        self.items = items
        self.calls: list[dict[str, Any]] = []

    def list(self, *, entity_type, limit, offset, entity_types=None):
        self.calls.append({"entity_type": entity_type, "entity_types": entity_types})
        rows = [i for i in self.items if (entity_types is None or i["entity_type"] in entity_types)
                and (entity_type is None or i["entity_type"] == entity_type)]  # fmt: skip
        return len(rows), rows[offset : offset + limit]


def test_admin_audit_only_shows_config_tables(api):  # noqa: F811
    row = {"id": 1, "ts": "2026-12-01T00:00:00Z", "actor": "admin@alertsense.local", "actor_role": "admin",
           "action": "UPDATE", "entity_type": "users", "entity_id": "u1", "request_id": None,
           "before": {"active": True}, "after": {"active": False}}  # fmt: skip
    triage = {**row, "id": 2, "entity_type": "routing_decisions", "before": None, "after": {"route": "tier2"}}
    fake = FakeAudit([row, triage])
    app.dependency_overrides[get_audit_repository] = lambda: fake

    body = api.get(BASE + "/audit", headers=login(api, "admin")).json()
    assert body["total"] == 1 and body["items"][0]["entity_type"] == "users"
    assert "request_id" not in body["items"][0]
    assert fake.calls[-1]["entity_types"] == ("users", "policy_versions", "suppression_rules")
    assert api.get(BASE + "/audit", params={"entity_type": "routing_decisions"},
                   headers=login(api, "admin")).status_code == 422  # fmt: skip


def test_counts_skip_verdicts_of_clusters_not_loaded(api, service):  # noqa: F811
    _triage(api, "cl-shaw-2")
    _triage(api, "cl-shaw-3")
    loaded = [c for c in service.clusters() if c["cluster_id"] != "cl-shaw-3"]
    service.clusters = lambda: loaded  # type: ignore[method-assign]  # như verdict eval của tập không nạp vào API

    headers = login(api, "admin")
    assert api.get(BASE + "/system", headers=headers).json()["data"]["triaged"] == 1
    assert api.get(BASE + "/routing", headers=headers).json()["routed"] == 1
    policies = api.get(BASE + "/policies", headers=headers).json()["policies"]
    assert sum(p["triaged"] for p in policies) == 1
