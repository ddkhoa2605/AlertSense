"""API cho các màn hình điều tra (C2.3): alert gốc của cụm, sự cố theo kill-chain, audit log (quyền)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from src.api.audit.router import get_audit_repository
from src.correlation.engine import Incident
from src.main import app
from tests.test_api.conftest import login
from tests.test_api.test_triage import XSS, _triage, api, repo, service  # noqa: F401  (fixture dùng chung)


# ----------------------------------------------------------------- alert gốc
def test_cluster_alerts_put_representative_first_and_keep_untrusted_verbatim(api):  # noqa: F811
    body = api.get("/api/v1/clusters/cl-shaw-1/alerts", params={"limit": 3}, headers=login(api, "tier1")).json()

    assert body["total"] == 6 and len(body["items"]) == 3
    first = body["items"][0]
    assert first["doc_id"] == "w0"  # representative_doc_id của cụm
    assert first["user_agent"] == XSS and "user_agent" in first["untrusted_fields"]
    assert "pseudonymized" not in first  # chỉ trường hiển thị


def test_cluster_alerts_unknown_cluster_and_permissions(api):  # noqa: F811
    assert api.get("/api/v1/clusters/cl-shaw-999/alerts", headers=login(api, "tier1")).status_code == 404
    assert api.get("/api/v1/clusters/cl-shaw-1/alerts", headers=login(api, "admin")).status_code == 403
    assert api.get("/api/v1/clusters/cl-shaw-1/alerts", params={"limit": 0}, headers=login(api, "tier1")).status_code == 422


# ----------------------------------------------------------------- sự cố
@pytest.fixture
def with_incident(api, service, monkeypatch):  # noqa: F811
    t = lambda h: datetime(2022, 1, 24, h, tzinfo=UTC)  # noqa: E731
    inc = Incident("inc-shaw-1", "shaw", t(2), t(4), ["TA0043", "TA0004"], ["cl-shaw-1", "cl-shaw-3"], ["cl-shaw-2"],
                   ["HOST_004", "HOST_005"])  # fmt: skip
    monkeypatch.setattr(service, "incidents", {cid: inc for cid in inc.cluster_ids})
    monkeypatch.setattr(service, "tactics_of", {"cl-shaw-1": ["TA0043"], "cl-shaw-3": ["TA0004"]}.__getitem__)
    return api


def test_incident_list_and_detail_group_clusters_by_tactic(with_incident):
    headers = login(with_incident, "tier2")
    _triage(with_incident, "cl-shaw-3")

    [summary] = with_incident.get("/api/v1/incidents", headers=headers).json()
    detail = with_incident.get("/api/v1/incidents/inc-shaw-1", headers=headers).json()

    assert (summary["signal_count"], summary["attached_count"], summary["triaged"]) == (2, 1, 1)
    assert [(s["tactic"], [c["cluster_id"] for c in s["clusters"]]) for s in detail["steps"]] == [
        ("TA0043", ["cl-shaw-1"]), ("TA0004", ["cl-shaw-3"])]  # fmt: skip
    assert detail["steps"][1]["clusters"][0]["latest"]["label"] == "TP"  # trạng thái triage của từng cụm
    assert [c["cluster_id"] for c in detail["attached"]] == ["cl-shaw-2"]


def test_unknown_incident_is_404(api):  # noqa: F811
    assert api.get("/api/v1/incidents/inc-shaw-99", headers=login(api, "tier1")).status_code == 404


# ----------------------------------------------------------------- audit (quyền; nội dung kiểm ở tests/test_db)
class FakeAudit:
    def list(self, *, entity_type, limit, offset):
        return 1, [{"id": 1, "ts": "2026-11-20T00:00:00Z", "actor": "tier2@alertsense.local", "actor_role": "tier2",
                    "action": "INSERT", "entity_type": "feedback", "entity_id": "1", "request_id": None,
                    "before": None, "after": {"action": "accept"}}]  # fmt: skip


@pytest.mark.parametrize("role,code", [("tier1", 403), ("tier2", 200), ("admin", 403)])
def test_audit_is_tier2_only(api, role, code):  # noqa: F811
    app.dependency_overrides[get_audit_repository] = FakeAudit
    assert api.get("/api/v1/audit", headers=login(api, role)).status_code == code
