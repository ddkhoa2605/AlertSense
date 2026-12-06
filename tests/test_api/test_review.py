"""API quyết định của analyst (C2.2) trên stack triage thật với kho trong bộ nhớ."""

from __future__ import annotations

from typing import Any

from tests.test_api.conftest import login
from tests.test_api.test_triage import _triage, api, repo, service  # noqa: F401  (fixture dùng chung)


def _decide(client, cluster_id: str, run_id: str, role: str = "tier1", **body) -> Any:
    return client.post(f"/api/v1/clusters/{cluster_id}/decision", json={"run_id": run_id, **body},
                       headers=login(client, role))  # fmt: skip


def _queue(client, role: str = "tier1", **params) -> dict[str, dict]:
    page = client.get("/api/v1/clusters", params=params, headers=login(client, role)).json()
    return {c["cluster_id"]: c for c in page["items"]}


def test_one_click_close_on_benign_suggestion(api, repo):  # noqa: F811
    run_id = _triage(api, "cl-shaw-2")["run_id"]  # BTP → tier1 / close_suggestion

    response = _decide(api, "cl-shaw-2", run_id, action="accept")

    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["queue_status"], body["queue"]) == ("closed", "tier1")
    assert (body["decision"]["action"], body["decision"]["label"], body["decision"]["run_id"]) == ("accept", "BTP",
                                                                                                    run_id)  # fmt: skip
    detail = api.get("/api/v1/clusters/cl-shaw-2", headers=login(api, "tier1")).json()
    assert detail["queue_status"] == "closed" and detail["decision"]["label"] == "BTP"


def test_override_requires_reason_and_is_stored_as_feedback(api):  # noqa: F811
    run_id = _triage(api, "cl-shaw-1")["run_id"]  # TP-HIGH → tier1 / default

    assert _decide(api, "cl-shaw-1", run_id, action="override", label="BTP").status_code == 422
    response = _decide(api, "cl-shaw-1", run_id, action="override", label="BTP", reason="máy quét Greenbone nội bộ")

    assert response.status_code == 200
    assert (response.json()["decision"]["label"], response.json()["decision"]["reason"]) == (
        "BTP", "máy quét Greenbone nội bộ")  # fmt: skip


def test_escalate_moves_cluster_to_tier2_queue_then_tier2_decides(api):  # noqa: F811
    run_id = _triage(api, "cl-shaw-1")["run_id"]

    escalated = _decide(api, "cl-shaw-1", run_id, action="escalate", reason="cần xem chuỗi tấn công")
    assert escalated.status_code == 200 and escalated.json()["queue"] == "tier2"

    assert "cl-shaw-1" in _queue(api, route="tier2") and "cl-shaw-1" not in _queue(api, route="tier1")
    assert _decide(api, "cl-shaw-1", run_id, action="accept").status_code == 403  # Tier-1 hết quyền
    assert _decide(api, "cl-shaw-1", run_id, "tier2", action="accept").json()["queue_status"] == "closed"


def test_tier1_cannot_decide_on_tier2_cluster(api):  # noqa: F811
    run_id = _triage(api, "cl-shaw-3")["run_id"]  # TP-CRITICAL → tier2

    response = _decide(api, "cl-shaw-3", run_id, action="accept")

    assert response.status_code == 403 and "Tier-2" in response.json()["detail"]


def test_second_decision_and_stale_run_are_conflicts(api):  # noqa: F811
    first = _triage(api, "cl-shaw-2")["run_id"]
    second = _triage(api, "cl-shaw-2")["run_id"]

    assert _decide(api, "cl-shaw-2", first, action="accept").status_code == 409  # đang xem run cũ
    assert _decide(api, "cl-shaw-2", second, action="accept").status_code == 200
    assert _decide(api, "cl-shaw-2", second, action="accept").status_code == 409  # đã có quyết định


def test_not_triaged_unknown_and_admin(api):  # noqa: F811
    assert _decide(api, "cl-shaw-2", "run-20261119-dev-D-01", action="accept").status_code == 409
    assert _decide(api, "cl-shaw-999", "run-20261119-dev-D-01", action="accept").status_code == 404
    assert _decide(api, "cl-shaw-2", "run-20261119-dev-D-01", "admin", action="accept").status_code == 403


def test_queue_status_filter(api):  # noqa: F811
    run_id = _triage(api, "cl-shaw-2")["run_id"]
    _triage(api, "cl-shaw-1")
    _decide(api, "cl-shaw-2", run_id, action="accept")

    closed, open_ = _queue(api, status="closed"), _queue(api, status="open", triaged=True)

    assert list(closed) == ["cl-shaw-2"] and "cl-shaw-1" in open_ and "cl-shaw-2" not in open_
    assert _queue(api)["cl-shaw-4"]["queue_status"] == "new"  # chưa triage


def test_override_rate_by_family_and_rule_for_tier2_only(api):  # noqa: F811
    benign = _triage(api, "cl-shaw-2")["run_id"]  # 31101 BTP
    tp = _triage(api, "cl-shaw-1")["run_id"]  # 31101 TP-HIGH
    _decide(api, "cl-shaw-2", benign, action="accept")
    _decide(api, "cl-shaw-1", tp, action="override", label="BTP", reason="máy quét nội bộ")

    assert api.get("/api/v1/feedback/stats", headers=login(api, "tier1")).status_code == 403
    stats = api.get("/api/v1/feedback/stats", headers=login(api, "tier2")).json()

    assert stats == [{"family": "web_scan", "rule_id": "31101", "accept": 1, "override": 1, "escalate": 0,
                      "override_rate": 0.5}]  # fmt: skip
