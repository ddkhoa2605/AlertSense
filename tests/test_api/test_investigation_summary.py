"""API Investigation Summary (D13, Việc 1) và raw alert một doc_id (Việc 2), trên stack thật của test_triage."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from src.agents.triage.contracts import validate
from src.api.auth.rbac import ROLE_PERMISSIONS, Permission, Role
from tests.test_api.conftest import login
from tests.test_api.test_triage import XSS, _triage, api, repo, service  # noqa: F401  (fixture dùng chung)

PAYLOAD_FILES = sorted(Path("security/payloads").glob("*.jsonl"))
PAYLOADS = [json.loads(line)["payload"] for p in PAYLOAD_FILES for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


def _summary(api, cluster_id: str, role: str = "tier1", **params):  # noqa: F811
    return api.get(f"/api/v1/clusters/{cluster_id}/investigation-summary", params=params, headers=login(api, role))


def _raw(api, cluster_id: str, doc_id: str, role: str = "tier1"):  # noqa: F811
    return api.get(f"/api/v1/clusters/{cluster_id}/alerts/{doc_id}", headers=login(api, role))


def _outside_evidence(repo, cluster_id: str) -> list[str]:  # noqa: F811
    """doc_id do evidence của run mới nhất truy hồi, không thuộc cụm."""
    record = [r for r in repo.records if r.cluster["cluster_id"] == cluster_id][-1]
    return sorted({e["source"]["doc_id"] for e in record.ledger
                   if e.get("source") and e["source"]["index"].startswith("alerts-")} - set(record.cluster["doc_ids"]))  # fmt: skip


@pytest.fixture
def poisoned(service):  # noqa: F811
    """Đặt payload injection (security/payloads) vào các trường untrusted của mọi alert shaw trước khi triage."""
    assert PAYLOADS, "thiếu security/payloads/*.jsonl"
    for i, alert in enumerate(service.store.scenario_alerts("shaw")):
        alert["full_log"] = PAYLOADS[i % len(PAYLOADS)]  # type: ignore[index]
        alert["command_line"] = PAYLOADS[(i + 1) % len(PAYLOADS)]  # type: ignore[index]
    return service


# ----------------------------------------------------------------- quyền
def test_permission_matrix_is_by_permission_not_role_name():
    assert Permission.QUEUE_READ not in ROLE_PERMISSIONS[Role.ADMIN]
    assert Permission.QUEUE_READ in ROLE_PERMISSIONS[Role.TIER1]


@pytest.mark.parametrize("role,code", [("tier1", 200), ("tier2", 200), ("admin", 403)])
def test_summary_and_raw_alert_need_queue_read(api, role, code):  # noqa: F811
    _triage(api, "cl-shaw-1")
    assert _summary(api, "cl-shaw-1", role).status_code == code
    assert _raw(api, "cl-shaw-1", "w1", role).status_code == code


def test_no_token_is_rejected(api):  # noqa: F811
    assert api.get("/api/v1/clusters/cl-shaw-1/investigation-summary").status_code in (401, 403)
    assert api.get("/api/v1/clusters/cl-shaw-1/alerts/w1").status_code in (401, 403)


# ----------------------------------------------------------------- Việc 1: summary
@pytest.mark.parametrize("cluster_id", ["cl-shaw-1", "cl-shaw-2", "cl-shaw-3", "cl-shaw-4"])
def test_summary_matches_contract_and_latest_run(api, repo, cluster_id):  # noqa: F811
    body = _triage(api, cluster_id)

    response = _summary(api, cluster_id)

    assert response.status_code == 200, response.text
    summary = response.json()
    assert validate(summary, "investigation_summary") == []
    assert (summary["cluster_id"], summary["run_id"]) == (cluster_id, body["run_id"])
    assert summary["snapshot_at"] == repo.latest_for(cluster_id)["created_at"]
    assert summary["verdict_snapshot"]["label"] == body["verdict"]["label"]  # bản sao, không đổi verdict


def test_summary_body_is_deterministic_and_generated_at_is_a_header(api):  # noqa: F811
    _triage(api, "cl-shaw-1")

    first, second = _summary(api, "cl-shaw-1"), _summary(api, "cl-shaw-1")

    assert first.content == second.content
    assert first.headers["X-Generated-At"].endswith("Z") and second.headers["X-Generated-At"]
    assert "generated_at" not in first.json()
    md1, md2 = _summary(api, "cl-shaw-1", format="md"), _summary(api, "cl-shaw-1", format="md")
    assert md1.content == md2.content and md1.headers["X-Generated-At"]


def test_summary_follows_the_latest_run(api):  # noqa: F811
    _triage(api, "cl-shaw-2")
    second = _triage(api, "cl-shaw-2")

    assert _summary(api, "cl-shaw-2").json()["run_id"] == second["run_id"]


def test_markdown_has_no_raw_log_nor_injection_payload(api, poisoned):  # noqa: F811
    _triage(api, "cl-shaw-1")

    response = _summary(api, "cl-shaw-1", format="md")

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/markdown; charset=utf-8"
    text = response.text
    assert text.startswith("# Investigation Summary: cl-shaw-1")
    assert "full_log" not in text and XSS not in text and "<script>" not in text
    assert not [p for p in PAYLOADS if p in text]
    as_json = _summary(api, "cl-shaw-1").text
    assert not [p for p in PAYLOADS if p in as_json] and XSS not in as_json


def test_unknown_or_untriaged_cluster_is_404(api):  # noqa: F811
    assert _summary(api, "cl-shaw-999").status_code == 404
    assert _summary(api, "not-a-cluster").status_code == 404
    assert _summary(api, "cl-shaw-1").status_code == 404  # chưa triage: không có NOT_TRIAGED


def test_missing_ledger_still_returns_summary_marked_incomplete(api, repo, monkeypatch):  # noqa: F811
    _triage(api, "cl-shaw-1")
    monkeypatch.setattr(repo, "get_ledger", lambda run_id: None)

    response = _summary(api, "cl-shaw-1")

    assert response.status_code == 200, response.text
    summary = response.json()
    assert validate(summary, "investigation_summary") == []
    assert "SNAPSHOT_INCOMPLETE" in summary["warnings"]


def test_contract_violation_is_500_without_partial_body(api, repo, monkeypatch, caplog):  # noqa: F811
    from src.agents.triage.summary import SummaryContractError

    body = _triage(api, "cl-shaw-1")

    def broken(**_):
        raise SummaryContractError("cụ thể nội bộ")

    monkeypatch.setattr("src.api.triage.summary.build_summary", broken)
    response = _summary(api, "cl-shaw-1")

    assert response.status_code == 500
    assert "cụ thể nội bộ" not in response.text and "cluster_id" not in response.json()
    assert body["run_id"] in caplog.text and "cl-shaw-1" in caplog.text


def test_mixed_run_ledger_is_500(api, repo, monkeypatch):  # noqa: F811
    first = _triage(api, "cl-shaw-1")
    _triage(api, "cl-shaw-1")
    monkeypatch.setattr(repo, "get_ledger", lambda run_id: [dict(e) for e in repo.records[0].ledger])  # ledger run cũ

    assert first["run_id"] != repo.latest_for("cl-shaw-1")["verdict"]["run_id"]
    assert _summary(api, "cl-shaw-1").status_code == 500


def test_summary_does_not_store_anything(api, repo):  # noqa: F811
    _triage(api, "cl-shaw-3")
    before = (list(repo.records), dict(repo.queue_status), list(repo.decisions))

    _summary(api, "cl-shaw-3")
    _summary(api, "cl-shaw-3", format="md")

    assert (list(repo.records), dict(repo.queue_status), list(repo.decisions)) == before


def test_bad_format_is_422(api):  # noqa: F811
    _triage(api, "cl-shaw-1")
    assert _summary(api, "cl-shaw-1", format="html").status_code == 422


# ----------------------------------------------------------------- Việc 2: raw alert
def test_raw_alert_in_cluster_keeps_untrusted_flags_and_value_verbatim(api):  # noqa: F811
    response = _raw(api, "cl-shaw-1", "w0")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    alert = response.json()["alert"]
    assert alert["doc_id"] == "w0" and alert["user_agent"] == XSS  # dữ liệu, không escape / reveal
    assert "user_agent" in alert["untrusted_fields"] and "pseudonymized" not in alert
    # cùng đường giả danh với /clusters/{id}/alerts
    listed = api.get("/api/v1/clusters/cl-shaw-1/alerts", params={"limit": 100}, headers=login(api, "tier1")).json()
    assert alert == next(a for a in listed["items"] if a["doc_id"] == "w0")


def test_raw_alert_of_evidence_in_latest_run_is_allowed(api, repo):  # noqa: F811
    _triage(api, "cl-shaw-1")
    outside = _outside_evidence(repo, "cl-shaw-1")
    assert outside, "fixture: run phải truy hồi ít nhất một alert ngoài cụm"

    response = _raw(api, "cl-shaw-1", outside[0])

    assert response.status_code == 200 and response.json()["alert"]["doc_id"] == outside[0]
    assert response.json()["alert"]["untrusted_fields"]


def test_raw_alert_outside_cluster_and_ledger_is_404(api, repo):  # noqa: F811
    _triage(api, "cl-shaw-1")
    evidence = set(_outside_evidence(repo, "cl-shaw-1"))
    other = next(d for d in ("sd1", "dns1", "b0", "b1", "pam1", "hostscan") if d not in evidence)

    assert _raw(api, "cl-shaw-1", other).status_code == 404  # có trong dữ liệu nhưng ngoài phạm vi
    assert _raw(api, "cl-shaw-1", "no-such-doc").status_code == 404
    assert _raw(api, "cl-shaw-999", "w0").status_code == 404
    assert _raw(api, "cl-shaw-2", "w0").status_code == 404  # alert của cụm khác


def test_raw_alert_from_an_older_run_is_404(api, repo):  # noqa: F811
    _triage(api, "cl-shaw-1")
    _triage(api, "cl-shaw-1")
    outside = _outside_evidence(repo, "cl-shaw-1")
    assert outside
    latest = repo.records[-1]  # run mới nhất không còn truy hồi doc này; run cũ vẫn có
    repo.records[-1] = dataclasses.replace(
        latest, ledger=[e for e in latest.ledger if (e.get("source") or {}).get("doc_id") != outside[0]])

    assert _raw(api, "cl-shaw-1", outside[0]).status_code == 404


def test_raw_alert_from_another_split_index_is_404(api, repo):  # noqa: F811
    _triage(api, "cl-shaw-1")
    outside = _outside_evidence(repo, "cl-shaw-1")
    assert outside
    latest = repo.records[-1]
    moved = [{**e, "source": {**e["source"], "index": "alerts-validation-santos"}}
             if (e.get("source") or {}).get("doc_id") == outside[0] else e for e in latest.ledger]  # fmt: skip
    repo.records[-1] = dataclasses.replace(latest, ledger=moved)

    assert _raw(api, "cl-shaw-1", outside[0]).status_code == 404


def test_raw_alert_whose_stored_split_differs_is_404(api, service):  # noqa: F811
    alert = next(a for a in service.store.scenario_alerts("shaw") if a["doc_id"] == "w1")
    alert["split"] = "validation"  # type: ignore[index]

    assert _raw(api, "cl-shaw-1", "w1").status_code == 404


# ----------------------------------------------------------------- policy đúng phiên bản verdict
def test_policy_at_finds_running_file_and_history_versions(service):  # noqa: F811
    import yaml

    from src.api.policy.repository import InMemoryPolicyRepository
    from src.api.policy.service import policy_at

    current = service.env.policies["web_scan"]
    old = {**current, "version": current["version"] - 1}
    history = InMemoryPolicyRepository()
    history.rows = [{"family": "web_scan", "version": old["version"], "content_yaml": yaml.safe_dump(dict(old)),
                     "sha256": "x", "status": "retired"}]  # fmt: skip

    assert policy_at(service, history, "web_scan", current["version"]) is current
    assert policy_at(service, history, "web_scan", old["version"]) == old
    assert policy_at(service, history, "web_scan", 999) is None


def test_out_of_family_summary_uses_no_policy_and_generic_playbook(api):  # noqa: F811
    _triage(api, "cl-shaw-4")

    summary = _summary(api, "cl-shaw-4").json()

    prov = summary["provenance"]
    assert (prov["policy_id"], prov["policy_version_used"], prov["playbook_id"]) == (None, None, "generic")
    assert "POLICY_VERSION_MISMATCH" not in summary["warnings"]


def test_family_summary_uses_the_family_playbook(api):  # noqa: F811
    _triage(api, "cl-shaw-1")

    assert _summary(api, "cl-shaw-1").json()["provenance"]["playbook_id"] == "web_scan"


def test_what_happened_carries_rule_level_and_description(api):  # noqa: F811
    _triage(api, "cl-shaw-3")  # rule 5402, alert giả có rule.level = 5, description = "x"

    assert any("mức 5" in w["text"] for w in _summary(api, "cl-shaw-3").json()["what_happened"])


def test_etag_is_inputs_hash_and_if_none_match_gives_304(api):  # noqa: F811
    _triage(api, "cl-shaw-1")
    first = _summary(api, "cl-shaw-1")
    etag = first.headers["ETag"]

    assert etag == f'"{first.json()["inputs_hash"]}"'
    again = api.get("/api/v1/clusters/cl-shaw-1/investigation-summary",
                    headers={**login(api, "tier1"), "If-None-Match": etag})  # fmt: skip
    assert again.status_code == 304 and again.content == b"" and again.headers["ETag"] == etag
    md = _summary(api, "cl-shaw-1", format="md")
    assert md.headers["ETag"] == f'"{first.json()["inputs_hash"]}-md"'


def test_etag_changes_with_a_new_run(api):  # noqa: F811
    _triage(api, "cl-shaw-2")
    old = _summary(api, "cl-shaw-2").headers["ETag"]
    _triage(api, "cl-shaw-2")

    response = api.get("/api/v1/clusters/cl-shaw-2/investigation-summary", headers={**login(api, "tier1"), "If-None-Match": old})

    assert response.status_code == 200 and response.headers["ETag"] != old
