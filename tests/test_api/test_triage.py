"""API hàng đợi + triage (demo MVP): stack thật (NormalizedStore, tool, pipeline, policy, Verifier, routing) trên dữ
liệu tự dựng, để CI không cần data/normalized."""

from __future__ import annotations

import dataclasses
import gzip
import json
import re
from datetime import datetime
from typing import Any

import pytest
from cryptography.fernet import Fernet

from src.agents.triage.contracts import validate
from src.agents.triage.environment import build_environment
from src.agents.triage.guard.mapping_store import EncryptedMappingStore
from src.api.policy.deps import get_policy_repository
from src.api.policy.repository import InMemoryPolicyRepository
from src.api.triage.deps import get_triage_repository, get_triage_service
from src.api.triage.repository import InMemoryTriageRepository
from src.api.triage.service import TriageService, api_run_id
from src.context import SimulatedCMDB
from src.main import app
from src.tools.store import NormalizedStore
from tests.test_api.conftest import login
from tests.test_tools.fakes import make_alert

SRC, OTHER_SRC = "NET_EXT.122", "NET_EXT.7"
XSS = "WPScan v3.8.20 <script>alert(1)</script>"  # chuỗi do kẻ tấn công kiểm soát


def _cluster(cid: str, rule: str, host: str, src: str | None, alerts: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": "1", "cluster_id": cid, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": rule, "host": host, "src_ip": src}, "first_ts": alerts[0]["@timestamp"],
        "last_ts": alerts[-1]["@timestamp"], "alert_count": len(alerts), "doc_ids": [a["doc_id"] for a in alerts],
        "representative_doc_id": alerts[0]["doc_id"], "suricata_signatures": [], "suppression": None, "reopen": False,
    }  # fmt: skip


@pytest.fixture
def service(tmp_path) -> TriageService:
    mapping = EncryptedMappingStore(tmp_path / "mapping.enc", Fernet.generate_key())
    user = mapping.pseudonymize("USER", "jhall")
    wpscan = [
        make_alert(f"w{i}", f"2022-01-24T02:1{i}:00.000000Z", "31101", url=f"/p{i}",
                   user_agent=XSS if i == 0 else "-")
        for i in range(6)
    ]  # fmt: skip
    benign = [
        make_alert(f"b{i}", f"2022-01-24T02:2{i}:00.000000Z", "31101", src_ip=OTHER_SRC, url="/remote.php/dav/files/USER_A/Photo.jpg?x=32&y=32&preview=1",  # 4.4c: 404 ảnh thu nhỏ Nextcloud
                   user_agent="Mozilla/5.0")
        for i in range(2)
    ]  # fmt: skip
    noise = [
        make_alert("scan31151", "2022-01-24T03:00:00.000000Z", "31151", user_agent="WPScan v3.8.20"),
        make_alert("pam1", "2022-01-24T02:25:00.000000Z", "5503", src_ip=OTHER_SRC,
                   rule={"id": "5503", "level": 5, "groups": ["authentication_failed"], "mitre": [], "description": "x"}),
        make_alert("hostscan", "2022-01-24T03:00:00.000000Z", "31101", host="HOST_005", src_ip="NET_EXT.9"),
    ]
    sudo = [
        make_alert("sd1", "2022-01-24T03:30:00.000000Z", "5402", host="HOST_005", src_ip=None, user=user,
                   process="sudo")
    ]  # fmt: skip
    dns = [make_alert("dns1", "2022-01-24T04:00:00.000000Z", "2501", src_ip=OTHER_SRC)]
    alerts = wpscan + benign + noise + sudo + dns
    for a in alerts:
        a["pseudonymized"] = True
    clusters = [
        _cluster("cl-shaw-1", "31101", "HOST_004", SRC, wpscan),
        _cluster("cl-shaw-2", "31101", "HOST_004", OTHER_SRC, benign),
        _cluster("cl-shaw-3", "5402", "HOST_005", None, sudo),
        _cluster("cl-shaw-4", "2501", "HOST_004", OTHER_SRC, dns),  # ngoài family
    ]
    norm = tmp_path / "norm"
    norm.mkdir()
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    clusters_path = tmp_path / "clusters.jsonl"
    clusters_path.write_text("".join(json.dumps(c) + "\n" for c in clusters), encoding="utf-8")
    store = NormalizedStore(norm, clusters_path)
    env = build_environment(store, cmdb=SimulatedCMDB(mapping), norm_dir=norm)
    return TriageService(env, store)


@pytest.fixture
def repo() -> InMemoryTriageRepository:
    return InMemoryTriageRepository()


@pytest.fixture
def api(ctx, service, repo):
    client, *_ = ctx
    app.dependency_overrides[get_triage_service] = lambda: service
    app.dependency_overrides[get_triage_repository] = lambda: repo
    policies = InMemoryPolicyRepository(repo)
    app.dependency_overrides[get_policy_repository] = lambda: policies
    return client


def _triage(api, cluster_id: str, role: str = "tier2", **params) -> dict[str, Any]:
    response = api.post(f"/api/v1/triage/{cluster_id}", params=params, headers=login(api, role))
    assert response.status_code == 200, response.text
    body = response.json()
    assert validate(body["verdict"], "verdict") == []
    assert validate(body["routing"], "routing_decision") == []
    assert body["routing"]["run_id"] == body["run_id"] == body["verdict"]["run_id"]
    return body


# ----------------------------------------------------------------- triage + routing
def test_benign_family_cluster_gets_close_suggestion_on_tier1(api):
    body = _triage(api, "cl-shaw-2")

    assert (body["verdict"]["label"], body["verdict"]["close_suggestion_allowed"]) == ("BTP", True)
    assert (body["routing"]["route"], body["routing"]["rule_applied"]) == ("tier1", "close_suggestion")


def test_privilege_escalation_critical_goes_to_tier2(api):
    body = _triage(api, "cl-shaw-3")

    assert (body["verdict"]["label"], body["verdict"]["priority"]) == ("TP", "CRITICAL")
    assert (body["routing"]["route"], body["routing"]["rule_applied"]) == ("tier2", "high_severity")


def test_web_scan_tp_high_stays_on_tier1_without_close(api):
    """HIGH = tấn công chủ động chưa thành công (docs/label_definitions.md): Tier-1 xác nhận, escalate được;
    quy tắc 2 chỉ nâng CRITICAL (docs/routing.md Q2). Không bao giờ gợi ý đóng một TP."""
    body = _triage(api, "cl-shaw-1")

    assert (body["verdict"]["label"], body["verdict"]["priority"]) == ("TP", "HIGH")
    assert (body["routing"]["route"], body["routing"]["rule_applied"]) == ("tier1", "default")


def test_run_and_ledger_are_readable_after_triage(api):
    body = _triage(api, "cl-shaw-1", config="C")
    headers = login(api, "tier1")

    run = api.get(f"/api/v1/runs/{body['run_id']}", headers=headers).json()
    ledger = api.get(f"/api/v1/runs/{body['run_id']}/ledger", headers=headers).json()

    assert run["run"]["config"] == "C" and run["verdicts"] == [body["verdict"]] and run["routing"] == [body["routing"]]
    assert validate(run["run"], "run") == []
    assert ledger and all(validate(e, "evidence") == [] for e in ledger)
    cited = set(body["verdict"]["evidence_refs"])
    assert cited <= {e["evidence_id"] for e in ledger}


def test_queue_shows_family_and_latest_routing(api):
    _triage(api, "cl-shaw-2")
    headers = login(api, "tier1")

    page = api.get("/api/v1/clusters", headers=headers).json()
    by_id = {c["cluster_id"]: c for c in page["items"]}

    assert page["total"] == 4
    assert by_id["cl-shaw-4"]["family"] is None and by_id["cl-shaw-1"]["family"] == "web_scan"
    assert by_id["cl-shaw-2"]["latest"]["close_suggestion"] is True and by_id["cl-shaw-1"]["latest"] is None

    in_family = api.get("/api/v1/clusters", params={"in_family": True, "triaged": False}, headers=headers).json()
    assert {c["cluster_id"] for c in in_family["items"]} == {"cl-shaw-1", "cl-shaw-3"}
    tier1 = api.get("/api/v1/clusters", params={"route": "tier1"}, headers=headers).json()
    assert [c["cluster_id"] for c in tier1["items"]] == ["cl-shaw-2"]
    paged = api.get("/api/v1/clusters", params={"limit": 1, "offset": 1}, headers=headers).json()
    assert paged["total"] == 4 and len(paged["items"]) == 1


def test_cluster_detail_includes_latest_verdict_and_routing(api):
    body = _triage(api, "cl-shaw-3")

    detail = api.get("/api/v1/clusters/cl-shaw-3", headers=login(api, "tier1")).json()

    assert detail["verdict"] == body["verdict"] and detail["routing"] == body["routing"]
    assert detail["cluster"]["doc_ids"] == ["sd1"]


def test_latest_entry_carries_verdict_created_at(api, repo):
    """D13 (Việc 0): `snapshot_at` của Investigation Summary = giờ lưu verdict, nên latest / latest_for trả `created_at`.
    Bản Postgres (`verdicts.created_at`) kiểm ở tests/test_db."""
    _triage(api, "cl-shaw-2")
    _triage(api, "cl-shaw-2")

    entry = repo.latest_for("cl-shaw-2")
    created = datetime.fromisoformat(entry["created_at"])

    assert entry["created_at"].endswith("Z") and created.tzinfo is not None
    assert entry["verdict_id"] == 1 and created == repo.saved_at[1]  # lần triage mới nhất, không phải lần đầu
    assert repo.latest()["cl-shaw-2"]["created_at"] == entry["created_at"]


def test_triage_is_saved_with_the_caller_as_actor(api, repo):
    """Audit (C2.1): lưu kèm người bấm triage và X-Request-ID; bản Postgres kiểm ở tests/test_db."""
    response = api.post("/api/v1/triage/cl-shaw-2", headers={**login(api, "tier1"), "X-Request-ID": "req-7"})

    assert response.status_code == 200
    assert [(a.role, a.request_id) for a in repo.actors] == [("tier1", "req-7")]
    assert repo.records[0].run["run_id"] == response.json()["run_id"]


def test_two_triages_of_one_cluster_get_distinct_run_ids(api, repo):
    first, second = _triage(api, "cl-shaw-2"), _triage(api, "cl-shaw-2")

    assert first["run_id"] != second["run_id"]
    assert len(repo.records) == 2


def test_api_run_id_matches_contract():
    run_id = api_run_id("dev", "D", "cl-russellmitchell-1329")
    long_id = api_run_id("dev", "D", "cl-" + "x" * 80 + "-1")

    for value in (run_id, long_id):
        assert re.fullmatch(r"run-[A-Za-z0-9_-]{4,64}", value), value  # contracts/run.json#/$defs/run_id
    assert "cl-russellmitchell-1329" in run_id and re.search(r"-[0-9a-f]{4}$", run_id)
    assert "cl-" not in long_id  # quá dài thì bỏ cluster_id, vẫn giữ hậu tố ngẫu nhiên


# ----------------------------------------------------------------- lỗi
def test_out_of_family_cluster_without_template_goes_to_tier2_as_needs_evidence(api):
    """6.5: cụm ngoài family không còn bị chặn 422. Không có template đã duyệt thì NEEDS_EVIDENCE, không gợi ý đóng."""
    body = _triage(api, "cl-shaw-4")
    verdict = body["verdict"]

    assert (verdict["path"], verdict["label"], verdict["family"]) == ("out_of_family", "NEEDS_EVIDENCE", None)
    assert verdict["close_suggestion_allowed"] is False and verdict["confidence"] is not None
    assert (body["routing"]["route"], body["routing"]["rule_applied"]) == ("tier2", "needs_evidence")
    detail = api.get("/api/v1/clusters/cl-shaw-4", headers=login(api, "tier1")).json()
    assert detail["family"] is None and detail["latest"]["label"] == "NEEDS_EVIDENCE"


def test_queue_latest_carries_ne_reason_for_needs_evidence_only(api):
    """D13 Việc 3: hàng đợi hiện lý do NEEDS_EVIDENCE + attention mà không phải tải verdict từng cụm. Chỉ chép, không tính lại."""
    ne = _triage(api, "cl-shaw-4")["verdict"]["ne_reason"]
    _triage(api, "cl-shaw-2")  # BTP: không có ne_reason

    items = {c["cluster_id"]: c for c in api.get("/api/v1/clusters", headers=login(api, "tier1")).json()["items"]}

    assert ne is not None
    assert items["cl-shaw-4"]["latest"]["ne_reason"] == {
        "code": ne["code"], "attention": ne.get("attention"), "retriage_after": ne.get("retriage_after"),
        "slots": ne["slots"],
    }
    assert items["cl-shaw-2"]["latest"]["ne_reason"] is None


def test_clusters_filter_by_suppression(api, service):
    headers = login(api, "tier1")
    service.store.cluster("cl-shaw-4")["suppression"] = "AUTO_BENIGN_CANDIDATE"

    only = api.get("/api/v1/clusters", params={"suppressed": True}, headers=headers).json()
    rest = api.get("/api/v1/clusters", params={"suppressed": False, "in_family": False}, headers=headers).json()

    assert [c["cluster_id"] for c in only["items"]] == ["cl-shaw-4"]
    assert only["items"][0]["suppression"] == "AUTO_BENIGN_CANDIDATE" and rest["total"] == 0


def test_template_endpoint_returns_only_approved_templates(api, service):
    headers = login(api, "tier1")
    # `generic` đã được duyệt ở 2b (27/11) nên endpoint trả nó; `mail-auth` vẫn là bản nháp nên không nạp, không trả.
    assert api.get("/api/v1/templates/generic", headers=headers).status_code == 200
    assert api.get("/api/v1/templates/mail-auth", headers=headers).status_code == 404

    question = {"id": "q1", "text": "Có alert khác cùng nguồn?", "required": True, "hypothesis": "malicious",
                "interpretation": {"FOUND": "nghi tấn công"}, "tool": "related_alerts",
                "query_template": "same_source_scan_alerts", "params": {"src_ip": "$cluster.key.src_ip"},
                "approved_by": "khoa"}  # fmt: skip
    service.env = dataclasses.replace(service.env, templates={"dns": {"template_id": "dns", "version": 2,
                                                                       "description": "DNS", "questions": [question]}})
    body = api.get("/api/v1/templates/dns", headers=headers).json()

    assert (body["template_id"], body["version"]) == ("dns", 2)
    assert body["questions"] == [{k: question[k] for k in ("id", "text", "required", "hypothesis", "interpretation",
                                                          "tool", "query_template")}]  # fmt: skip


@pytest.mark.parametrize("cluster_id", ["cl-shaw-404", "..%2F..%2Fetc", "CL-SHAW-1"])
def test_unknown_or_malformed_cluster_is_404(api, cluster_id):
    headers = login(api, "tier2")

    assert api.post(f"/api/v1/triage/{cluster_id}", headers=headers).status_code == 404
    assert api.get(f"/api/v1/clusters/{cluster_id}", headers=headers).status_code == 404


@pytest.mark.parametrize("run_id", ["run-nope-0000", "..%2F..%2Fetc", "run-..", "x"])
def test_unknown_or_malformed_run_is_404(api, run_id):
    headers = login(api, "tier1")

    assert api.get(f"/api/v1/runs/{run_id}", headers=headers).status_code == 404
    assert api.get(f"/api/v1/runs/{run_id}/ledger", headers=headers).status_code == 404


def test_bad_config_is_rejected(api):
    response = api.post("/api/v1/triage/cl-shaw-1", params={"config": "A"}, headers=login(api, "tier2"))

    assert response.status_code == 422


# ----------------------------------------------------------------- phân quyền
@pytest.mark.parametrize(
    "method,path,allowed",
    [
        ("GET", "/api/v1/clusters", {"tier1", "tier2"}),
        ("GET", "/api/v1/clusters/cl-shaw-1", {"tier1", "tier2"}),
        ("POST", "/api/v1/triage/cl-shaw-2", {"tier1", "tier2"}),
    ],
)
@pytest.mark.parametrize("role", ["tier1", "tier2", "admin"])
def test_triage_rbac(api, method, path, allowed, role):
    response = api.request(method, path, headers=login(api, role))

    assert (response.status_code == 200) == (role in allowed), response.text
    assert response.status_code in (200, 403)


@pytest.mark.parametrize(
    "method,path",
    [("GET", "/api/v1/clusters"), ("POST", "/api/v1/triage/cl-shaw-1"), ("GET", "/api/v1/runs/run-x-0000")],
)
def test_triage_endpoints_require_token(api, method, path):
    assert api.request(method, path).status_code == 401


# ----------------------------------------------------------------- sau review
def test_triage_response_includes_ledger_cited_by_verdict(api):
    body = _triage(api, "cl-shaw-2")

    assert body["ledger"] and all(validate(e, "evidence") == [] for e in body["ledger"])
    assert set(body["verdict"]["evidence_refs"]) <= {e["evidence_id"] for e in body["ledger"]}


def test_db_rejection_is_409(api, repo, monkeypatch):
    from src.api.triage.repository import TriageConflictError

    def reject(record, actor):
        raise TriageConflictError("DB từ chối kết quả triage: routing trái verdict")

    monkeypatch.setattr(repo, "save", reject)
    response = api.post("/api/v1/triage/cl-shaw-2", headers=login(api, "tier2"))

    assert response.status_code == 409 and "DB từ chối" in response.json()["detail"]


def test_data_error_is_409_without_orphan_run(api, service, repo, monkeypatch):
    from src.tools.store import StoreDataError

    def broken(_cluster_id):
        raise StoreDataError("doc_id lệch")

    monkeypatch.setattr(service.store, "alerts_in_cluster", broken)
    response = api.post("/api/v1/triage/cl-shaw-2", headers=login(api, "tier2"))

    assert response.status_code == 409
    assert repo.records == []


def test_ledger_returns_attacker_controlled_strings_verbatim_and_flagged(api):
    """API trả nguyên văn (JSON an toàn ở server) và gắn `untrusted`; UI phải hiển thị như văn bản thuần."""
    body = _triage(api, "cl-shaw-1")
    ledger = api.get(f"/api/v1/runs/{body['run_id']}/ledger", headers=login(api, "tier1")).json()

    hits = [e for e in ledger if XSS in json.dumps(e["value"], ensure_ascii=False)]
    assert hits and all(e["untrusted"] is True for e in hits)
    assert body["verdict"]["fact_slots"]["scanner_signature"]["value"] == "WPSCAN"


def test_policy_endpoint_returns_questions_and_entailment(api):
    headers = login(api, "tier1")

    policy = api.get("/api/v1/policies/web_scan", headers=headers).json()

    assert policy["family"] == "web_scan" and policy["entailment"] and policy["questions"]
    assert {"id", "text", "required", "slot"} <= set(policy["questions"][0])
    assert api.get("/api/v1/policies/mail_auth", headers=headers).status_code == 404
    assert api.get("/api/v1/policies/web_scan").status_code == 401


def test_policy_endpoint_returns_question_rule_scope(api):
    # UI chỉ hiện câu hỏi áp cho rule của cụm (applies_to_rule_ids; null = mọi rule của family).
    headers = login(api, "tier1")

    questions = api.get("/api/v1/policies/privilege_escalation", headers=headers).json()["questions"]

    assert all("applies_to_rule_ids" in q for q in questions)
    assert any(q["applies_to_rule_ids"] == ["5501", "5502"] for q in questions)  # policy v2: câu session_process áp cả 5502


def test_latest_carries_policy_version_and_flags_an_outdated_policy(api, service):
    _triage(api, "cl-shaw-2")
    _triage(api, "cl-shaw-4")

    def latest(cid: str) -> dict[str, Any]:
        page = api.get("/api/v1/clusters", headers=login(api, "tier1")).json()
        return next(c for c in page["items"] if c["cluster_id"] == cid)["latest"]

    running = service.env.policies["web_scan"]["version"]
    assert (latest("cl-shaw-2")["policy_version"], latest("cl-shaw-2")["policy_outdated"]) == (running, False)
    assert (latest("cl-shaw-4")["policy_version"], latest("cl-shaw-4")["policy_outdated"]) == (None, False)

    service.env.policies["web_scan"] = {**service.env.policies["web_scan"], "version": running + 1}
    assert latest("cl-shaw-2")["policy_outdated"] is True
    assert latest("cl-shaw-2")["close_suggestion"] is True  # route đã lưu không đổi; UI tự không mời đóng


def test_decision_history_is_newest_first_and_needs_queue_read(api):
    body = _triage(api, "cl-shaw-2")
    run_id = body["run_id"]
    escalated = api.post("/api/v1/clusters/cl-shaw-2/decision", json={"run_id": run_id, "action": "escalate", "reason": "nhiều máy"},
                         headers=login(api, "tier1"))  # fmt: skip
    assert escalated.status_code == 200, escalated.text
    accepted = api.post("/api/v1/clusters/cl-shaw-2/decision", json={"run_id": run_id, "action": "accept"}, headers=login(api, "tier2"))
    assert accepted.status_code == 200, accepted.text

    history = api.get("/api/v1/clusters/cl-shaw-2/decisions", headers=login(api, "tier1"))

    assert history.status_code == 200
    assert [d["action"] for d in history.json()] == ["accept", "escalate"]
    assert history.json()[1]["reason"] == "nhiều máy"
    assert api.get("/api/v1/clusters/cl-shaw-9/decisions", headers=login(api, "tier1")).status_code == 404
    assert api.get("/api/v1/clusters/cl-shaw-2/decisions", headers=login(api, "admin")).status_code == 403
