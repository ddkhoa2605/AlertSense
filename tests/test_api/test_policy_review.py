"""6.8: Lead duyệt gợi ý policy. Trọn vòng feedback → gợi ý → duyệt → triage bằng phiên bản mới, stack thật, kho bộ nhớ."""

from __future__ import annotations

import copy
import dataclasses
import itertools
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
import yaml

import src.api.triage.service as triage_service
from src.agents.triage.policy import load_policies
from src.agents.triage.policy_suggest import apply_suggestion, suggest
from src.api.auth.rbac import Actor, Role
from src.api.policy.deps import get_policy_repository
from src.api.policy.repository import InMemoryPolicyRepository, PolicyConflictError
from src.api.policy.service import approve, resolve, sync_policies
from src.api.triage.deps import get_triage_service
from src.api.triage.service import TriageService
from src.main import app
from tests.test_api.conftest import USERS, login
from tests.test_api.test_triage import _triage, api, repo, service  # noqa: F401  (fixture dùng chung)

REVIEW = "/api/v1/policies/review"
FILES = load_policies()
V = FILES["web_scan"]["version"]
CLOSE_ROW = next(i for i, r in enumerate(FILES["web_scan"]["entailment"], 1) if r.get("close_suggestion"))
LEAD = Actor(USERS["tier2"].id, Role.TIER2, "req-policy")


@pytest.fixture(autouse=True)
def unique_run_ids(monkeypatch):
    """run_id chỉ có 4 hex ngẫu nhiên mỗi giây: nhiều triage liền nhau thỉnh thoảng trùng (409) và làm test chập chờn."""
    numbers = itertools.count(1)
    monkeypatch.setattr(triage_service, "api_run_id", lambda split, config, _cid: f"run-test-{split}-{config}-{next(numbers):04d}")


@pytest.fixture
def policies(api, repo):  # noqa: F811
    store = InMemoryPolicyRepository(repo, {u.id: u.email for u in USERS.values()})
    app.dependency_overrides[get_policy_repository] = lambda: store
    return store


def _override(client, repo, cluster="cl-shaw-2", times=3, label="TP"):  # noqa: F811
    """`times` lần analyst sửa verdict. Mở lại cụm giữa các lần để không phải dựng nhiều cụm giống nhau."""
    for _ in range(times):
        body = _triage(client, cluster)
        json = {"run_id": body["run_id"], "action": "override", "label": label, "reason": "sai",
                **({"priority": "HIGH"} if label == "TP" else {})}  # fmt: skip
        response = client.post(f"/api/v1/clusters/{cluster}/decision", json=json, headers=login(client, "tier2"))
        assert response.status_code == 200, response.text
        repo.queue_status[cluster] = "new"


def _review(client, family="web_scan"):
    response = client.get(REVIEW, headers=login(client, "tier2"))
    assert response.status_code == 200, response.text
    return next(f for f in response.json() if f["family"] == family)


def _approve(client, suggestion, role="tier2", family="web_scan", **change):
    body = {"policy_version": suggestion["policy_version"], **change}
    return client.post(f"/api/v1/policies/{family}/suggestions/{suggestion['suggestion_id']}/approve", json=body,
                       headers=login(client, role))  # fmt: skip


def _policy(version, family="web_scan", **change):
    return {**copy.deepcopy(FILES[family]), "version": version, **change}


def _tightened(version):
    policy = _policy(version)
    policy["entailment"][CLOSE_ROW - 1]["close_suggestion"] = False
    return policy


def _store(policies, policy, *, family="web_scan", version=None, text=None):
    content = text if text is not None else yaml.safe_dump(policy, allow_unicode=True, sort_keys=False)
    with policies.locked(family, LEAD):
        policies.replace_approved(family, version or policy["version"], content, LEAD)


# ----------------------------------------------------------------- trọn vòng
def test_full_loop_feedback_to_tightened_verdict(api, repo, policies, service):  # noqa: F811
    file_env = service.env
    _override(api, repo)
    item = _review(api)
    [sg] = item["suggestions"]
    assert (item["version"], item["file_version"], item["source"], sg["row"]) == (V, V, "file", CLOSE_ROW)
    assert (sg["before"]["close_suggestion"], sg["after"]["close_suggestion"]) == (True, False)
    assert (sg["override_count"], sg["decisions"], len(sg["evidence_feedback_ids"])) == (3, 3, 3)

    response = _approve(api, sg)
    assert response.status_code == 200, response.text
    assert response.json() == {"family": "web_scan", "version": V + 1, "previous_version": V,
                               "suggestion_id": sg["suggestion_id"]}  # fmt: skip

    body = _triage(api, "cl-shaw-2")
    assert body["verdict"]["policy_version"] == V + 1 and body["verdict"]["close_suggestion_allowed"] is False
    assert body["routing"]["rule_applied"] != "close_suggestion"
    assert repo.records[-1].run["policy_versions"] == {"web_scan": V + 1}
    item = _review(api)
    assert (item["version"], item["source"], item["suggestions"]) == (V + 1, "db", [])
    [h] = item["history"]
    assert (h["version"], h["status"], h["source"], h["approved_by"]) == (
        V + 1, "approved", "suggested", "tier2@alertsense.local")  # fmt: skip
    served = api.get("/api/v1/policies/web_scan", headers=login(api, "tier1")).json()
    assert served["version"] == V + 1
    assert file_env.policies["web_scan"]["version"] == V  # thay env, không sửa tại chỗ


def test_tp_row_tightened_to_needs_evidence_still_gives_a_valid_verdict(api, repo, policies):  # noqa: F811
    _override(api, repo, "cl-shaw-1", label="BTP")
    [sg] = _review(api)["suggestions"]
    assert sg["before"]["verdict"] == "TP" and sg["after"]["verdict"] == "NEEDS_EVIDENCE"

    assert _approve(api, sg).status_code == 200
    body = _triage(api, "cl-shaw-1")  # _triage kiểm hợp đồng verdict và routing

    assert body["verdict"]["label"] == "NEEDS_EVIDENCE" and body["routing"]["route"] == "tier2"


def test_restart_still_runs_db_version_for_every_reader(api, repo, policies, service):  # noqa: F811
    _store(policies, _tightened(V + 1))
    restarted = TriageService(service.env, service.store)
    app.dependency_overrides[get_triage_service] = lambda: restarted

    assert api.get("/api/v1/policies/web_scan", headers=login(api, "tier1")).json()["version"] == V + 1
    assert _triage(api, "cl-shaw-2")["verdict"]["policy_version"] == V + 1


def test_unchanged_db_does_not_rebuild_env(policies, service):  # noqa: F811
    _store(policies, _tightened(V + 1))
    sync_policies(service, policies)
    env = service.env
    sync_policies(service, policies)
    assert service.env is env


# ----------------------------------------------------------------- quyền, xung đột
@pytest.mark.parametrize("role", ["tier1", "admin"])
def test_only_lead_reviews_and_approves(api, repo, policies, role):  # noqa: F811
    _override(api, repo)
    [sg] = _review(api)["suggestions"]

    assert api.get(REVIEW, headers=login(api, role)).status_code == 403
    assert _approve(api, sg, role).status_code == 403
    assert policies.rows == []


def test_endpoints_require_token(api, policies):  # noqa: F811
    assert api.get(REVIEW).status_code == 401
    url = "/api/v1/policies/web_scan/suggestions/sg-000000000000/approve"
    assert api.post(url, json={"policy_version": V}).status_code == 401


def test_second_approval_is_409(api, repo, policies):  # noqa: F811
    _override(api, repo)
    [sg] = _review(api)["suggestions"]

    assert _approve(api, sg).status_code == 200
    assert _approve(api, sg).status_code == 409
    assert _approve(api, sg, policy_version=V + 1).status_code == 409  # gợi ý cũ không còn ở bản mới
    assert [r["version"] for r in policies.rows] == [V + 1]


def test_client_cannot_invent_suggestion_family_or_version(api, repo, policies):  # noqa: F811
    _override(api, repo, times=2)  # chưa đủ ngưỡng
    fake = {"suggestion_id": "sg-000000000000", "policy_version": V}

    assert _approve(api, fake).status_code == 409
    assert _approve(api, fake, family="mail_auth").status_code == 404
    assert _approve(api, fake, policy_version=V + 5).status_code == 409
    assert _approve(api, fake, policy_version=0).status_code == 422
    assert policies.rows == []


def test_suggestion_vanishes_when_later_feedback_agrees_with_the_agent(api, repo, policies):  # noqa: F811
    _override(api, repo)
    [sg] = _review(api)["suggestions"]
    repo.decisions += [{**repo.decisions[-1], "action": "accept", "label": "BTP"} for _ in range(4)]

    assert _approve(api, sg).status_code == 409  # sinh lại từ feedback, không tin gợi ý client đang cầm


def test_two_leads_at_once_create_one_version(api, repo, policies, service):  # noqa: F811
    _override(api, repo)
    [sg] = _review(api)["suggestions"]
    barrier = threading.Barrier(2)

    def click(_):
        barrier.wait()
        try:
            return approve(service, policies, "web_scan", sg["suggestion_id"], V, LEAD)["version"]
        except PolicyConflictError:
            return "409"

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(click, range(2)))

    assert sorted(map(str, results)) == sorted([str(V + 1), "409"])
    assert len(policies.rows) == 1


# ----------------------------------------------------------------- file và DB
@pytest.mark.parametrize("db_version", [V, V - 1])
def test_file_wins_when_equal_or_newer(api, repo, policies, db_version):  # noqa: F811
    _store(policies, _tightened(db_version))

    item = _review(api)
    assert (item["version"], item["source"], item["db_status"], item["db_version"]) == (V, "file", "stale", db_version)
    assert _triage(api, "cl-shaw-2")["verdict"]["close_suggestion_allowed"] is True


def test_approval_after_file_caught_up_continues_and_retires_stale_row(api, repo, policies):  # noqa: F811
    _store(policies, _tightened(V - 1))
    _override(api, repo)
    [sg] = _review(api)["suggestions"]

    assert _approve(api, sg).json()["version"] == V + 1
    assert [(r["version"], r["status"]) for r in policies.rows] == [(V - 1, "retired"), (V + 1, "approved")]


def test_feedback_of_db_version_is_not_counted_for_a_different_file_with_the_same_number(api, repo, policies):  # noqa: F811
    """DB v4 từng chạy, rồi 4.4 nâng file lên v4: feedback v4 của dòng đã khác nội dung là của luật cũ."""
    _override(api, repo)
    assert len(_review(api)["suggestions"]) == 1

    _store(policies, _tightened(V))
    item = _review(api)
    assert (item["source"], item["suggestions"], item["ignored_feedback"]) == ("file", [], 3)


def test_feedback_of_same_number_counts_when_the_row_is_identical(api, repo, policies):  # noqa: F811
    _override(api, repo)
    _store(policies, _policy(V))

    item = _review(api)
    assert len(item["suggestions"]) == 1 and item["ignored_feedback"] == 0


def _broken_unapproved():
    policy = _policy(V + 1)
    policy["questions"][0]["approved_by"] = ""
    return policy


BROKEN = {
    "không phải YAML": (None, "a: [1"),
    "không phải object": (None, "- 1"),
    "sai schema": (None, f"family: web_scan\nversion: {V + 1}\n"),
    "thiếu approved_by": (_broken_unapproved(), None),
    "slot lạ (check_policy)": (_policy(V + 1, decisive_slots=["khong_co"]), None),
    "lệch version": (_policy(V + 2), None),
    "family khác": (_policy(V + 1, "tls_noise"), None),
    "giành rule của family khác": (_policy(V + 1, selectors={**FILES["web_scan"]["selectors"], "rule_ids": [
        *FILES["web_scan"]["selectors"]["rule_ids"], "5402"]}), None),
}  # fmt: skip


@pytest.mark.parametrize("name", BROKEN)
def test_broken_db_version_falls_back_to_file_and_next_approval_skips_its_number(api, repo, policies, caplog, name):  # noqa: F811
    policy, text = BROKEN[name]
    _store(policies, policy, version=V + 1, text=text)

    item = _review(api)
    assert (item["version"], item["source"], item["db_status"]) == (V, "file", "broken") and item["db_error"]
    assert "web_scan" in caplog.text and any(r.levelname == "ERROR" for r in caplog.records)
    _override(api, repo)
    [sg] = _review(api)["suggestions"]
    assert _approve(api, sg).json()["version"] == V + 2  # (family, V + 1) đã bị bản hỏng chiếm


def _row(n, **change):
    policy = _policy(V + 1)
    policy["entailment"][n - 1].update(change)
    return policy


TP_ROW = next(i for i, r in enumerate(FILES["web_scan"]["entailment"], 1) if r.get("verdict") == "TP")
NOT_TIGHTER = {
    "TP thành đóng được": _row(TP_ROW, verdict="BTP", close_suggestion=True),
    "TP thành BTP": _row(TP_ROW, verdict="BTP"),
    "TP thành đóng được, bỏ priority": _policy(V + 1, entailment=[
        {**{k: v for k, v in r.items() if k != "priority"}, "verdict": "BTP", "close_suggestion": True}
        if r.get("verdict") == "TP" else r for r in FILES["web_scan"]["entailment"]]),
    "bật gợi ý đóng": _row(TP_ROW, close_suggestion=True),
    "đổi điều kiện của dòng": _row(CLOSE_ROW, when={"rule_id": "31101"}),
    "bỏ một dòng": _policy(V + 1, entailment=FILES["web_scan"]["entailment"][1:]),
    "đổi thứ tự dòng": _policy(V + 1, entailment=[*FILES["web_scan"]["entailment"][1::-1], *FILES["web_scan"]["entailment"][2:]]),
    "bớt câu hỏi": _policy(V + 1, questions=FILES["web_scan"]["questions"][1:]),
    "thu hẹp bộ chọn": _policy(V + 1, selectors={**FILES["web_scan"]["selectors"], "rule_ids": ["31101"]}),
}  # fmt: skip


@pytest.mark.parametrize("name", NOT_TIGHTER)
def test_db_version_that_is_not_the_file_plus_tightening_never_runs(name):
    """Bản DB chỉ được là file hiện tại cộng thay đổi siết; ghi thẳng vào policy_versions không nới được policy."""
    policy = NOT_TIGHTER[name]
    row = {"family": "web_scan", "version": V + 1, "content_yaml": yaml.safe_dump(policy, allow_unicode=True, sort_keys=False)}

    running, states = resolve(FILES, [row])

    assert running["web_scan"] == FILES["web_scan"] and states["web_scan"]["status"] == "broken"


def test_file_edited_below_the_db_version_wins_and_lead_can_approve_again(api, repo, policies, service):  # noqa: F811
    """Lead duyệt hai lần (DB V + 2), rồi Khoa vá file lên V + 1: bản DB dựng từ file cũ không được che bản vá."""
    _store(policies, _tightened(V + 2))
    service.file_policies["web_scan"] = _policy(V + 1, entailment=[
        *FILES["web_scan"]["entailment"][:CLOSE_ROW - 1],
        {**FILES["web_scan"]["entailment"][CLOSE_ROW - 1], "note": "bản vá của Khoa"},
        *FILES["web_scan"]["entailment"][CLOSE_ROW:]])  # fmt: skip
    service.env = dataclasses.replace(service.env, policies=dict(service.file_policies))

    item = _review(api)
    assert (item["version"], item["source"], item["db_status"]) == (V + 1, "file", "broken")
    assert "khác file" in item["db_error"]
    _override(api, repo)
    [sg] = _review(api)["suggestions"]
    assert _approve(api, sg).json()["version"] == V + 3
    item = _review(api)
    assert (item["version"], item["source"], item["db_status"]) == (V + 3, "db", "active")


@pytest.mark.parametrize("family", FILES)
def test_every_change_apply_suggestion_can_make_is_accepted(family):
    """Không chặn nhầm: mọi gợi ý siết hợp lệ của mọi policy trong repo, qua YAML, đều chạy được."""
    tried = 0
    for n, row in enumerate(FILES[family]["entailment"], 1):
        for label in ("TP", "BTP"):
            feedback = [{"id": i, "action": "override", "human_label": label, "family": family,
                         "policy_version": FILES[family]["version"], "matched_row": n} for i in range(3)]
            for sg in suggest(feedback, FILES[family]):
                new = apply_suggestion(FILES[family], sg)
                content = yaml.safe_dump(new, allow_unicode=True, sort_keys=False, width=120)
                _, states = resolve(FILES, [{"family": family, "version": new["version"], "content_yaml": content}])
                assert states[family] == {"status": "active", "version": new["version"], "error": None}, row
                tried += 1
    closable = any(r.get("verdict") == "TP" or r.get("close_suggestion") for r in FILES[family]["entailment"])
    assert bool(tried) is closable


def test_db_row_of_a_family_without_file_is_ignored():
    policies, states = resolve({"tls_noise": FILES["tls_noise"]}, [{"family": "web_scan", "version": 9, "content_yaml": ""}])

    assert list(policies) == ["tls_noise"] and states == {}


def test_version_never_reuses_a_number_already_seen_in_feedback(api, repo, policies, service):  # noqa: F811
    """File từng ở version cao hơn rồi lùi (revert): feedback của version đó không được gán cho bản DB mới."""
    _override(api, repo)
    [sg] = _review(api)["suggestions"]
    old = repo.records[0]
    repo.records.append(dataclasses.replace(old, run={**old.run, "run_id": "run-cu-0001"},
                                            verdict={**old.verdict, "policy_version": V + 1}))  # fmt: skip
    repo.decisions.append({**repo.decisions[0], "run_id": "run-cu-0001"})

    assert _approve(api, sg).json()["version"] == V + 2


# ----------------------------------------------------------------- ô câu × rule
def test_question_cells_come_from_the_policy(api, policies):  # noqa: F811
    cells = {q["question_id"]: q for q in _review(api)["questions"]}
    by_id = {q["id"]: q for q in FILES["web_scan"]["questions"]}

    assert set(cells) == set(by_id)
    assert cells["q1"]["rules"] == sorted(by_id["q1"]["applies_to_rule_ids"])
    assert "86601" in cells["q2"]["rules"]  # không khai applies_to_rule_ids: mọi rule của family, kể cả Suricata
    assert cells["q2"]["approved_for_rules"] == by_id["q2"]["approved_for_rules"]
    assert cells["q2"]["approved_by"] == by_id["q2"]["approved_by"]


# ----------------------------------------------------------------- một lần triage, một phiên bản
def test_inflight_triage_uses_one_version_for_routing_and_pipeline(policies, service, monkeypatch):  # noqa: F811
    """Duyệt xong đúng lúc triage đang chạy, giữa build_context và pipeline: cả hai vẫn dùng bản cũ."""
    seen = {}
    real_context, real_run = triage_service.build_context, triage_service.run_clusters

    def context(*args, **kwargs):
        seen["routing"] = kwargs["policy"]["version"]
        _store(policies, _tightened(V + 1))
        sync_policies(service, policies)
        return real_context(*args, **kwargs)

    def run(ids, env, **kwargs):
        seen["pipeline"] = env.policies["web_scan"]["version"]
        return real_run(ids, env, **kwargs)

    monkeypatch.setattr(triage_service, "build_context", context)
    monkeypatch.setattr(triage_service, "run_clusters", run)
    record = service.triage("cl-shaw-2")

    assert seen == {"routing": V, "pipeline": V}
    assert record.verdict["policy_version"] == V and record.run["policy_versions"] == {"web_scan": V}
    assert service.env.policies["web_scan"]["version"] == V + 1


def test_sync_does_not_wait_for_running_triage(policies, service):  # noqa: F811
    _store(policies, _tightened(V + 1))
    with service._lock:  # triage LLM giữ khoá này 20–30 giây
        thread = threading.Thread(target=sync_policies, args=(service, policies), daemon=True)
        thread.start()
        thread.join(5)
        assert not thread.is_alive()


def test_late_reader_of_old_rows_cannot_undo_a_newer_sync(policies, service):  # noqa: F811
    """Đọc DB nằm trong khoá: request đọc trước khi duyệt không ghi đè env của request đọc sau."""
    reading, release = threading.Event(), threading.Event()

    class Slow:
        def approved(self):
            rows = policies.approved()
            reading.set()
            release.wait(5)
            return rows

    slow = threading.Thread(target=sync_policies, args=(service, Slow()), daemon=True)
    slow.start()
    assert reading.wait(5)
    _store(policies, _tightened(V + 1))
    fresh = threading.Thread(target=sync_policies, args=(service, policies), daemon=True)
    fresh.start()
    release.set()
    slow.join(5)
    fresh.join(5)

    assert service.env.policies["web_scan"]["version"] == V + 1


@pytest.mark.parametrize("path", ["/clusters", "/clusters/cl-shaw-2", "/stats/coverage", "/stats/overview",
                                  "/policies/web_scan"])  # fmt: skip
def test_every_policy_reader_syncs_first(api, policies, service, path):  # noqa: F811
    _store(policies, _tightened(V + 1))

    assert api.get(f"/api/v1{path}", headers=login(api, "tier2")).status_code == 200
    assert service.env.policies["web_scan"]["version"] == V + 1


def test_incident_detail_syncs_first(api, policies, service):  # noqa: F811
    _store(policies, _tightened(V + 1))
    headers = login(api, "tier2")

    # Fixture có thể không có sự cố nào (tuỳ rule của cụm): đồng bộ phải chạy trước cả khi không tìm thấy.
    assert api.get("/api/v1/incidents/inc-khong-co", headers=headers).status_code == 404
    assert service.env.policies["web_scan"]["version"] == V + 1


@pytest.mark.parametrize("path", ["coverage", "overview"])
def test_stats_caches_follow_policy_version(api, policies, service, path):  # noqa: F811
    """Policy đổi version (kèm phạm vi rule) thì số liệu đã cache theo tên family không còn đúng."""
    headers = login(api, "tier2")
    url = f"/api/v1/stats/{path}"
    before = api.get(url, headers=headers).json()
    selectors = {**FILES["web_scan"]["selectors"], "rule_ids": ["31151", "31104", "31122", "31516", "30305", "30306"]}
    policy = _policy(V + 1, selectors=selectors)
    for q in policy["questions"]:
        for key in ("applies_to_rule_ids", "approved_for_rules"):
            if q.get(key):
                q[key] = [r for r in q[key] if r != "31101"]
    for slot in policy["fact_slots"].values():
        if slot.get("rule_ids"):
            slot["rule_ids"] = [r for r in slot["rule_ids"] if r != "31101"]
    policy["entailment"] = [r for r in policy["entailment"] if r.get("when", {}).get("rule_id") != "31101"]
    service.env = dataclasses.replace(service.env, policies={**service.env.policies, "web_scan": policy})

    after = api.get(url, headers=headers).json()
    assert after != before
