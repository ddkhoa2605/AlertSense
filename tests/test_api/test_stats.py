"""Trang tổng quan (C3.1): GET /stats/overview đếm đúng trên dữ liệu cụm, triage và hàng đợi."""

from __future__ import annotations

from tests.test_api.conftest import login
from tests.test_api.test_triage import _triage, api, repo, service  # noqa: F401  (fixture dùng chung)

URL = "/api/v1/stats/overview"


def test_overview_counts_volume_timeline_and_rules_before_any_triage(api):  # noqa: F811
    body = api.get(URL, headers=login(api, "tier1")).json()

    # 10 alert nằm trong 4 cụm; 3 alert nhiễu không vào cụm nào thì không đếm.
    v = body["volume"]
    assert (v["alerts"], v["clusters"], v["rules"], v["hosts"]) == (10, 4, 3, 2)
    assert body["coverage"]["families"] == ["privilege_escalation", "web_scan"]
    assert (body["coverage"]["in_family_clusters"], body["coverage"]["in_family_alerts"]) == (3, 9)

    timeline = body["timeline"]
    assert timeline["series"] == ["privilege_escalation", "web_scan", "out_of_family"]
    assert [(p["ts"], p["counts"]) for p in timeline["points"]] == [
        ("2022-01-24T00:00:00Z", {"privilege_escalation": 1, "web_scan": 8, "out_of_family": 0}),
        ("2022-01-24T04:00:00Z", {"privilege_escalation": 0, "web_scan": 0, "out_of_family": 1}),
    ]
    assert sum(sum(p["counts"].values()) for p in timeline["points"]) == body["volume"]["alerts"]
    assert sum(b["alerts"] for b in body["severity"]) == body["volume"]["alerts"]
    assert all(sum(p["levels"].values()) == sum(p["counts"].values()) for p in timeline["points"])

    assert [r["rule_id"] for r in body["top_rules"]] == ["31101", "5402", "2501"]
    top = body["top_rules"][0]
    assert (top["alerts"], top["clusters"], top["family"]) == (8, 2, "web_scan")
    assert body["other_rules_alerts"] == 0
    [window] = body["scenarios"]
    assert (window["scenario"], window["split"], window["alerts"], window["clusters"]) == ("shaw", "dev", 10, 4)
    assert window["first_ts"] == "2022-01-24T02:10:00Z" and window["last_ts"] == "2022-01-24T04:00:00Z"
    assert body["triage"]["triaged"] == 0 and body["triage"]["untriaged_in_family"] == 3


def test_overview_reflects_triage_routing_and_decisions(api):  # noqa: F811
    _triage(api, "cl-shaw-3")  # TP CRITICAL → Tier-2
    benign = _triage(api, "cl-shaw-2")  # BTP, gợi ý đóng → Tier-1
    body = api.get(URL, headers=login(api, "tier1")).json()

    assert body["triage"]["labels"] == {"TP": 1, "FP": 0, "BTP": 1, "NEEDS_EVIDENCE": 0}
    assert body["triage"]["priorities"]["CRITICAL"] == 1
    assert body["queue"] == {"tier1_open": 1, "tier2_open": 1, "closed": 0, "close_suggestions": 1}

    decided = api.post("/api/v1/clusters/cl-shaw-2/decision", json={"run_id": benign["run_id"], "action": "accept"},
                       headers=login(api, "tier1"))  # fmt: skip
    assert decided.status_code == 200, decided.text
    after = api.get(URL, headers=login(api, "tier1")).json()
    assert after["queue"] == {"tier1_open": 0, "tier2_open": 1, "closed": 1, "close_suggestions": 0}
    assert after["decisions"] == {"accept": 1, "override": 0, "escalate": 0}


def test_overview_scenario_filter_and_permissions(api):  # noqa: F811
    assert api.get(URL, params={"scenario": "shaw"}, headers=login(api, "tier2")).json()["scenario"] == "shaw"
    assert api.get(URL, params={"scenario": "fox"}, headers=login(api, "tier1")).status_code == 404
    assert api.get(URL, headers=login(api, "admin")).status_code == 403
    assert api.get(URL).status_code == 401


# --- Độ phủ (2b.4) --------------------------------------------------------------------------------------------------

COVERAGE = "/api/v1/stats/coverage"


def _paths(body) -> dict[str, tuple[int, int]]:
    return {p["path"]: (p["clusters"], p["alerts"]) for p in body["paths"]}


def test_coverage_splits_every_cluster_into_exactly_one_path(api, service):  # noqa: F811
    import dataclasses

    from src.api.stats.router import get_suppression_rules
    from src.main import app

    service.env = dataclasses.replace(service.env, templates={})  # không phụ thuộc template đang duyệt trong repo
    app.dependency_overrides[get_suppression_rules] = lambda: {}
    try:
        body = api.get(COVERAGE, headers=login(api, "tier1")).json()
    finally:
        app.dependency_overrides.pop(get_suppression_rules)

    assert body["total"] == {"clusters": 4, "alerts": 10, "rules": 3}
    assert _paths(body) == {"suppression": (0, 0), "family": (3, 9), "template": (0, 0), "none": (1, 1)}
    assert [p["path"] for p in body["paths"]] == ["suppression", "family", "template", "none"]
    assert sum(p["clusters"] for p in body["paths"]) == body["total"]["clusters"]
    assert body["suppression_held"] == 0
    assert body["families"] == sorted(service.env.policies)
    assert [(r["rule_id"], r["path"], r["target"]) for r in body["rules"]] == [
        ("31101", "family", "web_scan"), ("2501", "none", None), ("5402", "family", "privilege_escalation"),
    ]  # fmt: skip  (cùng số cụm thì theo rule_id; 2501 thay 5706 từ 29/11 vì 5706 đã vào family recon_scan)


def test_coverage_template_beats_none(api, service):  # noqa: F811
    import dataclasses

    from src.api.stats.router import get_suppression_rules
    from src.main import app

    service.env = dataclasses.replace(service.env, templates={
        "dns": {"template_id": "dns", "applies_to": {"rule_ids": ["2501"]}}})  # fmt: skip
    app.dependency_overrides[get_suppression_rules] = lambda: {}
    try:
        body = api.get(COVERAGE, headers=login(api, "tier1")).json()
    finally:
        app.dependency_overrides.pop(get_suppression_rules)

    assert _paths(body)["template"] == (1, 1) and _paths(body)["none"] == (0, 0)
    assert body["templates"] == ["dns"]


def test_coverage_suppression_follows_pretriage_mark_and_beats_family(api, service):  # noqa: F811
    """Suppression lấy cờ AUTO_BENIGN_CANDIDATE do pre-triage ghi (đã qua rào chắn, #152), xét trước family như harness.
    Cụm có rule trong danh sách nhưng không mang cờ (bị rào chắn giữ) đi đường khác và được đếm ở suppression_held."""
    from src.api.stats.router import get_suppression_rules
    from src.main import app

    service.store.cluster("cl-shaw-4")["suppression"] = "AUTO_BENIGN_CANDIDATE"  # 2501, ngoài family
    service.store.cluster("cl-shaw-2")["suppression"] = "AUTO_BENIGN_CANDIDATE"  # 31101, thuộc web_scan
    app.dependency_overrides[get_suppression_rules] = lambda: {"2501": "dns_noise", "31101": "scan_noise", "5402": "x"}
    try:
        body = api.get(COVERAGE, headers=login(api, "tier1")).json()
    finally:
        app.dependency_overrides.pop(get_suppression_rules)

    assert _paths(body) == {"suppression": (2, 3), "family": (2, 7), "template": (0, 0), "none": (0, 0)}
    # cl-shaw-1 (31101) và cl-shaw-3 (5402): rule trong danh sách nhưng không mang cờ → bị giữ, vẫn đi family.
    assert body["suppression_held"] == 2
    assert {r["rule_id"]: (r["path"], r["target"], r["mixed_paths"]) for r in body["rules"]}["2501"] == (
        "suppression", "dns_noise", False)  # fmt: skip
    assert body["suppression_rules"] == ["dns_noise", "scan_noise", "x"]


def test_coverage_scenario_filter_and_permissions(api):  # noqa: F811
    assert api.get(COVERAGE, params={"scenario": "shaw"}, headers=login(api, "tier2")).json()["scenario"] == "shaw"
    assert api.get(COVERAGE, params={"scenario": "fox"}, headers=login(api, "tier1")).status_code == 404
    assert api.get(COVERAGE, headers=login(api, "admin")).status_code == 403
    assert api.get(COVERAGE).status_code == 401


def test_load_suppression_rules_reads_approved_config(tmp_path):
    from src.api.stats.coverage import SUPPRESSION_PATH, load_suppression_rules

    assert load_suppression_rules(SUPPRESSION_PATH) == {"52507": "clamav_update", "80730": "selinux_permission_check"}
    assert load_suppression_rules(tmp_path / "missing.yaml") == {}


def test_coverage_by_path_keeps_the_uncovered_part_of_a_mixed_rule(service):  # noqa: F811
    """86601 tách đường theo chữ ký: 60 cụm có template, 40 cụm chưa có. Đường của đa số là template nhưng 40 cụm kia vẫn
    phải thấy được ở `by_path` (thẻ Độ phủ tính khoảng trống theo phần này)."""
    import dataclasses

    from src.api.stats.coverage import build_coverage

    base = service.store.cluster("cl-shaw-4")
    mixed = [{**base, "cluster_id": f"cl-shaw-m{i}", "key": {**base["key"], "rule_id": "86601"}, "alert_count": 2,
              "suricata_signatures": ["SURICATA DNS x" if i < 60 else "SURICATA TLS y"]} for i in range(100)]  # fmt: skip
    service.env = dataclasses.replace(service.env, policies={}, templates={
        "dns": {"template_id": "dns", "applies_to": {"suricata_signatures": ["DNS"]}}})  # fmt: skip
    service.clusters = lambda: mixed
    out = build_coverage(service, None, {})

    [rule] = out["rules"]
    assert (rule["path"], rule["target"], rule["clusters"], rule["alerts"], rule["mixed_paths"]) == (
        "template", "dns", 100, 200, True)  # fmt: skip
    assert rule["by_path"] == [
        {"path": "template", "target": "dns", "clusters": 60, "alerts": 120},
        {"path": "none", "target": None, "clusters": 40, "alerts": 80},
    ]


def test_coverage_api_returns_by_path_that_sums_to_each_rule(api, service):  # noqa: F811
    body = api.get(COVERAGE, headers=login(api, "tier1")).json()

    assert body["rules"]
    for rule in body["rules"]:
        assert sum(p["clusters"] for p in rule["by_path"]) == rule["clusters"]
        assert sum(p["alerts"] for p in rule["by_path"]) == rule["alerts"]
        assert rule["mixed_paths"] == (len(rule["by_path"]) > 1)
