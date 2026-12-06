"""M5: cổng SHADOW cho câu hỏi "mirror/kho đã duyệt": mặc định không đổi gì, SHADOW không đổi verdict, ACTIVE bị từ chối."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from src.context_registry import runtime as rt
from src.tools import context_gate
from src.tools.allowlist import allowlisted_mirror

ENV = "dev"
ALERT = {
    "doc_id": "d1", "@timestamp": "2022-01-24T12:00:00Z", "host": "sensor-1", "src_ip": "10.0.0.5", "dst_ip": "91.189.88.152",
    "http_hostname": "archive.ubuntu.com", "url": "/ubuntu/dists/bionic/InRelease",
}


def _item(item_id: str, **over):
    base = {
        "schema_version": "1", "id": item_id, "lineage_id": item_id, "version": 1, "kind": "package_repository", "environment": ENV,
        "claim": {"ecosystem": "apt", "hostnames": ["archive.ubuntu.com"], "networks": ["91.189.88.0/21"], "paths": ["/ubuntu"], "suite": "bionic", "personal_archive": False},
        "scope": {"hosts": ["host-a"], "observation_points": ["sensor-1"], "paths": ["/ubuntu"]}, "provenance_class": "INFERRED",
        "evidence": [{"evidence_id": f"ev-{item_id}", "source_type": "provisioning", "locator": "fixture://x", "sha256": "a" * 64, "retrieved_at": "2026-01-01T00:00:00Z",
                      "fields_used": ["deb.url"], "covers": {"host_ids": ["host-a"], "observation_points": ["sensor-1"], "paths": ["/ubuntu"]}}],
        "config_fingerprint": {"x": "b" * 64}, "status": "CANDIDATE", "proposed_by": "user:fixture-proposer", "recorded_at": "2026-01-01T00:00:00Z",
        "_expires_at": "2026-02-01T00:00:00Z",
    }
    base.update(over)
    return base


IDENTITY = {
    "schema_version": "1", "id": "id-a", "lineage_id": "id-a", "version": 1, "kind": "asset_identity", "environment": ENV,
    "claim": {"host_id": "host-a", "hostnames": ["host-a"], "addresses": [{"ip": "10.0.0.5", "role": "internal", "valid_from": "2000-01-01T00:00:00Z"}]},
    "scope": {"hosts": ["host-a"]}, "provenance_class": "INFERRED",
    "evidence": [{"evidence_id": "ev-id", "source_type": "asset_import", "locator": "fixture://id", "sha256": "c" * 64, "retrieved_at": "2026-01-01T00:00:00Z", "fields_used": ["ip"], "covers": {"host_ids": ["host-a"]}}],
    "config_fingerprint": {"y": "d" * 64}, "status": "CANDIDATE", "proposed_by": "user:fixture-proposer", "recorded_at": "2026-01-01T00:00:00Z", "_expires_at": "2026-02-01T00:00:00Z",
}


@pytest.fixture(autouse=True)
def _clean():
    rt.uninstall()
    yield
    rt.uninstall()


def _install(tmp_path: Path, items: list[dict]) -> rt.ShadowRuntime:
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps({"items": items}), encoding="utf-8")
    runtime = rt.build_shadow_runtime(ENV, fixture)
    rt.install(runtime)
    return runtime


def test_no_runtime_is_exactly_legacy() -> None:
    assert rt.get() is None
    assert context_gate.mirror_authorized(ALERT) is (allowlisted_mirror(ALERT) is not None)


def test_shadow_never_changes_the_answer_and_records_would_open(tmp_path: Path) -> None:
    runtime = _install(tmp_path, [IDENTITY, _item("pkg-1")])
    legacy = allowlisted_mirror(ALERT) is not None
    with rt.cluster_scope("cluster-1"):
        assert context_gate.mirror_authorized(ALERT) is legacy  # legacy quyết định
    entry = runtime.records[0]
    assert entry["cluster_id"] == "cluster-1" and entry["registry"] is True and entry["context_refs"] == ["pkg-1@v1"]
    assert entry["category"] == ("SAME" if legacy else "REGISTRY_WOULD_OPEN")


def test_empty_registry_records_missing_context_not_authorization(tmp_path: Path) -> None:
    runtime = rt.build_shadow_runtime(ENV, None)
    rt.install(runtime)
    with rt.cluster_scope("c9"):
        context_gate.mirror_authorized(ALERT)
    entry = runtime.records[0]
    assert entry["registry"] is False and entry["missing_context"][0]["kind"] == "asset_identity" and entry["identity_state"] == "UNKNOWN"
    assert runtime.summary()["what_if"] is False and runtime.summary()["operating_result"] is False


@pytest.mark.parametrize(
    "mutate",
    [
        lambda a: {**a, "http_hostname": "evil.example"},
        lambda a: {**a, "dst_ip": "203.0.113.9"},
        lambda a: {**a, "url": "/other/path"},
        lambda a: {**a, "src_ip": "10.0.0.99"},
        lambda a: {**a, "host": "sensor-2"},
    ],
    ids=["host-header", "dst-outside-network", "path", "unresolved-source", "other-observation-point"],
)
def test_registry_side_refuses_counterexamples(tmp_path: Path, mutate) -> None:
    runtime = _install(tmp_path, [IDENTITY, _item("pkg-1")])
    with rt.cluster_scope("c1"):
        context_gate.mirror_authorized(mutate(ALERT))
    assert runtime.records[0]["registry"] is False


def test_revoked_or_expired_item_does_not_authorize(tmp_path: Path) -> None:
    from datetime import timedelta

    runtime = _install(tmp_path, [IDENTITY, _item("pkg-1")])
    runtime.as_of = runtime.as_of + timedelta(days=60)  # sau hết hạn, không cần worker
    with rt.cluster_scope("c1"):
        context_gate.mirror_authorized(ALERT)
    assert runtime.records[0]["registry"] is False


def test_active_is_refused_when_the_runtime_is_built_or_installed() -> None:
    from dataclasses import replace

    runtime = rt.build_shadow_runtime(ENV, None)
    runtime.flags.modes["package_repository"] = "ACTIVE"
    with pytest.raises(ValueError, match="ACTIVE"):
        replace(runtime)  # __post_init__ chạy lại khi dựng: ACTIVE (kể cả kind khác package_repository) bị từ chối
    runtime.flags.modes["package_repository"] = "SHADOW"
    runtime.flags.modes["asset_identity"] = "ACTIVE"
    with pytest.raises(ValueError, match="ACTIVE"):
        replace(runtime)


def test_tampered_active_after_install_keeps_legacy_answer_instead_of_erroring(tmp_path: Path) -> None:
    runtime = _install(tmp_path, [IDENTITY, _item("pkg-1")])
    runtime.flags.modes["package_repository"] = "ACTIVE"
    assert context_gate.mirror_authorized(ALERT) is (allowlisted_mirror(ALERT) is not None)
    assert runtime.records == []


def test_install_refuses_overlapping_runtimes_and_uninstall_is_scoped() -> None:
    first, second = rt.build_shadow_runtime(ENV, None), rt.build_shadow_runtime(ENV, None)
    rt.install(first)
    with pytest.raises(RuntimeError, match="chồng"):
        rt.install(second)
    rt.uninstall(second)  # không phải runtime của lần chạy này: không gỡ runtime của người khác
    assert rt.get() is first and second.closed is True
    rt.uninstall(first)
    assert rt.get() is None and first.closed is True


def test_closed_runtime_ignores_late_writes_from_timed_out_threads() -> None:
    runtime = rt.build_shadow_runtime(ENV, None)
    rt.install(runtime)
    rt.uninstall(runtime)
    runtime.record({"kind": "package_repository", "doc_id": "late"})
    assert runtime.records == []


def test_gate_returns_legacy_when_registry_disagrees_both_ways(tmp_path: Path, monkeypatch) -> None:
    runtime = _install(tmp_path, [IDENTITY, _item("pkg-1")])
    monkeypatch.setattr(context_gate, "allowlisted_mirror", lambda a: "m1")  # legacy cho phép, Registry cũng cho phép
    assert context_gate.mirror_authorized(ALERT) is True
    monkeypatch.setattr(context_gate, "allowlisted_mirror", lambda a: None)  # legacy từ chối nhưng Registry cho phép: vẫn False
    assert context_gate.mirror_authorized({**ALERT, "doc_id": "d2"}) is False
    assert [r["category"] for r in runtime.records] == ["SAME", "REGISTRY_WOULD_OPEN"]
    empty = rt.build_shadow_runtime(ENV, None)
    rt.uninstall(runtime)
    rt.install(empty)
    monkeypatch.setattr(context_gate, "allowlisted_mirror", lambda a: "m1")  # legacy cho phép, Registry từ chối: vẫn True
    assert context_gate.mirror_authorized({**ALERT, "doc_id": "d3"}) is True
    assert empty.records[0]["category"] == "REGISTRY_WOULD_BLOCK"


def test_legacy_mode_with_runtime_installed_records_nothing(tmp_path: Path) -> None:
    runtime = _install(tmp_path, [IDENTITY, _item("pkg-1")])
    runtime.flags.modes["package_repository"] = "LEGACY"
    assert context_gate.mirror_authorized(ALERT) is (allowlisted_mirror(ALERT) is not None)
    assert runtime.records == []


def test_registry_failure_and_sink_failure_never_change_the_answer(tmp_path: Path, monkeypatch) -> None:
    runtime = _install(tmp_path, [IDENTITY, _item("pkg-1")])
    monkeypatch.setattr(context_gate, "_registry_authorizes", lambda r, a: (_ for _ in ()).throw(RuntimeError("boom")))
    legacy = allowlisted_mirror(ALERT) is not None
    assert context_gate.mirror_authorized(ALERT) is legacy
    assert runtime.records[0]["category"] == "REGISTRY_ERROR"
    monkeypatch.setattr(runtime, "record", lambda e: (_ for _ in ()).throw(OSError("disk")))
    assert context_gate.mirror_authorized({**ALERT, "doc_id": "d2"}) is legacy


def test_registry_result_is_computed_once_per_alert(tmp_path: Path, monkeypatch) -> None:
    _install(tmp_path, [IDENTITY, _item("pkg-1")])
    calls = []
    real = context_gate._registry_authorizes
    monkeypatch.setattr(context_gate, "_registry_authorizes", lambda r, a: calls.append(1) or real(r, a))
    with rt.cluster_scope("c1"):
        for _ in range(5):
            context_gate.mirror_authorized(ALERT)
    assert len(calls) == 1  # chi phí không nhân theo số lần hỏi, nên SHADOW không đẩy tool tới timeout


@pytest.mark.parametrize(
    "mutate",
    [
        lambda a: {**a, "url": "/ubuntu/../evil/x"},
        lambda a: {**a, "url": "http://archive.ubuntu.com/ubuntu/x"},
        lambda a: {**a, "url": "/ubuntu/x?a=//"},
        lambda a: {**a, "url": "/ubuntu/%2e%2e/x"},
        lambda a: {**a, "url": None},
        lambda a: {**a, "url": "/ubuntu-evil/x"},
    ],
    ids=["dotdot", "absolute-url", "query", "percent", "no-url", "sibling-prefix"],
)
def test_registry_side_is_not_looser_than_legacy_on_paths(tmp_path: Path, mutate) -> None:
    runtime = _install(tmp_path, [IDENTITY, _item("pkg-1")])
    with rt.cluster_scope("c1"):
        context_gate.mirror_authorized(mutate(ALERT))
    assert runtime.records[0]["registry"] is False


def test_multi_repo_host_needs_paths_even_if_scope_paths_missing(tmp_path: Path) -> None:
    item = _item("pkg-2")
    item["scope"] = {"hosts": ["host-a"], "observation_points": ["sensor-1"]}  # scope không có paths, claim.paths có
    item["evidence"][0]["covers"].pop("paths")
    runtime = _install(tmp_path, [IDENTITY, item])
    with rt.cluster_scope("c1"):
        context_gate.mirror_authorized({**ALERT, "doc_id": "d1", "url": "/other/repo"})
        context_gate.mirror_authorized({**ALERT, "doc_id": "d2", "url": None})
        context_gate.mirror_authorized({**ALERT, "doc_id": "d3"})
    by_doc = {r["doc_id"]: r["registry"] for r in runtime.records}
    assert by_doc == {"d1": False, "d2": False, "d3": True}  # /other/repo và không có url bị từ chối; url đúng kho thì được


def test_ambiguous_identity_at_the_gate(tmp_path: Path) -> None:
    other = {**IDENTITY, "id": "id-b", "lineage_id": "id-b", "claim": {**IDENTITY["claim"], "host_id": "host-b", "hostnames": ["host-b"]}, "scope": {"hosts": ["host-b"]}}
    other["evidence"] = [{**IDENTITY["evidence"][0], "evidence_id": "ev-id-b", "covers": {"host_ids": ["host-b"]}}]
    runtime = _install(tmp_path, [IDENTITY, other, _item("pkg-1")])
    with rt.cluster_scope("c1"):
        context_gate.mirror_authorized(ALERT)
    assert runtime.records[0]["registry"] is False and runtime.records[0]["identity_state"] == "AMBIGUOUS"


def test_records_are_labelled_what_if_and_fixture_must_have_expiry(tmp_path: Path) -> None:
    runtime = _install(tmp_path, [IDENTITY, _item("pkg-1")])
    with rt.cluster_scope("c1"):
        context_gate.mirror_authorized(ALERT)
    assert runtime.records[0]["what_if"] is True and runtime.records[0]["fixture_sha256"] == runtime.fixture_sha256
    broken = {k: v for k, v in _item("pkg-9").items() if k != "_expires_at"}
    fixture = tmp_path / "bad.json"
    fixture.write_text(json.dumps({"items": [broken]}), encoding="utf-8")
    with pytest.raises(ValueError, match="_expires_at"):
        rt.build_shadow_runtime(ENV, fixture)


def test_real_tool_run_carries_cluster_into_the_pool_thread(monkeypatch) -> None:
    from src.tools import base

    seen: list[str | None] = []
    key = ("test_tool", "cluster_probe")
    monkeypatch.setitem(base._SPECS, key, base.TemplateSpec("test_tool", "cluster_probe", ("cluster_id",), "s", "r", "w"))  # noqa: SLF001
    monkeypatch.setitem(base._IMPLS, key, lambda params, ctx: (seen.append(rt._cluster.get()), base.Hits([], total_hits=0, host_alert_count_in_window=0))[1])  # noqa: SLF001
    result = base.run("test_tool", "cluster_probe", {"cluster_id": "c-real"}, base.ToolContext(store=None, scenario="s", split="dev"))
    assert result["status"] == "NONE" and seen == ["c-real"]
    assert rt._cluster.get() is None  # noqa: SLF001  (không rò sang ngoài lời gọi)


def test_harness_flag_validation(tmp_path: Path) -> None:
    from src.evaluation.harness import run

    common = {"clusters_path": tmp_path / "c.jsonl", "norm_dir": tmp_path, "result_dir": tmp_path}
    with pytest.raises(SystemExit):
        run("D", "dev", registry_mode="active", **common)
    with pytest.raises(SystemExit):
        run("D", "dev", registry_fixture=tmp_path / "f.json", **common)
    with pytest.raises(SystemExit):
        run("R", "dev", registry_mode="shadow", **common)


def test_outputs_are_written_and_labelled_what_if(tmp_path: Path) -> None:
    runtime = _install(tmp_path, [IDENTITY, _item("pkg-1")])
    with rt.cluster_scope("c1"):
        context_gate.mirror_authorized(ALERT)
    rt.write_outputs(runtime, tmp_path)
    mode = json.loads((tmp_path / "context_mode.json").read_text(encoding="utf-8"))
    assert mode["mode"] == "CONTEXT_APPROVAL_WHAT_IF" and mode["what_if"] is True and mode["operating_result"] is False and mode["context_snapshot_id"]
    lines = (tmp_path / "context_shadow.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["cluster_id"] == "c1"


def test_cluster_id_follows_into_tool_thread_pool() -> None:
    import contextvars

    from src.tools.base import _POOL

    def read() -> str | None:
        return rt._cluster.get()  # noqa: SLF001

    with rt.cluster_scope("c-thread"):
        assert _POOL.submit(contextvars.copy_context().run, read).result() == "c-thread"


def test_same_alert_is_recorded_once_and_incomplete_alert_has_no_fake_missing_key() -> None:
    runtime = rt.build_shadow_runtime(ENV, None)
    rt.install(runtime)
    incomplete = {**{k: v for k, v in ALERT.items() if k != "http_hostname"}, "doc_id": "d2"}
    with rt.cluster_scope("c1"):
        for _ in range(3):
            context_gate.mirror_authorized(incomplete)
            context_gate.mirror_authorized(ALERT)
    assert len(runtime.records) == 2
    bad = next(r for r in runtime.records if r["doc_id"] == "d2")
    assert "missing_context" not in bad


# --- Chế độ what-if (đánh giá): Registry giả lập QUYẾT ĐỊNH -------------------------------------------------------


def _whatif(tmp_path: Path, items: list[dict]) -> rt.ShadowRuntime:
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps({"items": items}), encoding="utf-8")
    runtime = rt.build_shadow_runtime(ENV, fixture, decides=True)
    rt.install(runtime)
    return runtime


def test_whatif_registry_decides_in_both_directions(tmp_path: Path, monkeypatch) -> None:
    runtime = _whatif(tmp_path, [IDENTITY, _item("pkg-1")])
    monkeypatch.setattr(context_gate, "allowlisted_mirror", lambda a: None)  # legacy từ chối, Registry cho phép
    with rt.cluster_scope("c1"):
        assert context_gate.mirror_authorized(ALERT) is True
    assert runtime.records[-1]["category"] == "WHATIF_OPENED"
    monkeypatch.setattr(context_gate, "allowlisted_mirror", lambda a: "m1")  # legacy cho phép, Registry từ chối
    with rt.cluster_scope("c1"):
        assert context_gate.mirror_authorized({**ALERT, "doc_id": "d2", "http_hostname": "evil.example"}) is False
    assert runtime.records[-1]["category"] == "WHATIF_BLOCKED"


def test_whatif_registry_error_fails_closed_not_to_legacy(tmp_path: Path, monkeypatch) -> None:
    runtime = _whatif(tmp_path, [IDENTITY, _item("pkg-1")])
    monkeypatch.setattr(context_gate, "allowlisted_mirror", lambda a: "m1")
    monkeypatch.setattr(context_gate, "_registry_authorizes", lambda r, a: (_ for _ in ()).throw(RuntimeError("boom")))
    assert context_gate.mirror_authorized(ALERT) is False
    assert runtime.records[0]["category"] == "REGISTRY_ERROR"


def test_whatif_is_labelled_everywhere(tmp_path: Path) -> None:
    runtime = _whatif(tmp_path, [IDENTITY, _item("pkg-1")])
    summary = runtime.summary()
    assert summary["verdicts_changed_by_registry"] is True and summary["what_if"] is True and summary["operating_result"] is False
    assert "KHÔNG phải kết quả vận hành" in summary["note"]
    with rt.cluster_scope("c1"):
        context_gate.mirror_authorized(ALERT)
    assert runtime.records[0]["what_if"] is True


def test_whatif_needs_fixture_and_decides_requires_whatif_label() -> None:
    with pytest.raises(ValueError, match="fixture"):
        rt.build_shadow_runtime(ENV, None, decides=True)
    runtime = rt.build_shadow_runtime(ENV, None)
    from dataclasses import replace

    with pytest.raises(ValueError, match="decides"):
        replace(runtime, decides=True)  # nhãn AIT_ADS_ONLY: không được để Registry quyết định


def test_shadow_never_decides(tmp_path: Path) -> None:
    runtime = _install(tmp_path, [IDENTITY, _item("pkg-1")])
    assert runtime.decides is False


def test_harness_whatif_flag_validation(tmp_path: Path) -> None:
    from src.evaluation.harness import run

    common = {"clusters_path": tmp_path / "c.jsonl", "norm_dir": tmp_path, "result_dir": tmp_path}
    with pytest.raises(SystemExit):
        run("D", "dev", registry_mode="whatif", **common)  # thiếu fixture
    with pytest.raises(SystemExit):
        run("R", "dev", registry_mode="whatif", registry_fixture=tmp_path / "f.json", **common)


# --- dns_resolver ở cổng explain_dns ------------------------------------------------------------------------------

DNS_SIG = "ET INFO Observed DNS Query to .cloud TLD"


def dns_blocker(doc: str = "q1", query: str = "a.oath.cloud", dst: str = "NET_RESOLVER") -> dict:
    return {"doc_id": doc, "@timestamp": "2022-01-24T12:00:00Z", "rule": {"id": "86601"}, "suricata_signature": DNS_SIG, "host": "sensor-1", "src_ip": "10.0.0.5",
            "dst_ip": dst, "dns_query": query, "dns_queries": [query], "dns_rrtypes": ["A"]}


def dns_fixture() -> list[dict]:
    def ident(item_id: str, host: str, ip: str) -> dict:
        d = json.loads(json.dumps(IDENTITY))
        d.update(id=item_id, lineage_id=item_id)
        d["claim"] = {"host_id": host, "hostnames": [host], "addresses": [{"ip": ip, "role": "internal", "valid_from": "2000-01-01T00:00:00Z"}]}
        d["scope"] = {"hosts": [host]}
        d["evidence"] = [{**IDENTITY["evidence"][0], "evidence_id": f"ev-{item_id}", "covers": {"host_ids": [host]}}]
        return d

    base = {k: IDENTITY[k] for k in ("schema_version", "version", "environment", "provenance_class", "config_fingerprint", "status", "proposed_by", "recorded_at", "_expires_at")}
    resolver = {**base, "id": "dr-1", "lineage_id": "dr-1", "kind": "dns_resolver", "claim": {"host_id": "host-r", "role": "recursive"},
                "scope": {"hosts": ["host-r"], "observation_points": ["sensor-1"]},
                "evidence": [{**IDENTITY["evidence"][0], "evidence_id": "ev-dr", "covers": {"host_ids": ["host-r"], "observation_points": ["sensor-1"]}}]}
    domain = {**base, "id": "dd-1", "lineage_id": "dd-1", "kind": "dns_domain",
              "claim": {"domains": ["oath.cloud"], "owner_evidence": "what-if", "third_party_subdomains": False}, "scope": {"zones": ["z"]},
              "evidence": [{**IDENTITY["evidence"][0], "evidence_id": "ev-dd", "covers": {"zones": ["z"]}}]}
    return [ident("id-r", "host-r", "NET_RESOLVER"), resolver, domain]


def test_dns_default_and_legacy_mode_return_legacy_set_untouched() -> None:
    legacy = {"x"}
    assert context_gate.explain_dns([dns_blocker()], lambda: legacy) is legacy  # không runtime
    runtime = rt.build_shadow_runtime(ENV, None)
    runtime.flags.modes["dns_resolver"] = "LEGACY"
    rt.install(runtime)
    assert context_gate.explain_dns([dns_blocker()], lambda: {"y"}) == {"y"} and runtime.records == []


def test_dns_shadow_records_but_returns_legacy(tmp_path: Path) -> None:
    runtime = _install(tmp_path, dns_fixture())
    with rt.cluster_scope("c1"):
        assert context_gate.explain_dns([dns_blocker()], lambda: set()) == set()  # legacy không giải thích: shadow vẫn trả rỗng
    rec_ = next(r for r in runtime.records if r["kind"] == "dns_resolver")
    assert rec_["registry"] is True and rec_["legacy"] is False and rec_["category"] == "REGISTRY_WOULD_OPEN"


def test_dns_whatif_registry_decides_and_needs_resolver_and_domain(tmp_path: Path) -> None:
    runtime = _whatif(tmp_path, dns_fixture())
    with rt.cluster_scope("c1"):
        assert context_gate.explain_dns([dns_blocker()], lambda: set()) == {"q1"}  # resolver + miền đều có trong Registry
    assert runtime.records[-1]["category"] == "WHATIF_OPENED"
    with rt.cluster_scope("c2"):
        assert context_gate.explain_dns([dns_blocker("q2", dst="NET_UNKNOWN")], lambda: {"q2"}) == set()  # resolver chưa duyệt: Registry quyết định, legacy bị bỏ
        assert context_gate.explain_dns([dns_blocker("q3", query="a.evil.example")], lambda: set()) == set()  # miền chưa duyệt
    assert runtime.records[-1]["category"] in ("SAME", "WHATIF_BLOCKED")


def test_dns_whatif_without_domain_or_resolver_explains_nothing(tmp_path: Path) -> None:
    only_resolver = [i for i in dns_fixture() if i["kind"] != "dns_domain"]
    _whatif(tmp_path, only_resolver)
    with rt.cluster_scope("c1"):
        assert context_gate.explain_dns([dns_blocker()], lambda: set()) == set()  # luật cũ cần cả miền: thiếu miền thì không giải thích
    rt.uninstall()
    only_domain = [i for i in dns_fixture() if i["kind"] == "dns_domain"]
    _whatif(tmp_path, only_domain)
    with rt.cluster_scope("c1"):
        assert context_gate.explain_dns([dns_blocker()], lambda: set()) == set()


def test_dns_whatif_error_fails_closed(tmp_path: Path, monkeypatch) -> None:
    _whatif(tmp_path, dns_fixture())
    monkeypatch.setattr(context_gate, "_registry_dns", lambda r, b: (_ for _ in ()).throw(RuntimeError("boom")))
    with rt.cluster_scope("c1"):
        assert context_gate.explain_dns([dns_blocker()], lambda: {"q1"}) == set()


def test_resolver_check_with_wants_alert_receives_the_alert() -> None:
    from src.tools.allowlist import allowlisted_dns

    seen: list = []

    def check(ip: str, alert: dict) -> bool:
        seen.append((ip, alert["host"]))
        return True

    check.wants_alert = True  # type: ignore[attr-defined]
    domains = (("e1", ("oath.cloud",)),)
    assert allowlisted_dns(dns_blocker(), check, domains) == "e1" and seen == [("NET_RESOLVER", "sensor-1")]
    assert allowlisted_dns(dns_blocker(), lambda ip: True, domains) == "e1"  # bộ kiểm cũ một tham số vẫn chạy


# --- known_application_behavior và sensor_declaration -------------------------------------------------------------------

THUMB = "/remote.php/dav/files/alice/photo.jpg?size=36&preview=1"


def app_item(hosts=("HOST_WEB",), pattern="/remote.php/dav/files/*/**", params=("preview=1",)) -> dict:
    base = {k: IDENTITY[k] for k in ("schema_version", "version", "environment", "provenance_class", "config_fingerprint", "status", "proposed_by", "recorded_at", "_expires_at")}
    return {**base, "id": "app-1", "lineage_id": "app-1", "kind": "known_application_behavior",
            "claim": {"application": "ownCloud", "version": "unknown", "host_ids": list(hosts), "endpoint": {"method": "GET", "path_pattern": pattern, "required_params": list(params)}, "rationale": "what-if"},
            "scope": {"hosts": list(hosts), "observation_points": list(hosts)},
            "evidence": [{**IDENTITY["evidence"][0], "evidence_id": "ev-app", "covers": {"host_ids": list(hosts), "observation_points": list(hosts)}}]}


def _whatif_wired(tmp_path: Path, items: list[dict], wire: list[str]) -> rt.ShadowRuntime:
    fixture = tmp_path / "wired.json"
    fixture.write_text(json.dumps({"items": items, "wire": wire}), encoding="utf-8")
    runtime = rt.build_shadow_runtime(ENV, fixture, decides=True)
    rt.install(runtime)
    return runtime


def test_app_default_returns_legacy_everywhere() -> None:
    assert context_gate.app_url_explained(THUMB, "d1", True) is True
    assert context_gate.app_url_explained(THUMB, "d1", False) is False
    runtime = rt.build_shadow_runtime(ENV, None)
    runtime.flags.modes["known_application_behavior"] = "LEGACY"
    rt.install(runtime)
    assert context_gate.app_url_explained(THUMB, "d1", True) is True and runtime.records == []


def test_app_shadow_records_but_keeps_legacy(tmp_path: Path) -> None:
    runtime = _install(tmp_path, [app_item()])
    runtime.note_hosts([{"doc_id": "d1", "host": "HOST_WEB"}])
    with rt.cluster_scope("c1"):
        assert context_gate.app_url_explained(THUMB, "d1", False) is False  # legacy quyết định
    assert runtime.records[-1]["category"] == "REGISTRY_WOULD_OPEN" and runtime.records[-1]["registry"] is True


def test_app_whatif_wired_registry_decides_with_host_scope(tmp_path: Path) -> None:
    runtime = _whatif_wired(tmp_path, [app_item()], ["known_application_behavior"])
    runtime.note_hosts([{"doc_id": "d1", "host": "HOST_WEB"}, {"doc_id": "d2", "host": "HOST_OTHER"}, {"doc_id": "d3", "host": "HOST_WEB"}])
    with rt.cluster_scope("c1"):
        assert context_gate.app_url_explained(THUMB, "d1", False) is True  # Registry cho phép trên host đã duyệt dù legacy nói không
        assert context_gate.app_url_explained(THUMB, "d2", True) is False  # host chưa duyệt: Registry quyết định, bị chặn dù legacy cho
        assert context_gate.app_url_explained("/remote.php/dav/files/alice/photo.jpg?size=36", "d3", True) is False  # thiếu tham số bắt buộc
        assert context_gate.app_url_explained(THUMB, "khong-biet-host", True) is False  # không biết host: fail-safe


def test_app_whatif_without_any_item_blocks_what_legacy_allows(tmp_path: Path) -> None:
    runtime = _whatif_wired(tmp_path, [], ["known_application_behavior"])
    runtime.note_hosts([{"doc_id": "d1", "host": "HOST_WEB"}])
    with rt.cluster_scope("c1"):
        assert context_gate.app_url_explained(THUMB, "d1", True) is False  # chưa ai duyệt: không giải thích được bằng hành vi ứng dụng


def test_app_item_expires_with_time(tmp_path: Path) -> None:
    from datetime import timedelta

    runtime = _whatif_wired(tmp_path, [app_item()], ["known_application_behavior"])
    runtime.note_hosts([{"doc_id": "d1", "host": "HOST_WEB"}])
    runtime.as_of = runtime.as_of + timedelta(days=120)
    with rt.cluster_scope("c1"):
        assert context_gate.app_url_explained(THUMB, "d1", True) is False


def test_request_explained_keeps_the_safety_exclusions_even_when_registry_allows(tmp_path: Path) -> None:
    from src.agents.triage.facts import _request_explained

    runtime = _whatif_wired(tmp_path, [app_item(pattern="/**")], ["known_application_behavior"])  # mẫu rộng nhất có thể
    entries = [{"value": u, "source": {"doc_id": f"d{i}", "field": "url"}, "status": "FOUND"} for i, u in enumerate(
        [THUMB, "/remote.php/dav/files/alice/../etc/passwd?preview=1", "/remote.php/dav/files/alice/a%2Fb?preview=1", "/phpmyadmin/?preview=1"])]
    runtime.note_hosts([{"doc_id": f"d{i}", "host": "HOST_WEB"} for i in range(4)])
    with rt.cluster_scope("c1"):
        value, odd = _request_explained(entries)
    assert value == "UNEXPLAINED" and {e["value"] for e in odd} == {"/remote.php/dav/files/alice/../etc/passwd?preview=1", "/remote.php/dav/files/alice/a%2Fb?preview=1", "/phpmyadmin/?preview=1"}


def sensor_item(sources=("HOST_A", "HOST_B"), zone="russellmitchell") -> dict:
    base = {k: IDENTITY[k] for k in ("schema_version", "version", "environment", "provenance_class", "config_fingerprint", "status", "proposed_by", "recorded_at", "_expires_at")}
    return {**base, "id": f"sens-{zone}", "lineage_id": f"sens-{zone}", "kind": "sensor_declaration",
            "claim": {"sources": [{"source_id": s, "source_type": "suricata", "placement": {"host_id": s}, "monitored_scope": {"zones": [zone]}} for s in sources]},
            "scope": {"zones": [zone]}, "evidence": [{**IDENTITY["evidence"][0], "evidence_id": f"ev-sens-{zone}", "covers": {"zones": [zone]}}]}


def test_coverage_registry_default_and_wired_behaviour(tmp_path: Path) -> None:
    from src.tools.coverage import Inventory, LayerEvidence, Registry

    base = Registry((Inventory("legacy", "sc", frozenset({"X"}), "p", "e"),), (LayerEvidence("l", "sc", "X", "operational", datetime(2022, 1, 1, tzinfo=UTC), datetime(2022, 2, 1, tzinfo=UTC), "p", "e"),))
    assert context_gate.coverage_registry(base) is base  # không runtime
    _whatif(tmp_path, [IDENTITY])  # what-if nhưng KHÔNG wire sensor_declaration: giữ inventory cũ
    assert context_gate.coverage_registry(base) is base
    rt.uninstall()
    _whatif_wired(tmp_path, [sensor_item()], ["sensor_declaration"])
    got = context_gate.coverage_registry(base)
    assert [(i.scenario, i.sources) for i in got.inventories] == [("russellmitchell", frozenset({"HOST_A", "HOST_B"}))] and got.layers == base.layers  # khai báo từ Registry, phép đo giữ nguyên
    rt.uninstall()
    _whatif_wired(tmp_path, [], ["sensor_declaration"])
    assert context_gate.coverage_registry(base).inventories == ()  # chưa ai khai báo: declared thiếu, fail-safe


def test_shadow_does_not_replace_coverage_inventory(tmp_path: Path) -> None:
    from src.tools.coverage import Registry

    base = Registry()
    _install(tmp_path, [sensor_item()])
    assert context_gate.coverage_registry(base) is base


def test_generator_app_and_sensor_items_are_valid_and_wire_is_written(tmp_path: Path) -> None:
    import importlib.util
    import sys

    spec = importlib.util.spec_from_file_location("make_whatif_fixture2", Path(__file__).resolve().parents[2] / "scripts" / "make_whatif_fixture.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["make_whatif_fixture2"] = mod
    spec.loader.exec_module(mod)
    cov = tmp_path / "cov.yaml"
    cov.write_text("inventories:\n- id: i\n  scenario: sc\n  sources: [HOST_A, HOST_B]\n  assurance: AUTHORIZED\n  provenance: p\n  evidence: e\nattestations: []\n", encoding="utf-8")
    alerts = [{"url": THUMB, "host": "HOST_WEB"}, {"url": "/remote.php/dav/files/a/../x?preview=1", "host": "HOST_BAD"}, {"url": "/x", "host": "HOST_X"}]
    fixture = mod.build([], "dev", app_alerts=alerts, coverage_yaml=cov, wire=("known_application_behavior", "sensor_declaration"))
    kinds = sorted(i["kind"] for i in fixture["items"])
    assert kinds == ["known_application_behavior", "sensor_declaration"] and fixture["wire"] == ["known_application_behavior", "sensor_declaration"]
    app = next(i for i in fixture["items"] if i["kind"] == "known_application_behavior")
    assert app["claim"]["host_ids"] == ["HOST_WEB"]  # chỉ host có URL khớp mẫu và an toàn
    path = tmp_path / "f.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")
    assert rt.build_shadow_runtime("dev", path, decides=True).wired == {"known_application_behavior", "sensor_declaration"}
    blocked = mod.build([], "dev", app_alerts=alerts, coverage_yaml=cov, wire=("sensor_declaration",), no_items=("sensor_declaration",))
    assert [i["kind"] for i in blocked["items"]] == ["known_application_behavior"] and blocked["wire"] == ["sensor_declaration"]
