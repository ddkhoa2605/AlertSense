"""Script sinh fixture what-if: fixture hợp lệ, nạp được vào runtime, gắn nhãn, không bao giờ authorize PPA mặc định."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from src.context_registry import runtime as rt
from src.tools import context_gate

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "make_whatif_fixture.py"
spec = importlib.util.spec_from_file_location("make_whatif_fixture", SCRIPT)
mod = importlib.util.module_from_spec(spec)
sys.modules["make_whatif_fixture"] = mod
spec.loader.exec_module(mod)

ALERT = {"doc_id": "d1", "@timestamp": "2022-01-24T12:00:00Z", "host": "sensor-1", "src_ip": "10.0.0.5", "dst_ip": "91.189.88.152", "http_hostname": "archive.ubuntu.com", "url": "/ubuntu/dists/bionic/InRelease"}


def rec(doc: str, **over) -> dict:
    alert = {**ALERT, "doc_id": doc, **over}
    return {"kind": "package_repository", "doc_id": doc, "cluster_id": "c1", "legacy": False, "registry": False,
            "observed": {k: alert.get(k) for k in ("src_ip", "dst_ip", "http_hostname")} | {"sensor": alert["host"], "url": alert["url"]}}


@pytest.fixture(autouse=True)
def _clean():
    rt.uninstall()
    yield
    rt.uninstall()


def test_fixture_is_valid_labelled_and_loadable(tmp_path: Path) -> None:
    fixture = mod.build([rec(f"d{i}") for i in range(4)], "dev")
    assert "KHÔNG phải authorization thật" in fixture["meta"]["label"]
    kinds = sorted(i["kind"] for i in fixture["items"])
    assert kinds == ["asset_identity", "package_repository"]
    path = tmp_path / "f.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")
    runtime = rt.build_shadow_runtime("dev", path)  # nạp được: propose + approve không vi phạm hợp đồng
    assert runtime.summary()["what_if"] is True and runtime.summary()["operating_result"] is False
    rt.install(runtime)
    with rt.cluster_scope("c1"):
        context_gate.mirror_authorized(ALERT)
    assert runtime.records[0]["registry"] is True and runtime.records[0]["what_if"] is True


def test_min_alerts_threshold_and_deterministic_output() -> None:
    few = mod.build([rec("d1"), rec("d2")], "dev", min_alerts=3)
    assert few["items"] == []
    records = [rec(f"d{i}") for i in range(5)]
    assert mod.build(records, "dev") == mod.build(list(reversed(records)), "dev")


def test_ppa_is_skipped_by_default_and_needs_paths_when_included() -> None:
    ppa = [rec(f"p{i}", http_hostname="ppa.launchpad.net", url="/oisf/suricata-stable/ubuntu/dists/x") for i in range(4)]
    default = mod.build(ppa, "dev")
    assert default["items"] == [] and default["meta"]["skipped_ppa_records"] == 4
    included = mod.build(ppa, "dev", include_ppa=True)
    pkg = next(i for i in included["items"] if i["kind"] == "package_repository")
    assert pkg["claim"]["personal_archive"] is True and pkg["scope"]["paths"] == ["/oisf/suricata-stable"]
    assert mod.build([rec(f"q{i}", http_hostname="ppa.launchpad.net", url=None) for i in range(4)], "dev", include_ppa=True)["items"] == []  # không đường dẫn: không duyệt kho cá nhân


def test_incomplete_and_covered_records_are_ignored() -> None:
    incomplete = [{"kind": "package_repository", "doc_id": "x", "observed": {"src_ip": "1.1.1.1", "dst_ip": None, "http_hostname": "h", "sensor": "s", "url": "/a"}}] * 5
    assert mod.build(incomplete, "dev")["items"] == []
    legacy_ok = [{**rec(f"d{i}"), "legacy": True} for i in range(5)]
    assert mod.build(legacy_ok, "dev", only_uncovered=True)["items"] == []
    assert mod.build(legacy_ok, "dev")["items"]


def test_multiple_sources_get_distinct_hosts_and_one_item_per_repo_sensor() -> None:
    records = [rec(f"a{i}", src_ip="10.0.0.5") for i in range(3)] + [rec(f"b{i}", src_ip="10.0.0.6", doc_id=f"b{i}") for i in range(3)]
    fixture = mod.build(records, "dev")
    pkg = [i for i in fixture["items"] if i["kind"] == "package_repository"]
    ids = [i for i in fixture["items"] if i["kind"] == "asset_identity"]
    assert len(pkg) == 1 and len(ids) == 2 and len(pkg[0]["scope"]["hosts"]) == 2


def test_cli_writes_fixture(tmp_path: Path, capsys) -> None:
    shadow = tmp_path / "s.jsonl"
    shadow.write_text("\n".join(json.dumps(rec(f"d{i}")) for i in range(4)), encoding="utf-8")
    out = tmp_path / "out.json"
    assert mod.main([str(shadow), "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["items"] and "KHÔNG phải" in capsys.readouterr().out


def test_ppa_fixture_loads_into_runtime_within_the_personal_archive_cap(tmp_path: Path) -> None:
    ppa = [rec(f"p{i}", http_hostname="ppa.launchpad.net", url="/oisf/suricata-stable/ubuntu/dists/x") for i in range(2)]
    fixture = mod.build(ppa, "dev", min_alerts=1, include_ppa=True)
    assert any(i["_expires_at"] == mod.PERSONAL_ARCHIVE_EXPIRES_AT for i in fixture["items"] if i["kind"] == "package_repository")
    path = tmp_path / "f.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")
    rt.build_shadow_runtime("dev", path)  # không vượt trần 30 ngày của PPA cá nhân


# --- dns_resolver (+ dns_domain) what-if ---------------------------------------------------------------------------


def dns_alert(doc: str, dst: str = "NET_RESOLVER", query: str = "a.oath.cloud", host: str = "sensor-1", **over) -> dict:
    return {"doc_id": doc, "@timestamp": "2022-01-24T12:00:00Z", "rule": {"id": "86601"}, "suricata_signature": "ET INFO Observed DNS Query to .cloud TLD", "host": host,
            "src_ip": "10.0.0.5", "dst_ip": dst, "dns_query": query, "dns_queries": [query], "dns_rrtypes": ["A"], **over}


def test_dns_items_are_valid_loadable_and_deduped_with_source_identities(tmp_path: Path) -> None:
    alerts = [dns_alert(f"d{i}") for i in range(4)]
    fixture = mod.build([rec(f"p{i}") for i in range(4)], "dev", dns_alerts=alerts)
    kinds = sorted(i["kind"] for i in fixture["items"])
    assert kinds.count("dns_resolver") == 1 and kinds.count("dns_domain") == 1 and kinds.count("asset_identity") == 2  # nguồn 10.0.0.5 + resolver, không trùng id
    assert len({i["id"] for i in fixture["items"]}) == len(fixture["items"])
    meta = fixture["meta"]
    assert meta["dns_resolver_items"] == 1 and meta["dns_domain_items"] == 1
    path = tmp_path / "f.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")
    rt.build_shadow_runtime("dev", path, decides=True)


@pytest.mark.parametrize(
    "bad",
    [
        {"rule": {"id": "20101"}},
        {"suricata_signature": "ET SCAN something"},
        {"dns_rrtypes": ["TXT"]},
        {"dns_query": "other.example"},
        {"dns_queries": []},
        {"dst_ip": None},
    ],
    ids=["rule", "signature", "rrtype", "first-query-mismatch", "empty", "no-resolver"],
)
def test_dns_items_ignore_alerts_the_legacy_rule_would_never_explain(bad) -> None:
    alerts = [dns_alert(f"d{i}", **bad) for i in range(5)]
    items, ips = mod.dns_items(alerts, "dev")
    assert items == [] and ips == set()


def test_dns_threshold_per_resolver_and_domain() -> None:
    alerts = [dns_alert("a1"), dns_alert("a2"), dns_alert("b1", dst="NET_OTHER", query="x.biz.example.cloud")]
    items, _ = mod.dns_items(alerts, "dev", min_alerts=3)
    assert items == []
    items, ips = mod.dns_items(alerts, "dev", min_alerts=2)
    assert ips == {"NET_RESOLVER"} and any(i["kind"] == "dns_domain" and i["claim"]["domains"] == ["oath.cloud"] for i in items)


def test_ablation_flags_drop_identity_or_package_items_only() -> None:
    records = [rec(f"p{i}") for i in range(4)]
    alerts = [dns_alert(f"d{i}") for i in range(4)]
    full = mod.build(records, "dev", dns_alerts=alerts)
    kinds = lambda f: sorted(i["kind"] for i in f["items"])  # noqa: E731
    assert kinds(full) == ["asset_identity", "asset_identity", "dns_domain", "dns_resolver", "package_repository"]
    no_id = mod.build(records, "dev", dns_alerts=alerts, no_items=("asset_identity",))
    assert kinds(no_id) == ["dns_domain", "dns_resolver", "package_repository"] and no_id["meta"]["no_items"] == ["asset_identity"]
    no_pkg = mod.build(records, "dev", dns_alerts=alerts, no_items=("package_repository",))
    assert kinds(no_pkg) == ["asset_identity", "dns_domain", "dns_resolver"]  # chỉ danh tính của resolver còn lại; danh tính nguồn APT không còn lý do tồn tại
