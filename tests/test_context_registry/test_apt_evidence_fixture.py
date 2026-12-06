"""M0: bằng chứng cấu hình gói apt của dev. Kiểm fixture đã lọc: không AUTHORIZED, không suy rộng, không bí mật hay ground truth, có giấy phép, khớp tài liệu."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests/fixtures/context_registry/apt_evidence_dev.json"
EVIDENCE_DOC = ROOT / "docs/ait_context_apt_evidence.md"
SCRIPT = ROOT / "scripts/ait_context_study/collect_apt_sources.py"


@pytest.fixture(scope="module")
def doc() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def script():
    sys.path.insert(0, str(SCRIPT.parent))  # script nhập `ait_lds` cùng thư mục
    try:
        spec = importlib.util.spec_from_file_location("collect_apt_sources", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(SCRIPT.parent))
    return module


def hosts(doc):
    return [(sc["scenario"], h) for sc in doc["scenarios"] for h in sc["hosts"]]


def classes(host, repo):
    return host["status"][repo]["evidence"]


def test_the_license_and_source_are_recorded(doc) -> None:
    assert "CC BY-NC-SA 4.0" in doc["license_note"] and "zenodo.org/records/5789064" in doc["license_note"]


def test_no_entry_is_ever_authorized(doc) -> None:
    for _, host in hosts(doc):
        for repo in host["status"].values():
            assert repo["authorization"] == "NONE"


def test_a_sources_list_declaration_exists_only_where_a_file_was_actually_gathered(doc) -> None:
    """Không suy rộng: DECLARED_CONFIG chỉ ở host có tệp apt thu thập (chỉ `monitoring` trong dev)."""
    declared = {(sc, h["hostname"]) for sc, h in hosts(doc) if any("DECLARED_CONFIG" in r["evidence"] for r in h["status"].values())}
    gathered = {(sc, h["hostname"]) for sc, h in hosts(doc) if h["gathered_apt_lists"]}
    assert declared == gathered and {h for _, h in gathered} == {"monitoring"}


def test_unknown_is_exclusive_and_means_no_other_evidence(doc) -> None:
    for _, host in hosts(doc):
        for repo in host["status"].values():
            ev = repo["evidence"]
            assert ev == ["UNKNOWN"] or "UNKNOWN" not in ev


def test_debian_hosts_have_no_ppa_declaration_or_default(doc) -> None:
    """`audit/main.yml` tắt PPA trên Debian: không DECLARED, không mặc định nhóm, không OBSERVED cho kho OISF."""
    debian = [h for _, h in hosts(doc) if h["distribution"] == "Debian"]
    assert debian
    for host in debian:
        assert classes(host, "oisf_suricata_ppa") == ["UNKNOWN"]


def test_the_suricata_default_is_labelled_as_a_group_default_not_a_host_declaration(doc) -> None:
    labelled = [h for _, h in hosts(doc) if "CONFIG_GROUP_DEFAULT" in classes(h, "oisf_suricata_ppa")]
    assert labelled and all("servers" in h["groups"] for h in labelled)
    assert not any("CONFIG_PROVISIONING" in classes(h, "oisf_suricata_ppa") for _, h in hosts(doc))


def test_ondrej_ppa_is_declared_only_for_the_host_of_the_playbook(doc) -> None:
    declared = {h["host_dir"] for _, h in hosts(doc) if "CONFIG_PROVISIONING" in classes(h, "ondrej_php_ppa")}
    assert declared == {"cloud_share"}


def test_observed_matches_the_counts_and_gateways_are_not_attributed(doc) -> None:
    key = {"canonical_ubuntu": "canonical", "oisf_suricata_ppa": "oisf_ppa", "ondrej_php_ppa": "ondrej_ppa"}
    for _, host in hosts(doc):
        for repo, kind in key.items():
            assert ("OBSERVED" in classes(host, repo)) == (host["observed_apt_alerts"][kind] > 0)
    gateways = [h for _, h in hosts(doc) if h["hostname"] == "inet-firewall"]
    assert gateways
    for gw in gateways:
        assert all(v == 0 for v in gw["observed_apt_alerts"].values())  # nguồn NAT của máy cổng không là bằng chứng của chính nó
        assert not any("OBSERVED" in classes(gw, repo) for repo in key)


def test_unattributed_and_gateway_alerts_are_reported_separately(doc) -> None:
    for sc in doc["scenarios"]:
        assert set(sc["observed_unattributed"]) == set(sc["observed_at_gateway"]) == {"canonical", "oisf_ppa", "ondrej_ppa", "other"}


def test_only_public_repository_lines_are_kept_and_no_ground_truth_secret_or_personal_fields(doc) -> None:
    text = FIXTURE.read_text(encoding="utf-8")
    assert not re.search(r"attacker|password|passwd|secret|BEGIN [A-Z ]*KEY|ssh-rsa|@", text, re.I)
    for _, host in hosts(doc):
        for lines in host["gathered_apt_lists"].values():
            assert all(re.match(r"^deb(-src)?\s+https?://[^@\s]+\s", line) for line in lines)
        assert not re.match(r"^(attacker|internal_employee|remote_employee|ext_user)", host["host_dir"])


def test_the_markdown_table_is_generated_from_the_fixture(doc, script) -> None:
    assert EVIDENCE_DOC.read_text(encoding="utf-8") == script.to_markdown(doc)


# --- đơn vị trên dữ liệu tổng hợp (không phụ thuộc fixture đã sinh) --------------------------------------------------------------


def test_classify_separates_the_three_repositories(script) -> None:
    assert script.classify("archive.ubuntu.com", "/ubuntu/dists/bionic/InRelease") == "canonical"
    assert script.classify("security.ubuntu.com", "") == "canonical"
    assert script.classify("ppa.launchpad.net", "/oisf/suricata-stable/ubuntu/dists/bionic/InRelease") == "oisf_ppa"
    assert script.classify("ppa.launchpad.net", "/ondrej/php/ubuntu/dists/bionic/InRelease") == "ondrej_ppa"
    assert script.classify("ppa.launchpad.net", "/someone/else/ubuntu") == "other"


def test_gateways_multi_address_hosts_and_conflicting_addresses_are_not_attributed(script) -> None:
    cfg = {
        "web": {"groups": ["servers"], "ipv4_addresses": ["10.0.0.5"]},
        "fw": {"groups": ["firewall", "servers"], "ipv4_addresses": ["10.0.0.1"]},
        "multi": {"groups": ["servers"], "ipv4_addresses": ["10.1.0.1", "10.2.0.1"]},
        "dup_a": {"groups": ["servers"], "ipv4_addresses": ["10.9.9.9"]},
        "dup_b": {"groups": ["servers"], "ipv4_addresses": ["10.9.9.9"]},
        "evil": {"groups": ["attacker"], "ipv4_addresses": ["10.6.6.6"]},
    }
    direct, gateway = script.attributable_ips(cfg)
    assert direct == {"10.0.0.5": "web"}
    assert gateway == {"10.0.0.1": "fw", "10.1.0.1": "multi", "10.2.0.1": "multi"}
    assert "10.9.9.9" not in direct and "10.9.9.9" not in gateway and "10.6.6.6" not in direct


def row(**over):
    base = {"host_dir": "h", "hostname": "h", "distribution": "Ubuntu", "release": "bionic", "groups": ["servers"], "suricata_use_ppa": True,
            "gathered_apt_lists": {}, "observed_apt_alerts": {"canonical": 0, "oisf_ppa": 0, "ondrej_ppa": 0, "other": 0}}
    base.update(over)
    return base


PROV = {"apt_repositories": [{"hosts": "h", "repo": "ppa:ondrej/php"}], "audit_disables_ppa_on": [{"hosts": "servers", "when": "ansible_distribution == 'Debian'"}]}


def test_status_never_authorizes_and_labels_each_evidence_class_exactly(script) -> None:
    ubuntu = script.status_of(row(), PROV)
    assert all(v["authorization"] == "NONE" for v in ubuntu.values())
    assert ubuntu["oisf_suricata_ppa"]["evidence"] == ["CONFIG_GROUP_DEFAULT"] and ubuntu["canonical_ubuntu"]["evidence"] == ["UNKNOWN"]
    assert ubuntu["ondrej_php_ppa"]["evidence"] == ["CONFIG_PROVISIONING"]
    declared = script.status_of(row(gathered_apt_lists={"etc/apt/sources.list": ["deb http://archive.ubuntu.com/ubuntu bionic main"]}), PROV)
    assert declared["canonical_ubuntu"]["evidence"] == ["DECLARED_CONFIG"]
    observed = script.status_of(row(observed_apt_alerts={"canonical": 3, "oisf_ppa": 0, "ondrej_ppa": 0, "other": 0}), PROV)
    assert observed["canonical_ubuntu"]["evidence"] == ["OBSERVED"]


def test_debian_gets_no_suricata_ppa_evidence_when_the_playbook_disables_it(script) -> None:
    status = script.status_of(row(distribution="Debian", release="stretch"), PROV)
    assert status["oisf_suricata_ppa"]["evidence"] == ["UNKNOWN"]
    enabled = script.status_of(row(distribution="Debian"), {**PROV, "audit_disables_ppa_on": []})
    assert enabled["oisf_suricata_ppa"]["evidence"] == ["CONFIG_GROUP_DEFAULT"]
