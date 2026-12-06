"""B-Relation R1: waterfall, T2 và các điều kiện dừng của audit. Chỉ dữ liệu tự dựng, không đọc data/."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from src.agents.triage import environment
from src.analysis import relation_audit as audit
from src.evaluation.manifest import _sha256
from src.tools import allowlist
from src.tools.base import ToolContext
from tests.test_tools.fakes import InMemoryStore, make_alert
from tests.test_tools.test_relation import APT, CLIENT, CLOUD, OTHER_IP, SERVER, dns, own, suricata

CLEAN = {"related_ip_activity": "FOUND", "cluster_unexplained_alerts": "NONE", "cluster_signatures": "TLS_INVALID_ONLY",
         "source_peer_breadth": "NARROW", "blockers_summary": "BACKGROUND_ONLY"}  # fmt: skip
CLUSTER = {"cluster_id": "c1", "scenario": "shaw", "split": "dev", "doc_ids": ["own"],
           "first_ts": "2022-01-24T02:30:00Z", "last_ts": "2022-01-24T02:30:00Z", "key": {"rule_id": "86601"}}  # fmt: skip
POLICIES = audit.load_policies()


@pytest.fixture(autouse=True)
def empty_allowlist(tmp_path, monkeypatch):
    path = tmp_path / "allowlist.yaml"
    path.write_text("mirrors: []\ndns_domains: []\n", encoding="utf-8")
    monkeypatch.setattr(allowlist, "ALLOWLIST_PATH", path)
    return path


def edges():
    """Hai alert nhiễu ở rìa để cửa sổ ±6 giờ nằm trong dữ liệu đã thu."""
    far = {"signature": "SURICATA TLS invalid record/traffic", "src_ip": "NET_X.1", "dst_ip": "NET_X.2"}
    return [make_alert("lo", "2022-01-23T00:00:00Z", "86601", **far),
            make_alert("hi", "2022-01-26T00:00:00Z", "86601", **far)]  # fmt: skip


def run(*blockers, slots=None, family="tls_noise", cluster_own=None):
    store = InMemoryStore([cluster_own or own(), *blockers, *edges()], {"c1": CLUSTER})
    ctx = ToolContext(store=store, scenario="shaw", split="dev")
    prediction = {"cluster_id": "c1", "label": "NEEDS_EVIDENCE", "family": family, "slots": {**CLEAN, **(slots or {})}}
    return audit.audit_cluster(prediction, ctx, POLICIES[family])


def test_unrun_slot_is_row_1() -> None:
    assert run(dns(), slots={"related_ip_activity": "UNRESOLVED"})["row"] == 1


@pytest.mark.parametrize("slots", [
    {"source_peer_breadth": "BROAD"}, {"cluster_signatures": "OTHER"}, {"cluster_unexplained_alerts": "FOUND"},
])
def test_own_cluster_condition_is_row_2(slots) -> None:
    out = run(dns(), slots=slots)
    assert out["row"] == 2 and out["prefilter"] is False


@pytest.mark.parametrize(("blockers", "row", "tier"), [
    ([suricata("b", "ET SCAN Possible Nmap User-Agent Observed", CLIENT, 40000, OTHER_IP, 80)], 3, "T4"),
    ([dns(types=("TXT",))], 4, "T4"),
    ([dns(auth_session="s")], 8, "TR"),
    ([dns(status="TRUNCATED")], 6, "T4"),
    ([suricata("b", APT, CLIENT, None, OTHER_IP, None)], 6, "T4"),
    ([dns()], 8, "TR"),
    ([suricata("b", CLOUD, CLIENT, 40000, SERVER, 443)], 6, "T4"),  # DNS không có danh sách truy vấn
    ([suricata("b", APT, CLIENT, 40000, SERVER, 80)], 9, "T3"),  # cùng cặp đầu mút
    ([suricata("b", "SURICATA HTTP gzip decompression failed", CLIENT, 40000, OTHER_IP, 80)], 9, "T3"),
])
def test_waterfall_rows(blockers, row, tier) -> None:
    out = run(*blockers)
    assert (out["row"], out["tier"]) == (row, tier)
    assert out["prefilter"] is True


def test_direct_link_is_row_5_and_does_not_hide_behind_unlinked_blocker() -> None:
    out = run(dns("b1"), dns("b2", flow_id="7"), cluster_own=own(flow_id="7"))
    assert out["row"] == 5
    assert [b["relation"] for b in out["blockers"]] == ["NO_DIRECT_LINK_OBSERVED", "SAME_FLOW"]


def test_found_slot_without_blockers_stops() -> None:
    with pytest.raises(audit.AuditMismatch):
        run()


def test_none_slot_with_blockers_stops() -> None:
    with pytest.raises(audit.AuditMismatch):
        run(dns(), slots={"related_ip_activity": "NONE"})


def test_background_signature_classified_as_attack_stops() -> None:
    bad = dns()
    bad["rule"]["groups"] = ["attack"]
    with pytest.raises(audit.AuditMismatch):
        run(bad)


DECLARED = """mirrors:
- id: repo
  assurance: INFERRED
  provenance: x
  hostnames: [repo.example]
  networks: [203.0.113.0/24]
  source: x
- id: ppa
  assurance: INFERRED
  provenance: x
  hostnames: [ppa.example]
  networks: [203.0.113.0/24]
  paths: [/owner/repo/]
  source: x
dns_domains:
- id: one
  assurance: INFERRED
  provenance: x
  domains: [one.cloud]
  source: x
  third_party_subdomains: false
"""


def apt(host="repo.example", dst="203.0.113.7", url=None, doc="b"):
    return suricata(doc, APT, CLIENT, 40000, dst, 80, http_hostname=host, url=url)


def test_t2_repo_counts_a_declared_unapproved_mirror(empty_allowlist) -> None:
    empty_allowlist.write_text(DECLARED, encoding="utf-8")
    out = run(apt())
    assert out["row"] == 8 and out["t2_repo"] is True and out["t2_repo_approvals"] == ["mirror:repo"]


def test_t2_repo_what_if_does_not_authorize_anything(empty_allowlist) -> None:
    empty_allowlist.write_text(DECLARED, encoding="utf-8")
    run(apt())
    assert allowlist.ALLOWLIST_PATH == empty_allowlist and empty_allowlist.read_text(encoding="utf-8") == DECLARED
    assert allowlist.allowlisted_mirror(apt()) is None


@pytest.mark.parametrize("alert", [
    apt(host="other.example"), apt(dst="198.51.100.7"), apt(host="ppa.example"), apt(host="ppa.example", url="/other/x"),
    apt(host="ppa.launchpad.net", url="/owner/repo/x"),
])
def test_t2_repo_never_creates_a_candidate_from_the_alert(empty_allowlist, alert) -> None:
    empty_allowlist.write_text(DECLARED, encoding="utf-8")
    out = run(alert)
    assert out["row"] == 8 and out["t2_repo"] is False and out["t2_repo_approvals"] is None


def test_t2_repo_respects_the_declared_repository_path(empty_allowlist) -> None:
    empty_allowlist.write_text(DECLARED, encoding="utf-8")
    assert run(apt(host="ppa.example", url="/owner/repo/dists/x"))["t2_repo_approvals"] == ["mirror:ppa"]


def test_t2_repo_needs_every_blocker_covered(empty_allowlist) -> None:
    empty_allowlist.write_text(DECLARED, encoding="utf-8")
    assert run(apt(), apt(host="other.example", doc="b2"))["t2_repo"] is False


def test_t2_repo_excludes_dns_clusters_because_no_resolver_is_declared(empty_allowlist) -> None:
    empty_allowlist.write_text(DECLARED, encoding="utf-8")
    out = run(dns(names=("a.one.cloud",)))
    assert out["row"] == 8 and out["t2_repo"] is False


def test_t2_repo_applies_declared_domains_only_with_an_already_approved_resolver(empty_allowlist, monkeypatch) -> None:
    empty_allowlist.write_text(DECLARED, encoding="utf-8")
    monkeypatch.setattr(audit, "_resolver_check", lambda ctx: lambda ip: True)
    assert run(dns(names=("a.one.cloud",)))["t2_repo_approvals"] == ["domain:one"]
    assert run(dns(names=("a.two.cloud",)))["t2_repo"] is False


def test_t2_repo_is_not_computed_outside_tls() -> None:
    out = run(dns(), slots={"cluster_unverified_noise": "NONE"}, family="infra_noise")
    assert out["row"] == 8 and out["t2_repo"] is None


def test_capability_counts_empty_lists_marked_complete_as_incomplete() -> None:
    out = run(dns(names=(), types=()))
    assert out["row"] == 6 and out["blockers"][0]["dns"] == "incomplete"


def test_summary_reports_t2_repo_and_n_without_double_counting() -> None:
    def row(cid, number, t2):
        return {"cluster_id": cid, "scenario": "shaw", "family": "tls_noise", "row": number, "prefilter": True,
                "t2_repo": t2, "blockers": []}  # fmt: skip

    rows = [row("a", 8, False), row("b", 3, False), row("c", 8, True), row("d", 5, True)]
    out = audit.summarize(rows, {"b": "MALICIOUS", "a": "BENIGN"})
    tls = out["by_scenario_family"]["shaw/tls_noise"]
    assert tls["rows"] == {"3": 1, "5": 1, "8": 2} and tls["attack_by_row"] == {"3": 1} and tls["prefilter_attacks"] == 1
    gate = out["gate"]
    assert gate["TR_total"] == {"shaw": 2} and gate["T2_repo"] == {"shaw": 2}
    assert gate["TR_and_T2_repo"] == {"shaw": 1} and gate["N"] == {"shaw": 1}
    assert gate["attack_in_TR"] == 0 and sorted(gate["review_sample"]) == ["a", "c"]


REQUIRED = ["--predictions", "p.jsonl", "--manifest", "m.json", "--out", "o"]


@pytest.mark.parametrize(("argv", "reason"), [
    (["--split", "test"], "invalid choice"),
    (["--split", "dev", "--clusters", "clusters/test.jsonl"], "tập test"),
])
def test_cli_refuses_test_split(argv, reason, capsys) -> None:
    with pytest.raises(SystemExit) as stop:
        audit.main([*argv, *REQUIRED])
    assert reason in f"{stop.value} {capsys.readouterr().err}"


def test_cli_refuses_what_if_predictions(tmp_path: Path) -> None:
    (tmp_path / "context_mode.json").write_text("{}", encoding="utf-8")
    with pytest.raises(SystemExit, match="what-if"):
        audit.main(["--split", "dev", "--predictions", str(tmp_path / "predictions.jsonl"), "--manifest", "m.json",
                    "--out", str(tmp_path / "o")])


def synthetic_r0(tmp_path: Path, monkeypatch, *, copies: int = 1) -> list[str]:
    norm = tmp_path / "norm"
    norm.mkdir()
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in [own(), dns(), *edges()])
    clusters = tmp_path / "dev.jsonl"
    clusters.write_text(json.dumps(CLUSTER) + "\n", encoding="utf-8")
    prediction = {"cluster_id": "c1", "label": "NEEDS_EVIDENCE", "family": "tls_noise", "slots": CLEAN}
    other = {"cluster_id": "c2", "label": "BTP", "family": "tls_noise", "slots": {}}
    predictions = tmp_path / "predictions.jsonl"
    predictions.write_text("".join(json.dumps(p) + "\n" for p in [prediction] * copies + [other]), encoding="utf-8")
    manifest = tmp_path / "manifest.json"
    labels = tmp_path / "labels.csv"
    labels.write_text("cluster_id\n", encoding="utf-8")
    monkeypatch.setitem(audit.LABELS_PATH, "dev", labels)
    sha = {"normalized_content": _sha256(norm / "shaw.jsonl.gz", gunzip=True), "clusters": _sha256(clusters), "labels": _sha256(labels)}
    manifest.write_text(json.dumps({"scenarios": [{"scenario": "shaw", "split": "dev", "sha256": sha}]}), encoding="utf-8")
    monkeypatch.setattr(environment, "make_cmdb", lambda: None)
    monkeypatch.setattr(audit, "load_truth", lambda split: {})
    lock = tmp_path / "t2_lock.json"
    assert audit.main(["lock-t2", "--out", str(lock)]) == 0
    return ["--split", "dev", "--clusters", str(clusters), "--norm-dir", str(norm), "--predictions", str(predictions),
            "--manifest", str(manifest), "--t2-lock", str(lock)]


def test_cli_end_to_end_on_synthetic_files(tmp_path: Path, monkeypatch) -> None:
    argv = synthetic_r0(tmp_path, monkeypatch)
    assert audit.main([*argv, "--out", str(tmp_path / "a")]) == 0
    assert audit.main([*argv, "--out", str(tmp_path / "b")]) == 0
    summary = json.loads((tmp_path / "a" / "summary.json").read_text(encoding="utf-8"))
    assert summary["population"] == 1 and summary["by_scenario_family"]["shaw/tls_noise"]["rows"] == {"8": 1}
    assert set(summary["inputs"]) == {"predictions", "manifest", "labels", "t2_lock", "policies"}
    assert (tmp_path / "a" / "clusters.jsonl").read_bytes() == (tmp_path / "b" / "clusters.jsonl").read_bytes()


def test_cli_stops_on_duplicate_predictions(tmp_path: Path, monkeypatch) -> None:
    argv = synthetic_r0(tmp_path, monkeypatch, copies=2)
    with pytest.raises(audit.AuditMismatch, match="trùng"):
        audit.main([*argv, "--out", str(tmp_path / "a")])


@pytest.mark.parametrize("target", ["norm", "clusters", "labels"])
def test_cli_stops_when_data_differs_from_locked_manifest(tmp_path: Path, monkeypatch, target) -> None:
    argv = synthetic_r0(tmp_path, monkeypatch)
    if target == "norm":
        with gzip.open(tmp_path / "norm" / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
            f.writelines(json.dumps(a) + "\n" for a in [own(), dns(names=("z.cloud",)), *edges()])
    elif target == "labels":
        (tmp_path / "labels.csv").write_text("cluster_id\nc1\n", encoding="utf-8")
    else:
        (tmp_path / "dev.jsonl").write_text(json.dumps({**CLUSTER, "extra": 1}) + "\n", encoding="utf-8")
    with pytest.raises(audit.AuditMismatch, match="manifest"):
        audit.main([*argv, "--out", str(tmp_path / "a")])


def test_lock_t2_lists_only_declared_unapproved_entries(empty_allowlist, tmp_path: Path) -> None:
    empty_allowlist.write_text(DECLARED.replace("id: repo\n  assurance: INFERRED", "id: repo\n  assurance: AUTHORIZED"),
                               encoding="utf-8")  # fmt: skip
    assert audit.main(["lock-t2", "--out", str(tmp_path / "lock.json")]) == 0
    doc = json.loads((tmp_path / "lock.json").read_text(encoding="utf-8"))
    assert doc["candidates"] == {"mirrors": ["ppa"], "dns_domains": ["one"], "resolvers": []}
    assert len(doc["allowlist_sha256"]) == 64


def test_lock_t2_refuses_a_resolver_section_it_cannot_apply(empty_allowlist, tmp_path: Path) -> None:
    empty_allowlist.write_text(DECLARED + "resolvers:\n- 10.0.0.1\n", encoding="utf-8")
    with pytest.raises(audit.AuditMismatch, match="resolver"):
        audit.main(["lock-t2", "--out", str(tmp_path / "lock.json")])


@pytest.mark.parametrize("drift", ["allowlist", "candidates", "missing"])
def test_cli_stops_when_allowlist_or_candidates_differ_from_the_lock(empty_allowlist, tmp_path: Path, monkeypatch, drift) -> None:
    argv = synthetic_r0(tmp_path, monkeypatch)
    lock = tmp_path / "t2_lock.json"
    if drift == "allowlist":
        empty_allowlist.write_text(DECLARED, encoding="utf-8")
    elif drift == "candidates":
        doc = json.loads(lock.read_text(encoding="utf-8"))
        doc["candidates"]["mirrors"] = ["extra"]
        lock.write_text(json.dumps(doc), encoding="utf-8")
    else:
        lock.unlink()
    with pytest.raises(audit.AuditMismatch, match="t2_lock"):
        audit.main([*argv, "--out", str(tmp_path / "a")])
    assert not (tmp_path / "a").exists()


def test_t2_repo_reports_only_locked_candidates(empty_allowlist, monkeypatch) -> None:
    """Một miền đã AUTHORIZED và một miền chờ duyệt: chỉ mục chờ duyệt là ứng viên."""
    two = ("- id: two\n  assurance: AUTHORIZED\n  provenance: x\n  domains: [two.cloud]\n  source: x\n"
           "  third_party_subdomains: false\n")
    empty_allowlist.write_text(DECLARED + two, encoding="utf-8")
    monkeypatch.setattr(audit, "_resolver_check", lambda ctx: lambda ip: True)
    pending, approved = dns("b1", names=("a.one.cloud",)), dns("b2", names=("a.two.cloud",))
    assert run(pending, approved)["t2_repo_approvals"] == ["domain:one"]


def test_cli_keeps_the_locked_allowlist_for_the_whole_run(empty_allowlist, tmp_path: Path, monkeypatch) -> None:
    argv = synthetic_r0(tmp_path, monkeypatch)
    real, seen = audit.audit_cluster, []

    def drifting(*args):
        empty_allowlist.write_text(DECLARED, encoding="utf-8")  # sửa config giữa lượt, sau khi đã kiểm lock
        seen.append(allowlist.ALLOWLIST_PATH.read_text(encoding="utf-8"))
        return real(*args)

    monkeypatch.setattr(audit, "audit_cluster", drifting)
    assert audit.main([*argv, "--out", str(tmp_path / "a")]) == 0
    assert seen == ["mirrors: []\ndns_domains: []\n"] and allowlist.ALLOWLIST_PATH == empty_allowlist
