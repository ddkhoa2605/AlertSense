"""S1.5 (D13): các điều kiện dừng và tính tất định của công cụ kiểm khả thi Investigation Summary. Chỉ dữ liệu tự dựng."""

from __future__ import annotations

import argparse
import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from src.analysis import summary_feasibility as sf


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def _rows() -> list[dict[str, Any]]:
    """Ba tầng, 4 + 3 + 1 cụm."""
    rows = [{"cluster_id": f"a{i}", "family": "tls_noise", "label": "NEEDS_EVIDENCE", "ne_code": "BLOCKING_EVIDENCE"} for i in range(4)]
    rows += [{"cluster_id": f"b{i}", "family": "web_scan", "label": "TP", "ne_code": None} for i in range(3)]
    rows += [{"cluster_id": "c0", "family": None, "label": "NEEDS_EVIDENCE", "ne_code": "OUT_OF_SCOPE"}]
    return rows


# --- sample_ids: tất định theo seed, phủ đủ tầng ------------------------------------------------------


def test_sample_ids_is_deterministic_for_a_seed_and_independent_of_input_order() -> None:
    rows = _rows()
    assert sf.sample_ids(rows, 5, seed=0) == sf.sample_ids(rows, 5, seed=0)
    assert sf.sample_ids(rows, 5, seed=0) == sf.sample_ids(list(reversed(rows)), 5, seed=0)


def test_sample_ids_changes_with_the_seed() -> None:
    rows = [{"cluster_id": f"x{i}", "family": "tls_noise", "label": "NEEDS_EVIDENCE", "ne_code": "BLOCKING_EVIDENCE"} for i in range(50)]
    assert sf.sample_ids(rows, 5, seed=0) != sf.sample_ids(rows, 5, seed=1)


def test_sample_ids_takes_one_from_each_stratum_before_repeating_any() -> None:
    chosen = sf.sample_ids(_rows(), 3, seed=0)
    assert {c[0] for c in chosen} == {"a", "b", "c"}


def test_sample_ids_returns_each_cluster_once_and_all_when_n_exceeds_population() -> None:
    chosen = sf.sample_ids(_rows(), 100, seed=0)
    assert len(chosen) == len(set(chosen)) == len(_rows())


# --- nạp dữ liệu: dừng khi lệch tập hoặc thiếu --------------------------------------------------------


def _norm(tmp_path: Path, scenario: str, alerts: list[dict[str, Any]]) -> Path:
    with gzip.open(tmp_path / f"{scenario}.jsonl.gz", "wt", encoding="utf-8") as f:
        for a in alerts:
            f.write(json.dumps(a) + "\n")
    return tmp_path


def test_load_alerts_returns_only_the_wanted_docs(tmp_path: Path) -> None:
    norm = _norm(tmp_path, "shaw", [
        {"doc_id": "1", "split": "dev", "@timestamp": "2022-01-24T00:00:00Z", "rule": {"id": "31101"}, "dns_queries_status": "ABSENT"},
        {"doc_id": "2", "split": "dev", "@timestamp": "2022-01-24T00:00:01Z", "rule": {"id": "31101"}},
    ])  # fmt: skip
    got = sf.load_alerts(norm, {"shaw": {"1"}}, "dev")
    assert list(got) == ["1"] and got["1"]["rule"]["id"] == "31101" and got["1"]["dns_queries_status"] == "ABSENT"


def test_load_alerts_stops_on_an_alert_of_another_split(tmp_path: Path) -> None:
    norm = _norm(tmp_path, "santos", [{"doc_id": "1", "split": "val", "@timestamp": "2022-01-24T00:00:00Z", "rule": {"id": "31101"}}])
    with pytest.raises(sf.FeasibilityMismatch, match="thuộc tập 'val'"):
        sf.load_alerts(norm, {"santos": {"1"}}, "dev")


def test_load_alerts_stops_when_a_scenario_file_is_missing(tmp_path: Path) -> None:
    with pytest.raises(sf.FeasibilityMismatch, match="không thấy"):
        sf.load_alerts(tmp_path, {"shaw": {"1"}}, "dev")


def _evidence(index: str, doc_id: str = "d1") -> dict[str, Any]:
    return {"evidence_id": "ev-1", "source": {"index": index, "doc_id": doc_id}}


def test_needed_docs_reads_alert_sources_and_ignores_cmdb_and_ti() -> None:
    cluster = {"c1": {"scenario": "shaw", "doc_ids": ["own"]}}
    ledger = {"c1": [_evidence("alerts-dev-russellmitchell", "peer"), _evidence("cmdb", "asset"), _evidence("ti", "ioc")]}
    assert sf.needed_docs(cluster, ledger, "dev") == {"shaw": {"own"}, "russellmitchell": {"peer"}}


def test_needed_docs_stops_on_an_evidence_source_of_another_split() -> None:
    cluster = {"c1": {"scenario": "shaw", "doc_ids": ["own"]}}
    with pytest.raises(sf.FeasibilityMismatch, match="không thuộc tập dev"):
        sf.needed_docs(cluster, {"c1": [_evidence("alerts-val-santos")]}, "dev")


def test_load_policies_stops_when_the_policy_version_differs_from_the_run(tmp_path: Path) -> None:
    (tmp_path / "tls_noise.yaml").write_text("version: 3\n", encoding="utf-8")
    with pytest.raises(sf.FeasibilityMismatch, match="khác run.json"):
        sf.load_policies(tmp_path, {"tls_noise": 2}, {"tls_noise"})
    assert sf.load_policies(tmp_path, {"tls_noise": 3}, {"tls_noise"})["tls_noise"]["version"] == 3


# --- POLICY_VERSION_MISMATCH là lỗi (review #222) ------------------------------------------------------


def test_policy_version_mismatch_in_any_row_stops_the_run() -> None:
    sf.reject_policy_version_mismatch([{"cluster_id": "c1", "warnings": ["NO_PLAYBOOK"]}])
    with pytest.raises(sf.FeasibilityMismatch, match="POLICY_VERSION_MISMATCH ở 1 cụm"):
        sf.reject_policy_version_mismatch([{"cluster_id": "c1", "warnings": []}, {"cluster_id": "c2", "warnings": ["POLICY_VERSION_MISMATCH"]}])


# --- audit: các điều kiện dừng trước khi dựng summary --------------------------------------------------


def _args(tmp_path: Path, *, clusters: list[dict[str, Any]], verdicts: list[dict[str, Any]], run: dict[str, Any] | None = None) -> argparse.Namespace:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "run.json").write_text(json.dumps(run or {"run_id": "r1", "split": "dev", "policy_versions": {}, "started_at": "2026-01-01T00:00:00Z"}), encoding="utf-8")
    _write_jsonl(run_dir / "verdicts.jsonl", verdicts)
    _write_jsonl(run_dir / "ledger.jsonl", [])
    return argparse.Namespace(
        split="dev", run_dir=run_dir, predictions=_write_jsonl(tmp_path / "predictions.jsonl", [{"cluster_id": "c1", "route": "tier1", "rule_applied": "default"}]),
        clusters=_write_jsonl(tmp_path / "dev_clusters.jsonl", clusters), norm_dir=tmp_path, policies_dir=tmp_path, playbooks_dir=tmp_path,
        sample=1, seed=0, out=tmp_path / "out",
    )  # fmt: skip


DEV_CLUSTER = {"cluster_id": "c1", "split": "dev", "scenario": "shaw", "doc_ids": ["d1"]}


def test_audit_stops_when_the_run_belongs_to_another_split(tmp_path: Path) -> None:
    a = _args(tmp_path, clusters=[DEV_CLUSTER], verdicts=[], run={"run_id": "r1", "split": "val", "policy_versions": {}, "started_at": "x"})
    with pytest.raises(sf.FeasibilityMismatch, match="run.json thuộc tập 'val'"):
        sf.audit(a)


def test_audit_stops_when_the_clusters_file_is_of_another_split(tmp_path: Path) -> None:
    a = _args(tmp_path, clusters=[{**DEV_CLUSTER, "split": "val"}], verdicts=[])
    with pytest.raises(SystemExit, match="không phải 'dev'"):
        sf.audit(a)


def test_audit_stops_on_a_duplicated_cluster_in_verdicts(tmp_path: Path) -> None:
    v = {"cluster_id": "c1", "run_id": "r1"}
    with pytest.raises(sf.FeasibilityMismatch, match="trùng"):
        sf.audit(_args(tmp_path, clusters=[DEV_CLUSTER], verdicts=[v, v]))


def test_audit_stops_on_a_verdict_of_another_cluster_file(tmp_path: Path) -> None:
    with pytest.raises(sf.FeasibilityMismatch, match="không có trong file cụm"):
        sf.audit(_args(tmp_path, clusters=[DEV_CLUSTER], verdicts=[{"cluster_id": "zzz", "run_id": "r1"}]))


def test_audit_stops_on_a_verdict_of_another_run(tmp_path: Path) -> None:
    with pytest.raises(sf.FeasibilityMismatch, match="verdict của run khác"):
        sf.audit(_args(tmp_path, clusters=[DEV_CLUSTER], verdicts=[{"cluster_id": "c1", "run_id": "other"}]))


def test_audit_refuses_the_test_split_flag() -> None:
    with pytest.raises(SystemExit):
        sf.main(["--split", "test", "--run-dir", "x", "--predictions", "y", "--out", "z"])
