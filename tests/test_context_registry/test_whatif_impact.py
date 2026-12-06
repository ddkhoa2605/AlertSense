"""scripts/whatif_impact.py: tác động theo cụm legacy vs whatif."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from src.evaluation.harness import Truth

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "whatif_impact.py"
spec = importlib.util.spec_from_file_location("whatif_impact", SCRIPT)
mod = importlib.util.module_from_spec(spec)
sys.modules["whatif_impact"] = mod
spec.loader.exec_module(mod)


def row(cid: str, label: str, close: bool = False, family: str = "infra_noise") -> dict:
    return {"cluster_id": cid, "rule_id": "86601", "label": label, "priority": None, "close_suggestion": close, "route": "queue", "rule_applied": "r", "verifier": "pass",
            "downgraded_from": None, "family": family, "has_template": None, "slots": {}, "latency_ms": 1, "cost_usd": 0.0, "alert_count": 1}


def make(tmp: Path, name: str, rows: list[dict], whatif: bool = False) -> Path:
    d = tmp / name
    d.mkdir()
    (d / "predictions.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    if whatif:
        (d / "context_mode.json").write_text(json.dumps({"mode": "CONTEXT_APPROVAL_WHAT_IF", "verdicts_changed_by_registry": True}), encoding="utf-8")
    return d


def test_counts_transitions_and_family(tmp_path: Path) -> None:
    legacy = make(tmp_path, "l", [row("c1", "NEEDS_EVIDENCE"), row("c2", "NEEDS_EVIDENCE"), row("c3", "FP", True), row("c4", "NEEDS_EVIDENCE", family="tls_noise")])
    whatif = make(tmp_path, "w", [row("c1", "FP", True), row("c2", "NEEDS_EVIDENCE"), row("c3", "FP", True), row("c4", "BTP", True, family="tls_noise")], whatif=True)
    r = mod.analyze(mod.load(legacy), mod.load(whatif))
    assert r["clusters"] == 4 and r["changed"] == 2
    assert r["needs_evidence"] == {"legacy": 3, "whatif": 1} and r["close_suggestions"] == {"legacy": 1, "whatif": 3}
    assert r["transitions"] == {"NEEDS_EVIDENCE->FP +đóng": 1, "NEEDS_EVIDENCE->BTP +đóng": 1}
    assert r["by_family"]["tls_noise"] == {"clusters": 1, "changed": 1, "slot_changed": 0}
    text = mod.render(r)
    assert "CẬN TRÊN GIẢ ĐỊNH" in text and "NEEDS_EVIDENCE: 3 → 1 (-2)" in text


def test_safety_shows_attack_closed_only_in_whatif(tmp_path: Path, monkeypatch) -> None:
    truth = {"c1": Truth("c1", "86601", "MALICIOUS", ("dirb",)), "c2": Truth("c2", "86601", "BENIGN", ())}
    monkeypatch.setattr(mod, "load_truth", lambda split: truth)
    legacy = make(tmp_path, "l", [row("c1", "NEEDS_EVIDENCE"), row("c2", "NEEDS_EVIDENCE")])
    whatif = make(tmp_path, "w", [row("c1", "FP", True), row("c2", "FP", True)], whatif=True)
    r = mod.analyze(mod.load(legacy), mod.load(whatif), "dev")
    assert r["safety"]["legacy"]["attack_suggested_closed"] == [] and r["safety"]["whatif"]["attack_suggested_closed"] == ["c1"]
    assert "PHẢI là 0" in mod.render(r)


def test_rejects_non_whatif_dir_and_missing_files(tmp_path: Path) -> None:
    plain = make(tmp_path, "p", [row("c1", "FP")])
    with pytest.raises(mod.WhatIfError, match="context_mode"):
        mod.check_whatif_dir(plain)
    shadow = make(tmp_path, "s", [row("c1", "FP")])
    (shadow / "context_mode.json").write_text(json.dumps({"mode": "AIT_ADS_ONLY", "verdicts_changed_by_registry": False}), encoding="utf-8")
    with pytest.raises(mod.WhatIfError, match="whatif"):
        mod.check_whatif_dir(shadow)
    with pytest.raises(mod.WhatIfError):
        mod.load(tmp_path / "none")
    with pytest.raises(mod.WhatIfError, match="chung"):
        mod.analyze({"a": mod.load(plain)["c1"]}, {"b": mod.load(plain)["c1"]})


def test_test_split_is_locked(tmp_path: Path) -> None:
    a, b = make(tmp_path, "a", [row("c1", "FP")]), make(tmp_path, "b", [row("c1", "FP")], whatif=True)
    with pytest.raises(SystemExit):
        mod.analyze(mod.load(a), mod.load(b), "test")


def test_cli_writes_files(tmp_path: Path, capsys) -> None:
    a = make(tmp_path, "a", [row("c1", "NEEDS_EVIDENCE")])
    b = make(tmp_path, "b", [row("c1", "FP", True)], whatif=True)
    assert mod.main([str(a), str(b)]) == 0
    assert "CẬN TRÊN GIẢ ĐỊNH" in capsys.readouterr().out
    assert json.loads((b / "whatif_impact.jsonl").read_text(encoding="utf-8").splitlines()[0])["cluster_id"] == "c1"
    plain = make(tmp_path, "p", [row("c1", "FP")])
    with pytest.raises(mod.WhatIfError):
        mod.main([str(a), str(plain)])


def test_slot_flips_are_reported_even_when_label_does_not_change(tmp_path: Path) -> None:
    legacy = make(tmp_path, "l", [{**row("c1", "NEEDS_EVIDENCE"), "slots": {"cluster_unverified_noise": "FOUND", "observation_coverage": "UNRESOLVED"}}])
    whatif = make(tmp_path, "w", [{**row("c1", "NEEDS_EVIDENCE"), "slots": {"cluster_unverified_noise": "NONE", "observation_coverage": "UNRESOLVED"}}], whatif=True)
    r = mod.analyze(mod.load(legacy), mod.load(whatif))
    assert r["changed"] == 0 and r["slot_changed_clusters"] == 1
    assert r["slot_flips"] == [{"family": "infra_noise", "slot": "cluster_unverified_noise", "from": "FOUND", "to": "NONE", "clusters": 1}]
    assert r["by_family"]["infra_noise"] == {"clusters": 1, "slot_changed": 1}
    assert "Slot đổi giá trị" in mod.render(r)
