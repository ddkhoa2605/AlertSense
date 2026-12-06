"""compare-models: so model–model theo cụm; chỉ đọc kết quả đã chạy."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.evaluation import compare_models as cm
from src.evaluation.__main__ import main
from src.evaluation.harness import Truth


def row(cid: str, label: str = "NEEDS_EVIDENCE", close: bool = False, slots: dict | None = None, **extra) -> dict:
    base = {"cluster_id": cid, "rule_id": "86601", "label": label, "priority": None, "close_suggestion": close, "route": "queue", "rule_applied": "r", "verifier": "pass",
            "downgraded_from": None, "family": "infra_noise", "has_template": None, "slots": slots or {}, "latency_ms": 10, "cost_usd": 0.001, "alert_count": 3}
    base.update(extra)
    return base


def make_run(tmp: Path, name: str, rows: list[dict], extractor: dict | None = None, verdicts: list[dict] | None = None) -> str:
    d = tmp / name
    (d / "run" / "r1").mkdir(parents=True)
    (d / "predictions.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    (d / "extractor.json").write_text(json.dumps(extractor or {"mode": "deterministic", "provider": None, "model": None, "classifier": {"mode": "off", "enabled": False}}), encoding="utf-8")
    if verdicts is not None:
        (d / "run" / "r1" / "verdicts.jsonl").write_text("\n".join(json.dumps(v) for v in verdicts), encoding="utf-8")
    return f"{name}={d}"


LLM = {"mode": "llm-checked", "provider": "anthropic", "model": "claude-haiku-5-5", "llm_calls": 12, "failed_calls": 1, "disagreements": 3, "seconds": 9.5, "classifier": {"mode": "on", "enabled": True, "model": "claude-haiku-5-5"}}
LLM2 = {**LLM, "provider": "openai", "model": "gpt-6-luna", "llm_calls": 14, "disagreements": 5}


def test_identical_runs_agree_completely_and_flag_no_llm(tmp_path: Path) -> None:
    rows = [row("c1"), row("c2", "FP", True)]
    a, b = make_run(tmp_path, "a", rows), make_run(tmp_path, "b", rows)
    md, result = cm.run_compare_models([a, b], tmp_path / "out")
    assert result["pairs"][0]["agree_all"] == 2 and result["differences"] == [] and result["close_disagreements"] == []
    text = md.read_text(encoding="utf-8")
    assert "Không lần chạy nào gọi LLM" in text
    assert (tmp_path / "out" / "compare_models.jsonl").read_text(encoding="utf-8") == ""


def test_label_close_and_slot_differences_are_reported_per_cluster(tmp_path: Path) -> None:
    a = make_run(tmp_path, "haiku", [row("c1", "FP", True, {"s": "NONE"}), row("c2", "NEEDS_EVIDENCE"), row("c3")], LLM)
    b = make_run(tmp_path, "luna", [row("c1", "NEEDS_EVIDENCE", False, {"s": "FOUND"}), row("c2", "NEEDS_EVIDENCE"), row("c3")], LLM2)
    md, result = cm.run_compare_models([a, b], tmp_path / "out")
    diffs = {d["cluster_id"]: d for d in result["differences"]}
    assert set(diffs) == {"c1"}
    fields = diffs["c1"]["pairs"]["haiku vs luna"]["fields"]
    assert fields["label"] == ["FP", "NEEDS_EVIDENCE"] or fields["label"] == ("FP", "NEEDS_EVIDENCE")
    assert "close_suggestion" in fields and fields["slots"]["s"] in (["NONE", "FOUND"], ("NONE", "FOUND"))
    pair = result["pairs"][0]
    assert pair["agree_label"] == 2 and pair["label_transitions"] == {"FP->NEEDS_EVIDENCE": 1}
    assert [r["cluster_id"] for r in result["close_disagreements"]] == ["c1"]
    assert result["runs"][0]["provider"] == "anthropic" and result["runs"][1]["model"] == "gpt-6-luna" and result["runs"][1]["disagreements"] == 5
    text = md.read_text(encoding="utf-8")
    assert "gpt-6-luna" in text and "Không lần chạy nào gọi LLM" not in text


def test_summary_inputs_differ_only_when_verdict_content_differs(tmp_path: Path) -> None:
    same_pred = [row("c1"), row("c2")]
    va = [{"cluster_id": "c1", "label": "NEEDS_EVIDENCE", "fact_slots": {"s": {"value": "NONE", "evidence": ["ev-1"]}}, "ne_reason": None},
          {"cluster_id": "c2", "label": "NEEDS_EVIDENCE", "fact_slots": {"s": {"value": "NONE", "evidence": ["ev-2"]}}, "ne_reason": None}]
    vb = [{**va[0], "fact_slots": {"s": {"value": "NONE", "evidence": ["ev-1", "ev-9"]}}}, va[1]]  # cùng giá trị slot, khác bằng chứng
    a, b = make_run(tmp_path, "a", same_pred, verdicts=va), make_run(tmp_path, "b", same_pred, verdicts=vb)
    _, result = cm.run_compare_models([a, b], tmp_path / "out")
    assert [d["cluster_id"] for d in result["differences"]] == ["c1"]
    entry = result["differences"][0]["pairs"]["a vs b"]
    assert entry["summary_inputs_differ"] is True and entry["fields"] == {}
    assert result["pairs"][0]["summary_inputs_same"] == 1


def test_three_models_make_three_pairs(tmp_path: Path) -> None:
    runs = [make_run(tmp_path, n, [row("c1", lab)]) for n, lab in (("a", "FP"), ("b", "TP"), ("c", "FP"))]
    _, result = cm.run_compare_models(runs, tmp_path / "out")
    assert [(p["a"], p["b"], p["agree_label"]) for p in result["pairs"]] == [("a", "b", 0), ("a", "c", 1), ("b", "c", 0)]


def test_only_common_clusters_are_compared(tmp_path: Path) -> None:
    a, b = make_run(tmp_path, "a", [row("c1"), row("c2")]), make_run(tmp_path, "b", [row("c1"), row("c3")])
    _, result = cm.run_compare_models([a, b], tmp_path / "out")
    assert result["common_clusters"] == 1 and result["only_in_some"] == 2


def test_truth_scoring_shows_attack_suggested_closed_per_model(tmp_path: Path, monkeypatch) -> None:
    truth = {"c1": Truth("c1", "86601", "MALICIOUS", ("dirb",)), "c2": Truth("c2", "86601", "BENIGN", ())}
    monkeypatch.setattr(cm, "load_truth", lambda split: truth)
    a = make_run(tmp_path, "safe", [row("c1", "TP"), row("c2", "FP", True)])
    b = make_run(tmp_path, "risky", [row("c1", "FP", True), row("c2", "FP", True)])
    _, result = cm.run_compare_models([a, b], tmp_path / "out", split="dev")
    safe, risky = result["runs"]
    assert safe["attack_suggested_closed"] == [] and risky["attack_suggested_closed"] == ["c1"]
    assert safe["safety"]["recall_tp"] == (1, 1) and risky["safety"]["fn_attack_closed_as_FP_or_BTP"] == 1
    text = (tmp_path / "out" / "compare_models.md").read_text(encoding="utf-8")
    assert "Tấn công bị gợi ý đóng" in text and "| risky |" in text
    assert result["close_disagreements"][0]["truth"] == "MALICIOUS"


def test_test_split_is_locked(tmp_path: Path) -> None:
    a, b = make_run(tmp_path, "a", [row("c1")]), make_run(tmp_path, "b", [row("c1")])
    with pytest.raises(SystemExit):
        cm.run_compare_models([a, b], tmp_path / "out", split="test")


@pytest.mark.parametrize("bad", [["only=x"], ["a=x", "a=y"], ["noequals", "b=y"], ["=x", "b=y"]])
def test_bad_arguments_are_rejected(tmp_path: Path, bad: list[str]) -> None:
    with pytest.raises(cm.CompareModelsError):
        cm.run_compare_models(bad, tmp_path / "out")


def test_missing_predictions_is_a_clear_error(tmp_path: Path) -> None:
    a = make_run(tmp_path, "a", [row("c1")])
    (tmp_path / "empty").mkdir()
    with pytest.raises(cm.CompareModelsError, match="predictions.jsonl"):
        cm.run_compare_models([a, f"b={tmp_path / 'empty'}"], tmp_path / "out")


def test_cli_subcommand_writes_files_and_exits_zero(tmp_path: Path, capsys) -> None:
    a, b = make_run(tmp_path, "a", [row("c1", "FP", True)], LLM), make_run(tmp_path, "b", [row("c1")], LLM2)
    out = tmp_path / "o"
    assert main(["compare-models", "--run", a, "--run", b, "--out", str(out)]) == 0
    assert "So sánh model" in capsys.readouterr().out
    assert (out / "compare_models.json").exists() and json.loads((out / "compare_models.jsonl").read_text(encoding="utf-8").splitlines()[0])["cluster_id"] == "c1"
    with pytest.raises(SystemExit):
        main(["compare-models", "--run", "only=x"])
