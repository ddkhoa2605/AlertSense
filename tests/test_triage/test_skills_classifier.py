"""7b.1: skill đi vào system prompt và hash của Classifier khi bật cờ (tách khỏi test_skills.py để commit skill không phụ thuộc classifier)."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.agents.prompts import load_prompt
from src.agents.triage import skills as skills_mod
from src.agents.triage.classifier import SYSTEM_PROMPT as CLASSIFIER_PROMPT
from src.agents.triage.classifier import classifier_prompt_hashes, classify_out_of_family
from tests.test_triage.test_classifier import CLUSTER, RUN_ID, _ledger
from tests.test_triage.test_skills import SpyLLM, _write_skill


@pytest.fixture
def skills_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "skills"
    root.mkdir()
    monkeypatch.setattr(skills_mod, "SKILLS_DIR", root)
    return root


def test_classifier_prompt_and_hashes_follow_the_flag(skills_dir: Path) -> None:
    _write_skill(skills_dir, "out_of_family_classify", applies_to=["classifier"], body="HẠ_CONFIDENCE")
    planned, ledger = _ledger()
    off, on = SpyLLM(), SpyLLM()
    classify_out_of_family(CLUSTER, planned, ledger, off, run_id=RUN_ID, skills=False)
    classify_out_of_family(CLUSTER, planned, ledger, on, run_id=RUN_ID, skills=True)
    assert off.systems[0] == load_prompt(CLASSIFIER_PROMPT)
    assert on.systems[0].startswith(load_prompt(CLASSIFIER_PROMPT)) and "HẠ_CONFIDENCE" in on.systems[0]
    assert "skills/out_of_family_classify" not in classifier_prompt_hashes(skills=False)
    assert "skills/out_of_family_classify" in classifier_prompt_hashes(skills=True)
