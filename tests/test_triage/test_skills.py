"""7b.1: bộ nạp skill (prompts/skills/<tên>/) và cờ --skills / TRIAGE_SKILLS. Bật cờ thì system prompt chứa skill, tắt thì
giống hệt hiện tại; hash từng skill đi vào run.json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from src.agents.prompts import load_prompt
from src.agents.triage import skills as skills_mod
from src.agents.triage.llm_clients import LLMReply
from src.agents.triage.llm_facts import SYSTEM_PROMPT as EXTRACTOR_PROMPT
from src.agents.triage.llm_facts import LLMFactExtractor
from src.agents.triage.skills import SkillError, load_skill, load_skills, render_skills, skill_hashes, skills_enabled


def _write_skill(root: Path, name: str, *, applies_to=("fact_extractor",), slots=None, body="Quy trình từng bước.",
                 examples=({"ledger": "a", "answer": "NMAP"},), approved_by="khoa", version=1) -> Path:
    d = root / name
    d.mkdir(parents=True)
    meta: dict[str, Any] = {"applies_to": list(applies_to), "version": version, "approved_by": approved_by}
    if slots is not None:
        meta["slots"] = list(slots)
    (d / "meta.yaml").write_text(yaml.safe_dump(meta), encoding="utf-8")
    (d / "SKILL.md").write_text(body, encoding="utf-8")
    (d / "examples.jsonl").write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in examples), encoding="utf-8")
    return d


@pytest.fixture
def skills_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "skills"
    root.mkdir()
    monkeypatch.setattr(skills_mod, "SKILLS_DIR", root)
    return root


# --- Nạp --------------------------------------------------------------------------------------------------------


def test_load_skill_reads_meta_body_examples_and_hash(skills_dir: Path) -> None:
    _write_skill(skills_dir, "slot_from_ledger", slots=["scanner_signature"], body="Chọn giá trị trong danh sách cho phép.")
    s = load_skill("slot_from_ledger")
    assert (s.name, s.version, s.approved_by, s.applies_to, s.slots) == (
        "slot_from_ledger", 1, "khoa", ("fact_extractor",), ("scanner_signature",))
    assert s.examples == ({"ledger": "a", "answer": "NMAP"},)
    assert s.body == "Chọn giá trị trong danh sách cho phép."
    assert len(s.sha256) == 64


def test_hash_changes_when_any_file_changes(skills_dir: Path) -> None:
    d = _write_skill(skills_dir, "cite_evidence")
    before = load_skill("cite_evidence").sha256
    (d / "SKILL.md").write_text("Nội dung khác.", encoding="utf-8")
    assert load_skill("cite_evidence").sha256 != before


@pytest.mark.parametrize("kwargs, match", [
    ({"approved_by": ""}, "approved_by"),
    ({"applies_to": ["fact_extractor", "nope"]}, "applies_to"),
    ({"applies_to": []}, "applies_to"),
    ({"version": 0}, "version"),
    ({"examples": [{"i": n} for n in range(9)]}, "ví dụ"),
    ({"body": "  "}, "SKILL.md"),
])
def test_invalid_skill_is_rejected(skills_dir: Path, kwargs: dict[str, Any], match: str) -> None:
    _write_skill(skills_dir, "bad", **kwargs)
    with pytest.raises(SkillError, match=match):
        load_skill("bad")


def test_missing_skill_and_bad_example_line(skills_dir: Path) -> None:
    with pytest.raises(SkillError, match="không có skill"):
        load_skill("ghost")
    d = _write_skill(skills_dir, "broken")
    (d / "examples.jsonl").write_text("{not json}\n", encoding="utf-8")
    with pytest.raises(SkillError, match="examples.jsonl"):
        load_skill("broken")


def test_skill_name_cannot_escape_the_directory(skills_dir: Path) -> None:
    with pytest.raises(SkillError, match="tên skill"):
        load_skill("../etc")


def test_load_skills_returns_all_valid_directories(skills_dir: Path) -> None:
    _write_skill(skills_dir, "b_skill")
    _write_skill(skills_dir, "a_skill")
    (skills_dir / "README.md").write_text("không phải skill", encoding="utf-8")
    assert list(load_skills()) == ["a_skill", "b_skill"]


# --- Ghép vào prompt --------------------------------------------------------------------------------------------


def test_render_filters_by_task_and_slot(skills_dir: Path) -> None:
    _write_skill(skills_dir, "everywhere", applies_to=["fact_extractor", "classifier"], body="CHUNG")
    _write_skill(skills_dir, "only_scanner", slots=["scanner_signature"], body="RIÊNG_SCANNER")
    _write_skill(skills_dir, "only_classifier", applies_to=["classifier"], body="RIÊNG_CLASSIFIER")
    text = render_skills("fact_extractor", "scanner_signature")
    assert "CHUNG" in text and "RIÊNG_SCANNER" in text and "RIÊNG_CLASSIFIER" not in text
    assert "RIÊNG_SCANNER" not in render_skills("fact_extractor", "scan_breadth")
    assert "RIÊNG_CLASSIFIER" in render_skills("classifier")


def test_render_is_empty_without_matching_skills(skills_dir: Path) -> None:
    assert render_skills("fact_extractor", "scanner_signature") == ""


def test_render_includes_examples_and_is_deterministic(skills_dir: Path) -> None:
    _write_skill(skills_dir, "b", examples=[{"ledger": "x", "answer": "WPSCAN"}])
    _write_skill(skills_dir, "a")
    first = render_skills("fact_extractor", "s")
    assert first == render_skills("fact_extractor", "s")
    assert first.index("## Skill: a") < first.index("## Skill: b") and '"answer": "WPSCAN"' in first


def test_skill_hashes_are_keyed_by_skill_name(skills_dir: Path) -> None:
    _write_skill(skills_dir, "slot_from_ledger")
    _write_skill(skills_dir, "for_classifier", applies_to=["classifier"])
    assert skill_hashes("fact_extractor") == {"skills/slot_from_ledger": load_skill("slot_from_ledger").sha256}


# --- Cờ ---------------------------------------------------------------------------------------------------------


def test_skills_enabled_override_beats_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    from src.config import get_settings

    assert skills_enabled(True) is True and skills_enabled(False) is False
    monkeypatch.setattr(get_settings(), "triage_skills", "on")
    assert skills_enabled(None) is True and skills_enabled(False) is False


# --- Tích hợp với Fact Extractor (Classifier: test_skills_classifier.py) -----------------------------------------------------------------


class SpyLLM:
    provider, model, effort = "fake", "fake-model", None
    price_input_per_mtok = price_output_per_mtok = 0.0

    def __init__(self) -> None:
        self.systems: list[str] = []

    def __call__(self, system: str, user: str, schema: Any) -> LLMReply:
        self.systems.append(system)
        return LLMReply(text="{}", model="fake-model", stop_reason="end_turn")


def _ask(extractor: LLMFactExtractor) -> str:
    from src.agents.triage.llm_facts import Group
    from src.agents.triage.planner import PlannedQuestion

    q = PlannedQuestion("web_scan#q1", "Có dấu vết công cụ quét không?", True, "scanner_signature", "log_search",
                        "scanner_signature_in_cluster", {"cluster_id": "cl-shaw-1"}, (), None)
    g = Group("ev-0001", "user_agent", "Nmap", True, 1, {"evidence_id": "ev-0001"})
    extractor._ask(q, [g], {"description": "d", "values": ["NMAP", "NONE"]})
    return extractor.llm.systems[-1]


def test_extractor_prompt_unchanged_when_flag_off_and_contains_skill_when_on(skills_dir: Path) -> None:
    _write_skill(skills_dir, "slot_from_ledger", slots=["scanner_signature"], body="DÙNG_ĐÚNG_GIÁ_TRỊ")
    off, on = LLMFactExtractor(SpyLLM(), skills=False), LLMFactExtractor(SpyLLM(), skills=True)
    assert _ask(off) == load_prompt(EXTRACTOR_PROMPT)  # giống hệt hiện tại
    prompt = _ask(on)
    assert prompt.startswith(load_prompt(EXTRACTOR_PROMPT)) and "DÙNG_ĐÚNG_GIÁ_TRỊ" in prompt


def test_extractor_prompt_hashes_include_skills_only_when_on(skills_dir: Path) -> None:
    _write_skill(skills_dir, "slot_from_ledger")
    assert set(LLMFactExtractor(SpyLLM(), skills=False).prompt_hashes()) == {
        "fact_extractor.md", "fact_extractor_user.md"}
    assert "skills/slot_from_ledger" in LLMFactExtractor(SpyLLM(), skills=True).prompt_hashes()
