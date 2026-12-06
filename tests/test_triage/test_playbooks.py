"""Playbook thật `playbooks/*.yaml` (D13, S3a): hợp lệ với policy hiện hành, chưa review thì không sinh INTERPRETATION."""

from __future__ import annotations

import pytest
import yaml

from src.agents.triage.summary.playbook import PLAYBOOKS_DIR, check_playbook, load_playbook

FAMILIES = sorted(p.stem for p in (PLAYBOOKS_DIR.parent / "policies").glob("*.yaml"))  # mỗi policy phải có playbook


def _policy(name: str) -> dict:
    return yaml.safe_load((PLAYBOOKS_DIR.parent / "policies" / f"{name}.yaml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", [*FAMILIES, "generic"])
def test_playbook_valid_against_policy(name):
    playbook = load_playbook(name)
    assert playbook is not None
    policy = None if name == "generic" else _policy(name)
    assert check_playbook(playbook, policy=policy) == []


@pytest.mark.parametrize("name", [*FAMILIES, "generic"])
def test_playbook_reviewer_is_null_or_a_name(name):
    reviewer = load_playbook(name)["reviewed_by"]
    assert reviewer is None or (isinstance(reviewer, str) and reviewer.strip())
