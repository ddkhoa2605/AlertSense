"""In tiếng Việt ra pipe / file trên Windows không được sập (cp1252), và log không được làm sai lệch terminal."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from src.agents.triage.report import safe_text, use_utf8_output

ROOT = Path(__file__).resolve().parents[2]


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    env["PYTHONPATH"] = str(ROOT)
    return env


def test_cli_help_survives_a_pipe_without_utf8_settings() -> None:
    """Ca lỗi thật: `python -m src.agents.triage run --help > file` trên Windows báo UnicodeEncodeError."""
    done = subprocess.run(
        [sys.executable, "-m", "src.agents.triage", "run", "--help"],
        capture_output=True, env=_clean_env(), cwd=ROOT, timeout=60,
    )
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")[-400:]
    assert "cluster_id" in done.stdout.decode("utf-8")


def test_demo_help_survives_a_pipe_without_utf8_settings() -> None:
    done = subprocess.run(
        [sys.executable, "scripts/demo_run.py", "--help"], capture_output=True, env=_clean_env(), cwd=ROOT, timeout=60
    )
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")[-400:]
    assert "--sweep" in done.stdout.decode("utf-8")


def test_use_utf8_output_tolerates_streams_without_reconfigure(monkeypatch) -> None:
    class Plain:  # luồng giả như của pytest
        pass

    monkeypatch.setattr(sys, "stdout", Plain())
    monkeypatch.setattr(sys, "stderr", Plain())
    use_utf8_output()  # không raise


def test_safe_text_strips_control_characters_and_truncates() -> None:
    assert "\x1b" not in safe_text("a\x1b[2Jb\x07c\x9bd")
    assert safe_text("x" * 500, 20).endswith("…") and len(safe_text("x" * 500, 20)) == 20
    assert safe_text("Mozilla/5.0 (tiếng Việt)") == "Mozilla/5.0 (tiếng Việt)"  # chữ có dấu giữ nguyên
