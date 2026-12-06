"""Investigation Summary (D13): báo cáo điều tra chỉ đọc, dựng tất định sau verdict + routing. Xem builder.py."""

from src.agents.triage.summary.builder import BUILDER_VERSION, SummaryContractError, build_summary
from src.agents.triage.summary.markdown import render_markdown
from src.agents.triage.summary.playbook import check_playbook, load_playbook

__all__ = ["BUILDER_VERSION", "SummaryContractError", "build_summary", "check_playbook", "load_playbook", "render_markdown"]
