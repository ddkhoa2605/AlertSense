"""templates/drafts/: bộ câu hỏi đích (v2, cần tool mới). Không bao giờ được nạp; phải khớp bảng đặc tả cho Dương."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from src.agents.triage.contracts import validate
from src.agents.triage.templates import TEMPLATES_DIR, load_templates
from src.tools.base import ToolContractError, spec

ROOT = Path(__file__).resolve().parents[2]
SURICATA_DRAFTS = ("dns-suricata", "suricata-sensor", "protocol-anomaly", "policy-info")
DRAFT_FILES = sorted((TEMPLATES_DIR / "drafts").glob("*.json"))
REQUESTS = (ROOT / "docs" / "template_tool_requests.md").read_text(encoding="utf-8")
ROW = re.compile(r"^\|\s*`([a-z_]+)/([a-z_]+)`\s*\|\s*`([^`]*)`\s*\|", re.MULTILINE)
REQUESTED = {(tool, tpl): {p.strip() for p in params.split(",")} for tool, tpl, params in ROW.findall(REQUESTS)}


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _questions(path: Path):
    return _load(path)["questions"]


def test_every_draft_is_covered_by_the_test() -> None:
    assert {p.stem for p in DRAFT_FILES} == {"generic", "mail-auth", "dns-suricata", "suricata-sensor", "protocol-anomaly", "policy-info"}
    assert REQUESTED, "không đọc được bảng query template mới trong docs/template_tool_requests.md"


@pytest.mark.parametrize("path", DRAFT_FILES, ids=lambda p: p.name)
def test_draft_validates_and_is_never_loaded(path: Path) -> None:
    template = _load(path)
    assert validate(template, "question_template") == []
    assert template["template_id"] == path.stem and template["status"] == "draft"
    assert all(q["approved_by"] is None for q in template["questions"])  # nháp chưa duyệt
    assert path.parent.name == "drafts" and all(t["status"] == "approved" for t in load_templates().values())


@pytest.mark.parametrize("path", DRAFT_FILES, ids=lambda p: p.name)
def test_every_query_template_exists_or_is_requested_with_the_same_params(path: Path) -> None:
    """Tool đã có thì tham số khớp `spec`; chưa có thì phải nằm trong bảng yêu cầu với đúng tập tham số (không lệch hai bên)."""
    for q in _questions(path):
        key, params = (q["tool"], q["query_template"]), set(q["params"])
        try:
            assert params == set(spec(*key).params), (path.name, q["id"], key)
        except ToolContractError:
            assert key in REQUESTED, f"{path.name} {q['id']}: {key} chưa có tool và chưa có trong docs/template_tool_requests.md"
            assert params == REQUESTED[key], f"{path.name} {q['id']}: tham số {sorted(params)} khác bảng {sorted(REQUESTED[key])}"


def test_every_requested_template_is_used_by_some_draft() -> None:
    used = {(q["tool"], q["query_template"]) for p in DRAFT_FILES for q in _questions(p)}
    unused = [k for k in REQUESTED if k not in used]
    assert unused == [], f"có trong bảng yêu cầu nhưng không draft nào dùng: {unused}"


@pytest.mark.parametrize("path", DRAFT_FILES, ids=lambda p: p.name)
def test_draft_has_benign_outcome_and_history_questions(path: Path) -> None:
    """Review 22/11: mỗi template phải có câu xác nhận lành tính và câu lịch sử triage; không có thì chỉ có thể escalate."""
    questions = _questions(path)
    assert any(q["hypothesis"] == "benign" for q in questions), "thiếu câu benign"
    assert any(q["query_template"] == "cluster_triage_history" and q["params"]["label"] == "benign" for q in questions)
    if path.stem not in ("generic", "suricata-sensor", "protocol-anomaly", "policy-info"):  # không phải rule nào cũng có máy nạn nhân có agent để hỏi kết quả
        assert any(q["required"] and q["hypothesis"] == "malicious" for q in questions), "thiếu câu kết quả (outcome) bắt buộc"


@pytest.mark.parametrize("path", DRAFT_FILES, ids=lambda p: p.name)
def test_no_interpretation_calls_absence_benign_for_malicious_questions(path: Path) -> None:
    """R22: NONE của câu malicious không bao giờ được viết là bằng chứng lành tính."""
    for q in _questions(path):
        if q["hypothesis"] == "malicious":
            assert not re.search(r"(?i)tăng khả năng (benign|lành tính)", q["interpretation"]["NONE"]), (path.name, q["id"])


def test_dns_draft_is_keyed_on_the_client_not_the_sensor_host() -> None:
    """src_ip là client; `host` của Suricata là cảm biến. Chỉ hai loại câu được dùng `host`: tìm quét mà cảm biến thấy, và so với
    cụm trước cùng khoá (rule, host, src_ip), vì khoá cụm vốn đã gồm host. Mọi câu khác theo cụm hoặc src_ip."""
    sensor_ok = {"other_scan_activity_of_source", "cluster_triage_history"}
    for q in _questions(TEMPLATES_DIR / "drafts" / "dns-suricata.json"):
        if q["query_template"] not in sensor_ok:
            assert "$cluster.key.host" not in q["params"].values(), (q["id"], "host là cảm biến")


@pytest.mark.parametrize(
    "path", sorted(TEMPLATES_DIR.rglob("*.json")), ids=lambda p: str(p.relative_to(TEMPLATES_DIR)))
def test_no_template_finds_the_cluster_itself_through_a_rule_id_trick(path: Path) -> None:
    """Review suricata-sensor: truyền rule_id hằng (ví dụ "0") để tắt cơ chế loại trừ làm câu hỏi tự tìm thấy chính cụm.
    Loại trừ phải theo cụm (cluster_id), không theo rule_id: rule 86601 là rule của cả chữ ký Nmap."""
    for q in _questions(path):
        if q["query_template"] == "same_source_scan_alerts":
            assert q["params"]["rule_id"] == "$cluster.key.rule_id", (path.name, q["id"], q["params"]["rule_id"])
            assert path.stem not in SURICATA_DRAFTS, (
                path.name, q["id"], "template Suricata phải dùng other_scan_activity_of_source")


def test_suricata_scan_question_excludes_the_cluster_by_id() -> None:
    for name in SURICATA_DRAFTS:
        qs = [q for q in _questions(TEMPLATES_DIR / "drafts" / f"{name}.json")
              if q["query_template"] == "other_scan_activity_of_source"]
        assert qs and all(q["params"]["cluster_id"] == "$cluster.cluster_id" and "rule_id" not in q["params"]
                          for q in qs), name
    assert {n for n in SURICATA_DRAFTS if any(
        q["query_template"] == "other_scan_activity_of_source" for q in _questions(TEMPLATES_DIR / "drafts" / f"{n}.json"))
    } == set(SURICATA_DRAFTS)


def test_mail_templates_exclude_the_dovecot_success_rule() -> None:
    """9701 là đăng nhập thành công, không có src_ip / user: không thuộc template đăng nhập thất bại."""
    for folder in (TEMPLATES_DIR, TEMPLATES_DIR / "drafts"):
        assert "9701" not in _load(folder / "mail-auth.json")["applies_to"]["rule_ids"]


def test_active_templates_do_not_depend_on_unbuilt_tools() -> None:
    """Bản đang chạy chỉ dùng query template có thật (đã kiểm khi nạp) và không có câu nào bắt buộc."""
    for path in sorted(TEMPLATES_DIR.glob("*.json")):
        for q in _questions(path):
            assert (q["tool"], q["query_template"]) not in REQUESTED, (path.name, q["id"])
            assert q["required"] is False, (path.name, q["id"], "câu bắt buộc chỉ đặt khi trường có ở mọi rule của template")
