"""A2.1: template câu hỏi cho rule ngoài family (templates/*.json): nạp, kiểm, chọn theo cụm."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from src.agents.triage.contracts import validate
from src.agents.triage.templates import (
    TEMPLATES_DIR,
    TemplateError,
    load_template,
    load_templates,
    select_template,
)
from src.tools.base import spec

ALL_FILES = sorted(TEMPLATES_DIR.glob("*.json"))


def _tpl(template_id: str, applies_to: dict[str, Any], *, status: str = "approved") -> dict[str, Any]:
    return {
        "schema_version": "1", "template_id": template_id, "version": 1, "status": status, "applies_to": applies_to,
        "questions": [{
            "id": "q1", "text": "Cùng nguồn có alert quét ở host này không?", "required": True,
            "tool": "related_alerts", "query_template": "scan_alerts_before_on_host",
            "params": {"host": "$cluster.key.host", "before": "$cluster.first_ts", "window": "60m"},
            "hypothesis": "malicious", "interpretation": {"FOUND": "Tăng khả năng TP", "NONE": "Giảm khả năng TP"},
            "provenance": "llm_draft", "approved_by": "khoa" if status == "approved" else None,
        }],
    }


def _dir(tmp_path: Path, *templates: dict[str, Any]) -> Path:
    for t in templates:
        (tmp_path / f"{t['template_id']}.json").write_text(json.dumps(t), encoding="utf-8")
    return tmp_path


def _cluster(rule_id: str, signatures: list[str] | None = None) -> dict[str, Any]:
    return {"cluster_id": "cl-shaw-1", "key": {"rule_id": rule_id, "host": "HOST_001", "src_ip": None},
            "suricata_signatures": signatures or []}


# --- Tệp thật trong templates/ ----------------------------------------------------------------


@pytest.mark.parametrize("path", ALL_FILES, ids=lambda p: p.name)
def test_every_template_validates(path: Path) -> None:
    """Mọi file (kể cả bản nháp chưa duyệt) đúng hợp đồng, và mọi câu hỏi gọi query template có thật với đúng tham số."""
    template = json.loads(path.read_text(encoding="utf-8"))
    assert validate(template, "question_template") == []
    assert template["template_id"] == path.stem
    for q in template["questions"]:
        assert set(q["params"]) == set(spec(q["tool"], q["query_template"]).params), (path.name, q["id"])


def test_shipped_templates_load_without_conflict() -> None:
    load_templates()  # không raise: không trùng khóa, tối đa một generic


# --- Nạp --------------------------------------------------------------------------------------


def test_load_skips_unapproved_and_nested(tmp_path: Path) -> None:
    _dir(tmp_path, _tpl("tpl-ok", {"rule_ids": ["9701"], "generic": False}),
         _tpl("tpl-draft", {"rule_ids": ["9705"], "generic": False}, status="draft"))
    (tmp_path / "drafts").mkdir()
    (tmp_path / "drafts" / "tpl-nested.json").write_text(
        json.dumps(_tpl("tpl-nested", {"rule_ids": ["9751"], "generic": False})), encoding="utf-8")
    assert set(load_templates(tmp_path)) == {"tpl-ok"}


def test_broken_draft_or_retired_at_root_does_not_break_loading(tmp_path: Path) -> None:
    """Bản nháp đang viết dở (sai schema) ở gốc templates/ không được làm triage qua API trả 503."""
    _dir(tmp_path, _tpl("tpl-ok", {"rule_ids": ["9701"], "generic": False}))
    broken = _tpl("tpl-draft", {"rule_ids": ["9705"], "generic": False}, status="draft")
    del broken["questions"][0]["interpretation"]
    (tmp_path / "tpl-draft.json").write_text(json.dumps(broken), encoding="utf-8")
    (tmp_path / "tpl-retired.json").write_text(json.dumps({"template_id": "tpl-retired", "status": "retired"}), encoding="utf-8")
    assert set(load_templates(tmp_path)) == {"tpl-ok"}


def test_file_without_a_valid_status_is_treated_as_unapproved(tmp_path: Path) -> None:
    _dir(tmp_path, _tpl("tpl-ok", {"rule_ids": ["9701"], "generic": False}))
    (tmp_path / "no-status.json").write_text(json.dumps({"template_id": "x"}), encoding="utf-8")
    assert set(load_templates(tmp_path)) == {"tpl-ok"}


@pytest.mark.parametrize("content", ["{không phải json", "[1, 2]"])
def test_unreadable_or_non_object_file_is_an_error(tmp_path: Path, content: str) -> None:
    """Không biết là nháp hay bản đã duyệt thì không được lặng lẽ bỏ qua."""
    (tmp_path / "weird.json").write_text(content, encoding="utf-8")
    with pytest.raises(TemplateError, match="weird.json"):
        load_templates(tmp_path)


def test_load_rejects_invalid_template(tmp_path: Path) -> None:
    bad = _tpl("tpl-bad", {"rule_ids": ["9701"], "generic": False})
    del bad["questions"][0]["interpretation"]
    with pytest.raises(TemplateError, match="tpl-bad"):
        load_templates(_dir(tmp_path, bad))


def test_load_rejects_conflict_on_same_key(tmp_path: Path) -> None:
    with pytest.raises(TemplateError, match="9701"):
        load_templates(_dir(tmp_path, _tpl("tpl-a", {"rule_ids": ["9701"], "generic": False}),
                            _tpl("tpl-b", {"rule_ids": ["9701", "9705"], "generic": False})))


def test_load_rejects_unknown_query_template(tmp_path: Path) -> None:
    bad = _tpl("tpl-bad", {"rule_ids": ["9701"], "generic": False})
    bad["questions"][0]["query_template"] = "does_not_exist"
    with pytest.raises(TemplateError, match="does_not_exist"):
        load_templates(_dir(tmp_path, bad))


# --- Chọn -------------------------------------------------------------------------------------


def test_select_template_by_rule_id(tmp_path: Path) -> None:
    templates = load_templates(_dir(tmp_path, _tpl("tpl-mail", {"rule_ids": ["9701", "9705"], "generic": False})))
    assert select_template(_cluster("9705"), templates)["template_id"] == "tpl-mail"
    assert select_template(_cluster("2501"), templates) is None


def test_select_prefers_signature_then_rule_then_generic(tmp_path: Path) -> None:
    templates = load_templates(_dir(
        tmp_path,
        _tpl("tpl-dns", {"suricata_signatures": ["DNS Query"], "generic": False}),
        _tpl("tpl-86601", {"rule_ids": ["86601"], "generic": False}),
        _tpl("tpl-any", {"generic": True}),
    ))
    assert select_template(_cluster("86601", ["ET INFO Observed DNS Query to .cloud TLD"]), templates)["template_id"] == "tpl-dns"
    assert select_template(_cluster("86601", ["SURICATA TLS invalid record"]), templates)["template_id"] == "tpl-86601"
    assert select_template(_cluster("2501"), templates)["template_id"] == "tpl-any"


def test_suricata_never_falls_back_to_generic(tmp_path: Path) -> None:
    """host của Suricata là cảm biến: các câu theo host của generic hỏi sai máy. Không có template riêng thì không có template."""
    templates = load_templates(_dir(tmp_path, _tpl("tpl-any", {"generic": True})))
    assert select_template(_cluster("86601", ["SURICATA TLS invalid record/traffic"]), templates) is None
    assert select_template(_cluster("86601"), templates) is None
    assert select_template(_cluster("2501"), templates)["template_id"] == "tpl-any"  # rule khác vẫn dùng generic


def test_nmap_cluster_never_reaches_an_active_template() -> None:
    """Cụm Nmap phải đi family web_scan (A2.2). Chưa có policy đó thì không được đi template hỏi 'nguồn này có quét không':
    chính cụm là bằng chứng (vòng tròn). Không có template Suricata nào đang chạy nên không có gì để tự xác nhận."""
    nmap = _cluster("86601", ["ET SCAN Possible Nmap User-Agent Observed", "SURICATA TLS invalid record/traffic"])
    assert select_template(nmap, load_templates()) is None


def test_mixed_signature_cluster_picks_the_first_matching_template_by_id(tmp_path: Path) -> None:
    """97% cụm 86601 lẫn chữ ký: một chữ ký DNS + hai chữ ký TLS invalid. Kết quả tất định theo template_id, không theo thứ tự nạp."""
    dns = _tpl("a-dns", {"suricata_signatures": ["DNS Query"], "generic": False})
    anomaly = _tpl("b-anomaly", {"suricata_signatures": ["^SURICATA "], "generic": False})
    mixed = _cluster("86601", ["SURICATA TLS invalid record/traffic", "ET INFO Observed DNS Query to .cloud TLD"])
    forward = load_templates(_dir(tmp_path, dns, anomaly))
    assert select_template(mixed, forward)["template_id"] == "a-dns"
    assert select_template(mixed, dict(reversed(list(forward.items()))))["template_id"] == "a-dns"
    only_anomaly = _cluster("86601", ["SURICATA TLS invalid record/traffic", "SURICATA TLS invalid handshake message"])
    assert select_template(only_anomaly, forward)["template_id"] == "b-anomaly"


DEV_CLUSTERS = Path(__file__).resolve().parents[2] / "clusters" / "dev.jsonl"


@pytest.mark.skipif(not DEV_CLUSTERS.exists(), reason="cần clusters/dev.jsonl (dữ liệu dev đã gom cụm)")
def test_dev_suricata_clusters_never_get_a_host_based_template() -> None:
    """Trên cụm dev thật: không cụm 86601 nào nhận generic; cụm DNS lẫn chữ ký khác vẫn vào template DNS bản đích; không cụm
    ngoài DNS / SNI nào vào template DNS."""
    dns = json.loads((TEMPLATES_DIR / "drafts" / "dns-suricata.json").read_text(encoding="utf-8"))  # nháp: chưa có tool
    generic = load_template(TEMPLATES_DIR / "generic.json")
    dns_regexes = [re.compile(rx) for rx in dns["applies_to"]["suricata_signatures"]]
    suri = [c for c in map(json.loads, DEV_CLUSTERS.read_text(encoding="utf-8").splitlines())
            if c["key"]["rule_id"] == "86601"]
    assert suri
    matched = 0
    for c in suri:
        assert select_template(c, {"generic": generic}) is None, c["cluster_id"]
        has_dns_sig = any(rx.search(s) for rx in dns_regexes for s in c["suricata_signatures"])
        assert (select_template(c, {"dns-suricata": dns}) is not None) == has_dns_sig, c["cluster_id"]
        matched += has_dns_sig
    assert matched > 0


def test_signature_selector_applies_only_to_suricata_rule(tmp_path: Path) -> None:
    templates = load_templates(_dir(tmp_path, _tpl("tpl-dns", {"suricata_signatures": ["DNS"], "generic": False})))
    assert select_template(_cluster("9701", ["ET DNS Query"]), templates) is None
