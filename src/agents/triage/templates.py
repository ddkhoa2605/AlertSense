"""Nạp và chọn question template cho rule NGOÀI family (A2.1, `templates/*.json`).

Hai lớp kiểm khi nạp, như policy: `validate(..., "question_template")` (hình dạng) rồi `check_template_conflicts`
(D12: hai template cùng khóa ở cùng mức là lỗi). Thêm một lớp thứ ba mà schema không làm được: mỗi câu hỏi phải gọi
query template có thật (`src.tools.base.spec`) với đúng bộ tham số.

Chỉ file `status = "approved"` ở gốc thư mục được nạp: bản nháp (`draft`), bản đã gỡ (`retired`) và thư mục con
(`drafts/`) bị bỏ qua, cùng nguyên tắc với policy (2b.2): nháp chưa duyệt không bao giờ chạy. Trạng thái được đọc trước khi
validate, nên một bản nháp đang viết dở (sai schema) không làm hỏng việc nạp; chỉ file không phải JSON object hoặc bản
`approved` sai hợp đồng mới là lỗi. File không khai `status` hợp lệ coi như chưa duyệt và bị bỏ qua.

Chọn theo D12 / R10: `suricata_signatures` (chỉ cho rule 86601) → `rule_ids` → `generic` (trừ rule 86601); trong từng mức,
`priority` nhỏ thắng (R23). `rule_groups` và
`mitre_tactics` không dùng được vì Cluster không mang hai trường này (giống `policy.select_family`).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from src.agents.triage.contracts import check_template_conflicts, validate
from src.agents.triage.policy import SURICATA_RULE
from src.tools.base import ToolContractError, spec

TEMPLATES_DIR = Path(__file__).resolve().parents[3] / "templates"
DEFAULT_PRIORITY = 100  # khớp default của `priority` trong contracts/question_template.json


class TemplateError(ValueError):
    """Template không hợp lệ hoặc hai template xung đột."""


def _check_tools(template: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    for q in template["questions"]:
        try:
            expected = set(spec(q["tool"], q["query_template"]).params)
        except ToolContractError as exc:
            errors.append(f"{q['id']}: {exc}")
            continue
        if set(q["params"]) != expected:
            errors.append(f"{q['id']}: tham số {sorted(q['params'])} khác đặc tả {sorted(expected)}")
    return errors


def load_template(path: Path | str) -> dict[str, Any]:
    path = Path(path)
    template = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(template, dict):
        raise TemplateError(f"{path}: không phải một object JSON")
    errors = validate(template, "question_template")
    if not errors:
        errors = _check_tools(template)
    if errors:
        raise TemplateError(f"{path} ({template.get('template_id')}):\n  " + "\n  ".join(errors))
    return template


def _declared_status(path: Path) -> str | None:
    """`status` khai trong file, chưa validate gì khác. File không đọc được hoặc không phải JSON object thì lỗi ngay:
    không biết nó là nháp hay bản đã duyệt nên không thể lặng lẽ bỏ qua."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise TemplateError(f"{path}: không đọc được JSON ({exc})") from exc
    if not isinstance(data, dict):
        raise TemplateError(f"{path}: không phải một object JSON")
    status = data.get("status")
    return status if isinstance(status, str) else None


def load_templates(directory: Path | str = TEMPLATES_DIR) -> dict[str, dict[str, Any]]:
    """{template_id: template} của các file đã duyệt ở gốc thư mục."""
    templates: dict[str, dict[str, Any]] = {}
    for path in sorted(Path(directory).glob("*.json")):
        if _declared_status(path) != "approved":  # nháp / đã gỡ không bị kiểm: một bản nháp hỏng không được làm triage 503
            continue
        template = load_template(path)
        templates[template["template_id"]] = template
    conflicts = check_template_conflicts(templates.values())
    if conflicts:
        raise TemplateError("template xung đột:\n  " + "\n  ".join(conflicts))
    return templates


def select_template(cluster: Mapping[str, Any], templates: Mapping[str, Mapping[str, Any]]) -> dict[str, Any] | None:
    """Template cho cụm này; None nếu không có. Tất định: duyệt theo template_id, không phụ thuộc thứ tự nạp.

    Hai quy tắc dễ sai:
    - Rule 86601 (Suricata) KHÔNG BAO GIỜ dùng template `generic`: `host` của alert Suricata là cảm biến, không phải máy nạn nhân
      (docs/data_notes.md), nên các câu theo host của generic hỏi sai máy và trả NONE vô nghĩa. Không có template riêng thì
      không có template (verdict NEEDS_EVIDENCE nói rõ lý do), không phải câu hỏi sai.
    - Cụm lẫn nhiều chữ ký (97% cụm 86601 trên dev có ≥ 2 chữ ký): trong mỗi mức khớp, template có `priority` nhỏ nhất thắng
      (R23), hòa thì `template_id` nhỏ hơn; một template khớp khi mẫu của nó khớp BẤT KỲ chữ ký nào của cụm. Không có cách kiểm
      tĩnh hai regex có giao nhau hay không, nên mỗi template chữ ký mới phải có priority và test định tuyến
      (`tests/test_triage/test_template_routing.py`).
    """
    rule_id = cluster["key"]["rule_id"]
    ordered = sorted(templates.values(), key=lambda t: (t.get("priority", DEFAULT_PRIORITY), t["template_id"]))
    if rule_id == SURICATA_RULE:
        signatures = list(cluster.get("suricata_signatures") or [])
        for tpl in ordered:
            patterns = tpl["applies_to"].get("suricata_signatures", [])
            if any(re.search(rx, sig) for rx in patterns for sig in signatures):
                return dict(tpl)
    for tpl in ordered:
        if rule_id in tpl["applies_to"].get("rule_ids", []):
            return dict(tpl)
    if rule_id == SURICATA_RULE:
        return None
    for tpl in ordered:
        if tpl["applies_to"].get("generic"):
            return dict(tpl)
    return None
