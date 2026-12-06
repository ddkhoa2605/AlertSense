"""Playbook của Investigation Summary (D13, S2): mapping diễn giải + bước kiểm tra tiếp theo theo family.

Playbook KHÔNG phải policy: không đổi verdict, không nằm trong `policies/` nên policy hash / version giữ nguyên.
Định dạng `playbooks/<family>.yaml`:

    playbook_id: web_scan            # = family hoặc template_id
    playbook_version: 1
    reviewed_by: null                # tên người review; null thì builder bỏ MỌI claim INTERPRETATION
    interpretations:
      - mapping_id: web_scan.post_scan_success.FOUND     # <playbook_id>.<slot>.<value>
        slot: post_scan_success
        value: "FOUND"                                   # giá trị slot do verdict đã chốt (YES/NO phải đặt trong nháy)
        status: [FOUND]                                  # trạng thái ledger được nhận: FOUND và/hoặc NONE
        evidence_fields: ["rule.id"]                     # tuỳ chọn: chỉ evidence có source.field này
        direction: supports_attack                       # hoặc against_attack
        text: "..."                                      # văn bản cố định đã review (không placeholder)
    next_checks:
      - check_id: web_scan.q4.SKIPPED_BUDGET
        trigger: {slot: null, reason: SKIPPED_BUDGET}    # reason: lý do unresolved hoặc mã ne_reason (BLOCKING_EVIDENCE...); slot null = mọi slot
        text: "..."
        data_needed: "..."
        available_in_dataset: true

Chỉ `FOUND` / `NONE` mới thành diễn giải; mọi trạng thái lỗi / thiếu dữ liệu luôn vào `unresolved`, không qua playbook.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from src.agents.triage.contracts import _CLOSING_WORDS, CONTRACTS_DIR

PLAYBOOKS_DIR = CONTRACTS_DIR.parent / "playbooks"
DIRECTIONS = ("supports_attack", "against_attack")
INTERPRETABLE_STATUS = ("FOUND", "NONE")
_ID = re.compile(r"^[a-z0-9_]+(\.[A-Za-z0-9_]+)+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_PLACEHOLDER = re.compile(r"[{}$]")
MAX_TEXT = 400


def _schema_defs() -> dict[str, Any]:
    return json.loads((CONTRACTS_DIR / "investigation_summary.json").read_text(encoding="utf-8"))["$defs"]


def reasons() -> tuple[str, ...]:
    """Các `trigger.reason` hợp lệ (lý do unresolved + mã ne_reason), lấy từ schema để không lệch."""
    return tuple(_schema_defs()["trigger_reason"]["enum"])


def _text_errors(where: str, value: Any, *, closing_check: bool = False) -> list[str]:
    if not isinstance(value, str) or not value.strip():
        return [f"{where}: phải là chuỗi không rỗng"]
    errors: list[str] = []
    if len(value) > MAX_TEXT:
        errors.append(f"{where}: dài hơn {MAX_TEXT} ký tự")
    if _CONTROL.search(value):
        errors.append(f"{where}: có ký tự điều khiển")
    if _PLACEHOLDER.search(value):
        errors.append(f"{where}: không được có placeholder ({{ }} hoặc $); văn bản là cố định")
    if closing_check and _CLOSING_WORDS.search(value):
        errors.append(f"{where}: next_check không được gợi ý đóng cụm")
    return errors


def check_playbook(playbook: Mapping[str, Any], *, policy: Mapping[str, Any] | None = None) -> list[str]:
    """Lỗi của một playbook (rỗng = hợp lệ). `policy` (nếu có) để kiểm slot / value tồn tại."""
    errors: list[str] = []
    if not isinstance(playbook, Mapping):
        return ["playbook: phải là một mapping YAML"]
    for key in ("interpretations", "next_checks"):
        items = playbook.get(key) or []
        if not isinstance(items, list) or not all(isinstance(i, Mapping) for i in items):
            return [f"{key}: phải là danh sách mapping"]
    pid = playbook.get("playbook_id")
    if not isinstance(pid, str) or not re.fullmatch(r"[a-z0-9_]+", pid):
        errors.append("playbook_id: phải là tên family / template_id")
        pid = ""
    version = playbook.get("playbook_version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        errors.append("playbook_version: phải là số nguyên >= 1")
    reviewer = playbook.get("reviewed_by")
    if reviewer is not None and (not isinstance(reviewer, str) or not reviewer.strip()):
        errors.append("reviewed_by: null hoặc tên người review")

    slots = (policy or {}).get("fact_slots") or {}
    seen: set[str] = set()
    for i, m in enumerate(playbook.get("interpretations") or []):
        where = f"interpretations[{i}]"
        mid = m.get("mapping_id", "")
        slot, value = m.get("slot"), m.get("value")
        if not isinstance(mid, str) or not _ID.fullmatch(mid):
            errors.append(f"{where}.mapping_id: sai định dạng")
        elif mid != f"{pid}.{slot}.{value}":
            errors.append(f"{where}.mapping_id: phải là <playbook_id>.<slot>.<value> = {pid}.{slot}.{value}")
        if mid in seen:
            errors.append(f"{where}.mapping_id: trùng {mid}")
        seen.add(mid)
        if not isinstance(value, str):
            errors.append(f"{where}.value: phải là chuỗi (YES / NO đặt trong dấu nháy)")
        if m.get("direction") not in DIRECTIONS:
            errors.append(f"{where}.direction: chỉ {DIRECTIONS}; neutral là mặc định, không cần mapping")
        status = m.get("status")
        if not status or not isinstance(status, list) or not set(status) <= set(INTERPRETABLE_STATUS):
            errors.append(f"{where}.status: danh sách con của {INTERPRETABLE_STATUS}")
        fields = m.get("evidence_fields")
        if fields is not None and (not isinstance(fields, list) or not all(isinstance(f, str) and f for f in fields)):
            errors.append(f"{where}.evidence_fields: danh sách tên trường hoặc bỏ trống")
        errors += _text_errors(f"{where}.text", m.get("text"))
        if policy is not None:
            if slot not in slots:
                errors.append(f"{where}.slot: {slot!r} không có trong fact_slots của policy")
            elif value not in slots[slot].get("values", []):
                errors.append(f"{where}.value: {value!r} không thuộc giá trị của slot {slot}")

    valid_reasons = reasons()
    seen_checks: set[str] = set()
    for i, c in enumerate(playbook.get("next_checks") or []):
        where = f"next_checks[{i}]"
        cid = c.get("check_id", "")
        if not isinstance(cid, str) or not _ID.fullmatch(cid) or not cid.startswith(f"{pid}."):
            errors.append(f"{where}.check_id: sai định dạng hoặc không bắt đầu bằng {pid}.")
        if cid in seen_checks:
            errors.append(f"{where}.check_id: trùng {cid}")
        seen_checks.add(cid)
        trigger = c.get("trigger") or {}
        if trigger.get("reason") not in valid_reasons:
            errors.append(f"{where}.trigger.reason: phải thuộc {valid_reasons}")
        tslot = trigger.get("slot")
        if tslot is not None and policy is not None and tslot not in slots:
            errors.append(f"{where}.trigger.slot: {tslot!r} không có trong fact_slots của policy")
        errors += _text_errors(f"{where}.text", c.get("text"), closing_check=True)
        errors += _text_errors(f"{where}.data_needed", c.get("data_needed"), closing_check=True)
        if not isinstance(c.get("available_in_dataset"), bool):
            errors.append(f"{where}.available_in_dataset: phải là true / false")
    return errors


def load_playbook(name: str, directory: Path = PLAYBOOKS_DIR) -> dict[str, Any] | None:
    """Nạp `playbooks/<name>.yaml`; None nếu không có file (builder ghi warning NO_PLAYBOOK). Sai định dạng thì raise."""
    path = directory / f"{name}.yaml"
    if not path.is_file():
        return None
    playbook = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    errors = check_playbook(playbook)
    if errors:
        raise ValueError(f"{path.name} không hợp lệ: " + "; ".join(errors))
    if playbook["playbook_id"] != name:
        raise ValueError(f"{path.name}: playbook_id {playbook['playbook_id']!r} khác tên file")
    return playbook
