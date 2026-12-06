"""Nạp FamilyPolicy (policies/*.yaml) và chọn family cho một cụm (demo MVP, A1.8 rút gọn).

Policy chỉ được nạp khi qua cả hai lớp kiểm của A1.1: `validate(..., "family_policy")` (hình dạng) và
`check_policy` (ràng buộc chéo). Hai policy không được nhận cùng một rule: một cụm chỉ thuộc một family,
nên trùng là lỗi nạp, không phải "lấy cái đầu tiên".

Chọn family theo `selectors.rule_ids` và, với rule 86601 (Suricata), theo `selectors.suricata_signatures`.
`selectors.rule_groups` không dùng được ở đây: Cluster (contracts/cluster.json) không mang nhóm rule, và
docs/families.md đã chỉ ra nhóm Wazuh bắt nhầm rule ngoài family.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from src.agents.triage.contracts import check_policy, validate

POLICIES_DIR = Path(__file__).resolve().parents[3] / "policies"
SURICATA_RULE = "86601"


class PolicyError(ValueError):
    """Policy không hợp lệ hoặc hai policy xung đột."""


def policy_rules(policy: Mapping[str, Any]) -> set[str]:
    """Mọi rule của family: rule_ids, cộng 86601 khi có chữ ký Suricata chọn cụm."""
    rules = set(policy["selectors"].get("rule_ids", []))
    return rules | ({SURICATA_RULE} if policy["selectors"].get("suricata_signatures") else set())


def _unapproved(policy: Mapping[str, Any]) -> list[str]:
    """Policy đang chạy: mọi câu hỏi phải có `approved_by` khác rỗng, và nếu khai báo `approved_for_rules` (R25) thì phạm vi hỏi
    của câu phải nằm trong đó. Nháp LLM chưa duyệt, hay câu được mở rộng sang rule mới mà chưa duyệt rule đó, không chạy được."""
    errors = []
    for q in policy["questions"]:
        if not str(q.get("approved_by") or "").strip():
            errors.append(f"câu hỏi {q.get('id')}: thiếu approved_by (policy đang chạy phải do Khoa duyệt; nháp để ở policies/drafts/)")
        approved = q.get("approved_for_rules")
        if approved is not None:
            scope = set(q.get("applies_to_rule_ids") or policy_rules(policy))
            missing = sorted(scope - set(approved))
            if missing:
                errors.append(f"câu hỏi {q.get('id')}: chưa duyệt cho rule {missing} (approved_for_rules, R25)")
    return errors


def load_policy(path: Path | str, *, require_approval: bool = True) -> dict[str, Any]:
    """Nạp một policy. `require_approval=False` chỉ để kiểm bản nháp (policies/drafts/) bằng test hoặc công cụ duyệt:
    schema và `check_policy` vẫn chạy đủ, chỉ bỏ kiểm `approved_by`. `load_policies` không bao giờ dùng tùy chọn này."""
    path = Path(path)
    policy = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(policy, dict):
        raise PolicyError(f"{path}: không phải một object YAML")
    errors = validate(policy, "family_policy")
    if not errors:  # check_policy giả định schema đã pass
        errors = check_policy(policy)
    if not errors and require_approval:
        errors = _unapproved(policy)
    if errors:
        raise PolicyError(f"{path}:\n  " + "\n  ".join(errors))
    return policy


def load_policies(directory: Path | str = POLICIES_DIR) -> dict[str, dict[str, Any]]:
    """{family: policy} của mọi file *.yaml ở gốc thư mục. Không đệ quy: `drafts/` (nháp LLM) không bao giờ được nạp."""
    policies: dict[str, dict[str, Any]] = {}
    owner: dict[str, str] = {}
    for path in sorted(Path(directory).glob("*.yaml")):
        policy = load_policy(path)
        family = policy["family"]
        if family in policies:
            raise PolicyError(f"{path}: family {family!r} đã khai báo ở file khác")
        for rule_id in policy["selectors"].get("rule_ids", []):
            if rule_id in owner:
                raise PolicyError(f"rule {rule_id} thuộc cả {owner[rule_id]!r} và {family!r}")
            owner[rule_id] = family
        policies[family] = policy
    return policies


def select_family(cluster: Mapping[str, Any], policies: Mapping[str, Mapping[str, Any]]) -> dict[str, Any] | None:
    """Policy của family chứa cụm này; None nếu cụm ngoài mọi family (ngoài phạm vi demo)."""
    rule_id = cluster["key"]["rule_id"]
    signatures = list(cluster.get("suricata_signatures") or [])
    for policy in policies.values():
        selectors = policy["selectors"]
        if rule_id in selectors.get("rule_ids", []):
            return dict(policy)
        if rule_id == SURICATA_RULE and _suricata_match(selectors, signatures):
            return dict(policy)
    return None


def _suricata_match(selectors: Mapping[str, Any], signatures: list[str]) -> bool:
    """R24: có ít nhất một chữ ký KÍCH HOẠT và mọi chữ ký còn lại là kích hoạt hoặc ĐI KÈM. Cụm Nmap lẫn chữ ký tấn công khác
    (ET EXPLOIT, MALWARE, DNS...) không thuộc family: policy chỉ giải thích được chữ ký của nó, phần còn lại để người xem."""
    triggers = selectors.get("suricata_signatures", [])
    allowed = [*triggers, *selectors.get("suricata_companion_signatures", [])]
    if not triggers or not signatures:
        return False
    hit = lambda patterns, sig: any(re.search(rx, sig) for rx in patterns)  # noqa: E731
    return any(hit(triggers, s) for s in signatures) and all(hit(allowed, s) for s in signatures)
