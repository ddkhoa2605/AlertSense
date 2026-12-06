"""Định dạng phiếu gán nhãn và quy tắc kiểm một dòng phiếu.

Nguồn: docs/label_definitions.md (A1.2) mục 1, 2, 4 và KHDL 5.5 (cột `mixed`, `note`, `split`,
`evidence`, `certainty`, `seconds_spent`, `tactic`), cộng cột `priority` theo đề xuất C9.
Đổi định dạng phiếu thì sửa ở file này, phần còn lại đọc từ đây.

Giá trị của `certainty` (high / medium / low) và `tactic` (tên tactic MITRE ATT&CK Enterprise) là quy ước
của công cụ vì KHDL 5.5 chưa liệt kê giá trị; đổi thì sửa CERTAINTY / TACTICS bên dưới.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SHEET_VERSION = "2"

PRIMARY_LABELS = ("MALICIOUS", "BENIGN", "UNCERTAIN")
SUB_LABELS = ("TP", "FP", "BTP")
PRIORITIES = ("CRITICAL", "HIGH", "LOW")
PRIORITY_RANK = {"LOW": 1, "HIGH": 2, "CRITICAL": 3}
CERTAINTY = ("high", "medium", "low")
TACTICS = (
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)

# Mỗi bước tấn công thuộc đúng một mức priority (label_definitions mục 2).
STEP_PRIORITY = {
    "webshell_cmd": "CRITICAL",
    "crack_passwords": "CRITICAL",
    "attacker_change_user": "CRITICAL",
    "escalated_sudo": "CRITICAL",
    "service_stop": "CRITICAL",
    "dnsteal": "CRITICAL",
    "reverse_shell": "CRITICAL",
    "wpscan": "HIGH",
    "dirb": "HIGH",
    "online_cracking": "HIGH",  # dò mật khẩu trực tuyến (santos), label_definitions 17/11
    "service_scan": "LOW",
    "dns_scan": "LOW",
}

# Cột bắt buộc có trong mọi phiếu (cả phiếu bản 1). Thiếu thì không đọc được.
CORE_FILL_COLUMNS = ["primary_label", "sub_label", "priority", "attack_steps", "mixed", "note"]
# Cột người gán điền, đặt ngay sau cluster_id để dễ điền trong bảng tính.
FILL_COLUMNS = [
    "primary_label",
    "sub_label",
    "priority",
    "attack_steps",
    "tactic",
    "mixed",
    "certainty",
    "evidence",
    "note",
    "seconds_spent",
]
# Cột điền sẵn để tra cứu; không chứa nhãn L1 hay nhãn người khác.
INFO_COLUMNS = [
    "card",
    "split",
    "scenario",
    "rule_id",
    "rule_description",
    "host",
    "src_ip",
    "alert_count",
    "first_ts",
    "last_ts",
    "labeler",
    "sheet_version",
]
COLUMNS = ["cluster_id", *FILL_COLUMNS, *INFO_COLUMNS]

_LIST_SPLIT = re.compile(r"[;,\s]+")
# C10: chữ ký bất thường giao thức của Suricata
_SURICATA_PROTOCOL_ANOMALY = re.compile(r"^SURICATA\b.*\binvalid\b", re.IGNORECASE)


@dataclass
class Row:
    """Một dòng phiếu đã chuẩn hoá (viết hoa nhãn, tách attack_steps / tactic)."""

    cluster_id: str
    primary_label: str
    sub_label: str
    priority: str
    attack_steps: list[str]
    mixed: str
    note: str
    tactic: list[str] = field(default_factory=list)
    certainty: str = ""
    evidence: str = ""
    seconds_spent: str = ""
    rule_description: str = ""

    @property
    def labeled(self) -> bool:
        return bool(self.primary_label)

    @property
    def product_label(self) -> str | None:
        """Nhãn sản phẩm theo label_definitions mục 1: MALICIOUS -> TP, BENIGN -> FP / BTP."""
        if self.primary_label == "MALICIOUS":
            return "TP"
        if self.primary_label == "BENIGN" and self.sub_label in ("FP", "BTP"):
            return self.sub_label
        return None


@dataclass
class RowCheck:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _split_list(value: str) -> list[str]:
    return [s.lower() for s in _LIST_SPLIT.split(value) if s]


def normalize_row(raw: dict[str, str]) -> Row:
    def get(name: str) -> str:
        return (raw.get(name) or "").strip()

    return Row(
        cluster_id=get("cluster_id"),
        primary_label=get("primary_label").upper(),
        sub_label=get("sub_label").upper(),
        priority=get("priority").upper(),
        attack_steps=_split_list(get("attack_steps")),
        mixed=get("mixed").lower(),
        note=get("note"),
        tactic=_split_list(get("tactic")),
        certainty=get("certainty").lower(),
        evidence=get("evidence"),
        seconds_spent=get("seconds_spent"),
        rule_description=get("rule_description"),
    )


def expected_priority(steps: list[str]) -> str | None:
    """Mức cao nhất trong các bước đã biết; None nếu không có bước nào đã biết."""
    known = [STEP_PRIORITY[s] for s in steps if s in STEP_PRIORITY]
    return max(known, key=PRIORITY_RANK.__getitem__) if known else None


def check_row(row: Row) -> RowCheck:
    """Kiểm một dòng theo label_definitions. Dòng chưa điền primary_label là chưa gán, không lỗi."""
    out = RowCheck()
    err, warn = out.errors.append, out.warnings.append

    filled = (
        row.sub_label
        or row.priority
        or row.attack_steps
        or row.mixed
        or row.note
        or row.tactic
        or row.certainty
        or row.evidence
        or row.seconds_spent
    )
    if not row.labeled:
        if filled:
            err("đã điền cột khác nhưng thiếu primary_label")
        return out
    if row.primary_label not in PRIMARY_LABELS:
        err(f"primary_label '{row.primary_label}' không thuộc {'/'.join(PRIMARY_LABELS)}")
        return out
    if row.mixed not in ("", "yes", "no"):
        err(f"mixed '{row.mixed}' phải là yes / no hoặc để trống")
    if row.priority and row.priority not in PRIORITIES:
        err(f"priority '{row.priority}' không thuộc {'/'.join(PRIORITIES)}")
    if row.certainty and row.certainty not in CERTAINTY:
        err(f"certainty '{row.certainty}' phải là {' / '.join(CERTAINTY)}")
    if row.seconds_spent:
        if not row.seconds_spent.isdigit():
            err(f"seconds_spent '{row.seconds_spent}' phải là số giây (số nguyên >= 0)")
    else:
        warn("chưa ghi seconds_spent (thời gian gán cụm này, KHDL 5.5): gán xong rồi thì không lấy lại được")

    unknown = [s for s in row.attack_steps if s not in STEP_PRIORITY]
    if unknown:
        warn(f"attack_steps chưa có trong danh sách: {unknown} (kiểm chính tả, hoặc ghi rõ trong note)")
    unknown_tactics = [t for t in row.tactic if t not in TACTICS]
    if unknown_tactics:
        warn(f"tactic chưa có trong danh sách MITRE ATT&CK: {unknown_tactics} (ví dụ discovery, privilege-escalation)")

    if row.primary_label == "MALICIOUS":
        if row.sub_label not in ("", "TP"):
            err("MALICIOUS thì sub_label là TP (hoặc để trống)")
        if not row.priority:
            err("MALICIOUS bắt buộc có priority (C9)")
        if not row.attack_steps:
            err("MALICIOUS bắt buộc có attack_steps")
        if not row.evidence:
            warn("MALICIOUS nên ghi evidence (doc_id hoặc dòng log chứng minh) để người phân xử đối chiếu")
        expected = expected_priority(row.attack_steps)
        if expected and row.priority in PRIORITIES and row.priority != expected:
            warn(
                f"priority {row.priority} khác mức cao nhất của attack_steps ({expected}); "
                "kiểm lại cửa sổ 1 giờ trước last_ts (C6)"
            )
    elif row.primary_label == "BENIGN":
        if row.sub_label not in ("FP", "BTP"):
            err("BENIGN bắt buộc sub_label là FP hoặc BTP")
        if row.priority:
            err("BENIGN thì để trống priority")
        if row.attack_steps:
            err("BENIGN thì để trống attack_steps")
        if row.tactic:
            err("BENIGN thì để trống tactic")
        if row.mixed == "yes":
            err("mixed = yes nghĩa là cụm có alert tấn công, khi đó nhãn phải là MALICIOUS")
        if row.sub_label == "FP" and _SURICATA_PROTOCOL_ANOMALY.search(row.rule_description):
            warn("chữ ký SURICATA … invalid mà ghi FP: mặc định là BTP vì gói lỗi có thật (C10)")
    else:  # UNCERTAIN
        if not row.note:
            err("UNCERTAIN bắt buộc ghi note: vì sao chưa quyết được, cần thêm dữ liệu gì")
        if row.sub_label or row.priority:
            err("UNCERTAIN thì để trống sub_label và priority")
    return out
