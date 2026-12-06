"""Tactic ATT&CK của một cụm, theo bảng tự soạn (D2.1). Quyết định và lý do: docs/correlation.md.

Mỗi kỹ thuật ứng với MỘT tactic chính (ATT&CK cho một kỹ thuật thuộc nhiều tactic; T1078 thuộc 4 tactic, đếm hết thì
mọi đăng nhập bình thường đã là "chuỗi 2 tactic"). Kỹ thuật bắn trên hoạt động thường ngày (T1078 Valid Accounts trên
mọi lần Dovecot / PAM đăng nhập thành công, T1021 Remote Services) không tính. Kỹ thuật lạ không có trong bảng thì bỏ
qua thay vì đoán, và được liệt kê trong báo cáo để bổ sung bảng.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

# Thứ tự kill-chain của ATT&CK Enterprise (dùng để sắp tactic của sự cố).
KILL_CHAIN: tuple[tuple[str, str], ...] = (
    ("TA0043", "Reconnaissance"),
    ("TA0042", "Resource Development"),
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
)
TACTIC_NAME = dict(KILL_CHAIN)
TACTIC_ORDER = {tactic: i for i, (tactic, _) in enumerate(KILL_CHAIN)}

# Kỹ thuật (bỏ phần .xxx) → tactic chính. Chỉ các kỹ thuật có trong rule Wazuh của AIT-ADS dev, cộng vài kỹ thuật
# phổ biến cùng họ; thêm dòng khi báo cáo liệt kê kỹ thuật chưa có.
TECHNIQUE_TACTIC: dict[str, str] = {
    "T1595": "TA0043",  # Active Scanning (31151 nhiều lỗi 400 cùng nguồn)
    "T1046": "TA0007",  # Network Service Discovery
    "T1190": "TA0001",  # Exploit Public-Facing Application (31104, 30306)
    "T1133": "TA0001",  # External Remote Services
    "T1059": "TA0002",  # Command and Scripting Interpreter
    "T1505": "TA0003",  # Server Software Component (webshell)
    "T1548": "TA0004",  # Abuse Elevation Control Mechanism (5402, 5403 sudo)
    "T1055": "TA0004",  # Process Injection (Wazuh gắn cho 31516, 31104)
    "T1110": "TA0006",  # Brute Force (5503, 5551, 9751, 31509)
    "T1003": "TA0006",  # OS Credential Dumping
    "T1083": "TA0007",  # File and Directory Discovery
    "T1048": "TA0010",  # Exfiltration Over Alternative Protocol (DNS)
    "T1071": "TA0011",  # Application Layer Protocol
    "T1489": "TA0040",  # Service Stop
}
# Bắn trên hoạt động thường ngày: không tính tactic.
NOISE_TECHNIQUES = frozenset({"T1078", "T1021"})
# Rule mà nhãn MITRE của Wazuh lệch nghĩa: 5706 "sshd: insecure connection attempt (scan)" gắn T1021.004 (Lateral
# Movement) nhưng thực chất là dò cổng SSH (label_definitions ca 1).
RULE_TACTICS: dict[str, frozenset[str]] = {"5706": frozenset({"TA0043"})}
# Alert Suricata (rule 86601) không có MITRE: chữ ký quét → trinh sát.
SCAN_SIGNATURE = re.compile(r"(?i)^ET SCAN\b|\bnmap\b")


def alert_tactics(alert: Mapping[str, Any], unknown: set[str] | None = None) -> set[str]:
    rule = alert["rule"]
    tactics = set(RULE_TACTICS.get(rule["id"], ()))
    if not tactics:
        for technique in rule.get("mitre") or ():
            base = technique.split(".")[0]
            if base in NOISE_TECHNIQUES:
                continue
            if base in TECHNIQUE_TACTIC:
                tactics.add(TECHNIQUE_TACTIC[base])
            elif unknown is not None:
                unknown.add(base)
    if SCAN_SIGNATURE.search(alert.get("suricata_signature") or ""):
        tactics.add("TA0043")
    return tactics


def cluster_tactics(alerts: Iterable[Mapping[str, Any]], unknown: set[str] | None = None) -> set[str]:
    out: set[str] = set()
    for alert in alerts:
        out |= alert_tactics(alert, unknown)
    return out


def kill_chain_sorted(tactics: Iterable[str]) -> list[str]:
    return sorted(set(tactics), key=lambda t: TACTIC_ORDER.get(t, len(TACTIC_ORDER)))
