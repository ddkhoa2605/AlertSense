"""B-Relation v1: quan hệ và lớp hoạt động của từng alert CHẶN quanh cụm. Định nghĩa chốt trước ở docs/b_relation_definitions.md.

Hàm thuần, chỉ dùng cho audit R1 (src/analysis/relation_audit.py). Không policy, câu hỏi hay verdict nào đọc module này.
"Không thấy liên kết trực tiếp" chỉ nói về các khóa hiện có; nó không chứng minh hai hoạt động độc lập hay cụm benign.
Đổi định nghĩa sau khi đã thấy số R1 thì tăng version (`_v2`), không sửa tại chỗ.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import Any, NamedTuple

from src.tools.allowlist import (
    DNS_ALLOWED_RRTYPES,
    MAX_DNS_BLOCKERS,
    MAX_DNS_LABEL_LEN,
    MAX_DNS_NAME_LEN,
    MAX_DNS_NAMES_PER_ENTRY,
    _dns_name,
)
from src.tools.blockers import BACKGROUND, DNS_TLD_SIGNATURES, GA_SIGNATURES, blocker_class
from src.tools.related_alerts import SURICATA_RULE, is_scan_alert

SAME_FLOW = "SAME_FLOW"
SAME_SESSION = "SAME_SESSION"
SAME_ENDPOINT_CONTEXT = "SAME_ENDPOINT_CONTEXT"
NO_DIRECT_LINK = "NO_DIRECT_LINK_OBSERVED"
UNRESOLVED = "UNRESOLVED"

ATTACK_SIGN = "ATTACK_SIGN"
SUSPICIOUS_DNS = "SUSPICIOUS_DNS"
TELEMETRY_MISSING = "TELEMETRY_MISSING"
EXPLAINED = "EXPLAINED"
BACKGROUND_ACTIVITY = "BACKGROUND"
UNCLASSIFIED = "UNCLASSIFIED"

SERVICE_PORT_MAX = 1023
EXTRA_SERVICE_PORTS = frozenset({3306, 3389, 5432, 8080, 8443})
ATTACK_GROUPS = frozenset({"attack", "recon", "web_scan", "authentication_failures"})
ATTACK_SIGNATURE_PREFIXES = (
    "ET SCAN ", "ET EXPLOIT ", "ET EXPLOIT_KIT ", "ET MALWARE ", "ET TROJAN ", "ET WORM ", "ET ATTACK_RESPONSE ",
    "ET WEB_SERVER ", "ET WEB_SPECIFIC_APPS ", "ET CURRENT_EVENTS ",
)  # fmt: skip
DNS_SIGNATURES = DNS_TLD_SIGNATURES | GA_SIGNATURES


class Roles(NamedTuple):
    client: str
    server: str
    service_port: int


class DnsPicture(NamedTuple):
    """Toàn cảnh DNS của các alert chặn quanh một cụm (đầu vào của predicate (b))."""

    blockers: int
    names: frozenset[str]


def _is_service_port(port: Any) -> bool:
    return isinstance(port, int) and (port <= SERVICE_PORT_MAX or port in EXTRA_SERVICE_PORTS)


def roles(alert: Mapping[str, Any]) -> Roles | None:
    """Client / server suy từ cặp cổng; None nếu thiếu IP / cổng, hoặc cả hai hay không cổng nào là cổng dịch vụ."""
    src, dst = alert.get("src_ip"), alert.get("dst_ip")
    sport, dport = alert.get("src_port"), alert.get("dst_port")
    if not src or not dst or not isinstance(sport, int) or not isinstance(dport, int):
        return None
    if _is_service_port(dport) and not _is_service_port(sport):
        return Roles(src, dst, dport)
    if _is_service_port(sport) and not _is_service_port(dport):
        return Roles(dst, src, sport)
    return None


def _key(alert: Mapping[str, Any], field: str) -> tuple[str, str, str] | None:
    value = alert.get(field)
    return (alert["scenario"], alert["host"], str(value)) if value not in (None, "") else None


def _shares_key(cluster: Sequence[Mapping[str, Any]], blocker: Mapping[str, Any], field: str) -> list[str]:
    key = _key(blocker, field)
    return [] if key is None else [a["doc_id"] for a in cluster if _key(a, field) == key]


def blocker_relation_v1(cluster: Sequence[Mapping[str, Any]], blocker: Mapping[str, Any]) -> tuple[str, str, list[str]]:
    """(quan hệ, lý do, doc_id của alert trong cụm làm căn cứ). Xét theo thứ tự, không nối bắc cầu."""
    for field, name in (("flow_id", SAME_FLOW), ("auth_session", SAME_SESSION)):
        docs = _shares_key(cluster, blocker, field)
        if docs:
            return name, field, docs
    mine = roles(blocker)
    theirs = [roles(a) for a in cluster]
    if mine is None or not theirs or any(r is None for r in theirs):
        return UNRESOLVED, "missing_ip_port_or_role", []
    pair = {mine.client, mine.server}
    ips = {ip for r in theirs for ip in (r.client, r.server)}
    for reason, test in (
        ("same_pair", lambda r: {r.client, r.server} == pair),
        ("same_service", lambda r: r.service_port == mine.service_port),
    ):
        docs = [a["doc_id"] for a, r in zip(cluster, theirs, strict=True) if test(r)]
        if docs:
            return SAME_ENDPOINT_CONTEXT, reason, docs
    if pair <= ips:
        return SAME_ENDPOINT_CONTEXT, "both_ends_in_cluster", [a["doc_id"] for a in cluster]
    if not pair & ips:
        return UNRESOLVED, "no_shared_ip", []
    return NO_DIRECT_LINK, "one_shared_ip_other_service", []


def _signature(alert: Mapping[str, Any]) -> str | None:
    if str(alert["rule"]["id"]) != SURICATA_RULE:
        return None
    value = alert.get("suricata_signature")
    return value if isinstance(value, str) else None


def is_attack_sign(alert: Mapping[str, Any]) -> bool:
    if is_scan_alert(alert) or ATTACK_GROUPS & set(alert["rule"].get("groups") or ()):
        return True
    signature = _signature(alert)
    return signature is not None and signature.startswith(ATTACK_SIGNATURE_PREFIXES)


def is_background_signature(alert: Mapping[str, Any]) -> bool:
    signature = _signature(alert)
    return signature is not None and blocker_class("suricata_signature", signature) == BACKGROUND


def _list(alert: Mapping[str, Any], field: str) -> list[Any]:
    value = alert.get(field)
    return value if isinstance(value, list) else []


def dns_picture(blockers: Sequence[Mapping[str, Any]]) -> DnsPicture:
    dns = [a for a in blockers if _signature(a) in DNS_SIGNATURES]
    names = {_dns_name(q) for a in dns for q in _list(a, "dns_queries")} - {""}
    return DnsPicture(len(dns), frozenset(names))


def _suspicious_dns(alert: Mapping[str, Any], picture: DnsPicture) -> bool:
    if _signature(alert) in GA_SIGNATURES:
        return True
    if any(t not in DNS_ALLOWED_RRTYPES for t in _list(alert, "dns_rrtypes")):
        return True
    if picture.blockers > MAX_DNS_BLOCKERS or len(picture.names) > MAX_DNS_NAMES_PER_ENTRY:
        return True
    names = [_dns_name(q) for q in _list(alert, "dns_queries")]
    return any(len(n) > MAX_DNS_NAME_LEN or any(len(label) > MAX_DNS_LABEL_LEN for label in n.split(".")) for n in names)


def dns_complete(alert: Mapping[str, Any]) -> bool:
    names, types = _list(alert, "dns_queries"), _list(alert, "dns_rrtypes")
    return (
        alert.get("dns_queries_status") == "COMPLETE"
        and bool(names)
        and len(names) == len(types)
        and all(isinstance(n, str) for n in names)
    )


def activity_assessment_v1(blocker: Mapping[str, Any], picture: DnsPicture, explained: Collection[str]) -> str:
    """Lớp hoạt động của một blocker, xét theo thứ tự. `explained`: doc_id mà hàm giải thích HIỆN CÓ (nguồn AUTHORIZED) đã giải thích."""
    if is_attack_sign(blocker):
        return ATTACK_SIGN
    dns = _signature(blocker) in DNS_SIGNATURES
    if dns and _suspicious_dns(blocker, picture):
        return SUSPICIOUS_DNS
    if dns and not dns_complete(blocker):
        return TELEMETRY_MISSING
    if blocker["doc_id"] in explained:
        return EXPLAINED
    return BACKGROUND_ACTIVITY if is_background_signature(blocker) else UNCLASSIFIED
