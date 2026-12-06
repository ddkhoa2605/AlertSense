"""AlertSense D1.1 guard service for contract v1.0.0 NormalizedAlert."""

from __future__ import annotations

import copy
import ipaddress
import re
from typing import Any

from .injection_detector import detect_injection
from .mapping_store import PSEUDONYM_TOKEN as _PSEUDONYM_TOKEN
from .mapping_store import EncryptedMappingStore
from .models import GuardResult
from .recognizers import Finding, PresidioRecognizer

TEXT_FIELDS = (
    "host",
    "location",
    "user",
    "src_user",
    "dst_user",
    "url",
    "user_agent",
    "process",
    "command_line",
    "full_log",
    "http_hostname",
    "dns_query",
    "tls_sni",
)
# Các trường chứa tên tài khoản: token hoá trực tiếp, cùng một người thì cùng một token (B1.4 thêm src_user / dst_user).
USER_FIELDS = ("user", "src_user", "dst_user")
STRUCTURED_PII_FIELDS = (("host", "HOST"), *((field, "USER") for field in USER_FIELDS))
UNTRUSTED_FIELDS = ("full_log", "url", "user_agent", "command_line", "http_hostname", "dns_query", "tls_sni")
UNTRUSTED_LIST_FIELDS = ("dns_queries",)
_INTERNAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
# Ranh giới khi thay một giá trị đã biết trong text.
# HOST: không nằm giữa một tên dài hơn (chữ/số/_/-).
# USER: thêm chặn `.`/`@` đứng trước (tránh `michael.jhall`, `root@jhall`); phía sau chỉ chặn `.`
# khi tiếp theo là chữ (tránh `jhall.sutton`), nên `user jhall.` và `jhall@host` vẫn được thay.
_BOUNDARY = {
    "HOST": (r"(?<![\w-])", r"(?![\w-])"),
    "USER": (r"(?<![\w.@-])", r"(?![\w-]|\.[\w-])"),
}


def is_internal_ip(value: str) -> bool:
    """IPv4 thuộc dải nội bộ mà guard sẽ che (10/8, 172.16/12, 192.168/16)."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.version == 4 and any(ip in net for net in _INTERNAL_NETS)


def pseudonymize_ip(value: str | None, mapping: EncryptedMappingStore) -> str | None:
    if not value:
        return value
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return value
    if ip.version == 4 and any(ip in net for net in _INTERNAL_NETS):
        octets = value.split(".")
        subnet = ipaddress.ip_network(f"{ip}/16", strict=False)
        if str(subnet) == "10.1.0.0/16":
            label = "NET_A"
        else:
            token = mapping.pseudonymize("SUBNET", str(subnet))
            label = f"NET_{token.rsplit('_', 1)[1]}"
        return f"{label}.{octets[2]}.{octets[3]}"
    return value


class PrivacyInjectionGuard:
    def __init__(self, mapping_store: EncryptedMappingStore, recognizer: PresidioRecognizer | None = None):
        self.mapping = mapping_store
        self.recognizer = recognizer or PresidioRecognizer()

    def _pseudonymize_text(self, text: str, known_values: list[tuple[str, str, str]]) -> str:
        findings = []
        for value, token, kind in known_values:
            if not value:
                continue
            before, after = _BOUNDARY.get(kind, _BOUNDARY["USER"])
            pattern = re.compile(rf"{before}{re.escape(value)}{after}", re.IGNORECASE)
            findings.extend(Finding(match.start(), match.end(), "TOKEN", token) for match in pattern.finditer(text))
        findings.extend(
            finding
            for finding in self.recognizer.analyze(text)
            if not (finding.kind == "USER" and _PSEUDONYM_TOKEN.fullmatch(finding.value))
        )
        findings.extend(
            Finding(match.start(), match.end(), "IP", match.group())
            for match in _IPV4.finditer(text)
            if self._mask_ip(match.group()) != match.group()
        )
        # Prefer the longest match at a given start, then replace from right to left.
        selected = []
        for f in sorted(findings, key=lambda x: (x.start, -(x.end - x.start))):
            if not selected or f.start >= selected[-1].end:
                selected.append(f)
        for f in reversed(selected):
            if f.kind == "TOKEN":
                token = f.value
            elif f.kind == "IP":
                token = self._mask_ip(f.value)
            else:
                token = self.mapping.pseudonymize(f.kind, f.value)
            text = text[: f.start] + token + text[f.end :]
        return text

    def _mask_ip(self, value: str | None) -> str | None:
        return pseudonymize_ip(value, self.mapping)

    def process(self, normalized_alert: dict[str, Any]) -> GuardResult:
        # Ghi map tối đa một lần cho mỗi alert; caller có thể bọc nhiều alert trong `mapping.batch()`.
        with self.mapping.batch():
            return self._process(normalized_alert)

    def _process(self, normalized_alert: dict[str, Any]) -> GuardResult:
        alert = copy.deepcopy(normalized_alert)
        if alert.get("pseudonymized") is True:
            raise ValueError("Alert đã pseudonymized; từ chối xử lý lần hai")
        for field in USER_FIELDS:
            value = alert.get(field)
            if isinstance(value, str) and value:
                normalized = value.strip()
                if normalized.startswith("<") and normalized.endswith(">"):
                    normalized = normalized[1:-1].strip()
                alert[field] = normalized
        # Scan original free-text fields before replacement.
        matches = []
        for field in UNTRUSTED_FIELDS:
            if field not in UNTRUSTED_LIST_FIELDS:
                matches.extend({"field": field, **m} for m in detect_injection(alert.get(field)))
        for field in UNTRUSTED_LIST_FIELDS:
            values = alert.get(field)
            if values is not None:
                if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
                    raise ValueError(f"{field} phải là danh sách chuỗi hoặc null")
                for value in values:
                    matches.extend({"field": field, **m} for m in detect_injection(value))
        known_values = []
        for field, kind in STRUCTURED_PII_FIELDS:
            value = alert.get(field)
            if isinstance(value, str) and value and not _PSEUDONYM_TOKEN.fullmatch(value):
                known_values.append((value, self.mapping.pseudonymize(kind, value), kind))
        for field in TEXT_FIELDS:
            value = alert.get(field)
            if isinstance(value, str) and value:
                alert[field] = self._pseudonymize_text(value, known_values)
        for field in UNTRUSTED_LIST_FIELDS:
            values = alert.get(field)
            if values is not None:
                alert[field] = [self._pseudonymize_text(value, known_values) for value in values]
        for field in ("src_ip", "dst_ip", "remote_ip"):
            if field in alert or field != "remote_ip":
                alert[field] = self._mask_ip(alert.get(field))
        declared = alert.get("untrusted_fields")
        if not isinstance(declared, (list, tuple)):
            declared = []
        untrusted = (*UNTRUSTED_FIELDS, *(field for field in UNTRUSTED_LIST_FIELDS if field in alert))
        alert["untrusted_fields"] = list(dict.fromkeys([*untrusted, *(field for field in declared if field in untrusted)]))
        alert["injection_suspect"] = bool(alert.get("injection_suspect", False) or matches)
        alert["pseudonymized"] = True
        return GuardResult(alert=alert, injection_matches=matches)
