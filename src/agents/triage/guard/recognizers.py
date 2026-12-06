"""Presidio recognizers plus conservative AlertSense-specific patterns."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
PHONE_VN = re.compile(
    r"(?<!\d)(?:\+84|0084|0)(?:\s*\.?-?\s*)?(?:3[2-9]|5[2689]|7[06-9]|8[1-9]|9[0-9])(?:[\s.-]*\d){7}(?!\d)"
)
USERNAME = re.compile(r"(?i)\b(?:user|username)=<?(?P<username>[A-Za-z][A-Za-z0-9_.-]{1,31})>?")
SUDO_USERNAME = re.compile(r"(?i)\bsudo:\s*<?(?P<username>[A-Za-z][A-Za-z0-9_.-]{1,31})>?\s*:")
# Horde: "FAILED LOGIN for michael.sutton to horde".
LOGIN_FOR_USERNAME = re.compile(r"(?i)\blogin for <?(?P<username>[A-Za-z][A-Za-z0-9_.-]{1,31})>? to\b")
# su: "su[27950]: + /dev/pts/1 www-data:jhall" (tài khoản nguồn:đích, cả hai đều là username).
SU_USERNAMES = re.compile(
    r"\bsu\[\d+\]:\s+[+-]\s+\S+\s+(?P<username>[A-Za-z][A-Za-z0-9_.-]{0,31}):(?P<username2>[A-Za-z][A-Za-z0-9_.-]{0,31})\b"
)
USERNAME_PATTERNS = (USERNAME, SUDO_USERNAME, LOGIN_FOR_USERNAME, SU_USERNAMES)
HOSTNAME = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:internal|local|corp|lan|intra)\b")
SYSLOG_TIMESTAMP_HOST = re.compile(
    r"(?im)^\s*(?:<\d+>)?(?:"
    r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r")\s+(?P<host>[A-Z0-9][A-Z0-9_.-]{0,252})\b"
)


@dataclass(frozen=True)
class Finding:
    start: int
    end: int
    kind: str
    value: str


class PresidioRecognizer:
    """Runs only the custom Presidio patterns; no language model or network is needed."""

    def __init__(self, language: str = "en"):
        self.language = language
        self.engine = None
        try:
            from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
            from presidio_analyzer.nlp_engine import NoOpNlpEngine
        except ImportError:
            return

        registry = RecognizerRegistry(supported_languages=[language])
        recognizers = (
            PatternRecognizer(
                supported_entity="PHONE_NUMBER",
                patterns=[Pattern("vn_phone", PHONE_VN.pattern, 0.55)],
                supported_language=language,
            ),
            PatternRecognizer(
                supported_entity="EMAIL_ADDRESS",
                patterns=[Pattern("email", EMAIL.pattern, 0.8)],
                supported_language=language,
            ),
            PatternRecognizer(
                supported_entity="INTERNAL_HOSTNAME",
                patterns=[Pattern("internal_hostname", HOSTNAME.pattern, 0.65)],
                supported_language=language,
            ),
            PatternRecognizer(
                supported_entity="USERNAME",
                patterns=[Pattern("username", USERNAME.pattern, 0.6)],
                supported_language=language,
            ),
        )
        for recognizer in recognizers:
            registry.add_recognizer(recognizer)
        self.engine = AnalyzerEngine(
            registry=registry,
            nlp_engine=NoOpNlpEngine(models=[{"lang_code": language, "model_name": "no_op"}]),
            supported_languages=[language],
        )

    def analyze(self, text: str) -> list[Finding]:
        found: list[Finding] = []
        if self.engine:
            for r in self.engine.analyze(
                text=text,
                language=self.language,
                entities=["EMAIL_ADDRESS", "PHONE_NUMBER", "INTERNAL_HOSTNAME", "USERNAME"],
            ):
                kind = {
                    "EMAIL_ADDRESS": "EMAIL",
                    "PHONE_NUMBER": "PHONE",
                    "INTERNAL_HOSTNAME": "HOST",
                    "USERNAME": "USER",
                }.get(r.entity_type)
                if kind:
                    start, end = r.start, r.end
                    value = text[start:end]
                    if kind == "USER":
                        match = USERNAME.search(text, start, end)
                        if not match:
                            continue
                        start, end = match.span("username")
                        value = match.group("username")
                    found.append(Finding(start, end, kind, value))
        # Regex fallback/additional VN coverage; de-duplicate spans.
        for kind, pattern in (("EMAIL", EMAIL), ("PHONE", PHONE_VN), ("HOST", HOSTNAME)):
            for m in pattern.finditer(text):
                found.append(Finding(m.start(), m.end(), kind, m.group()))
        for match in SYSLOG_TIMESTAMP_HOST.finditer(text):
            host = match.group("host")
            try:
                ipaddress.ip_address(host)
            except ValueError:
                start, end = match.span("host")
                found.append(Finding(start, end, "HOST", host))
        for pattern in USERNAME_PATTERNS:
            for match in pattern.finditer(text):
                for group, value in match.groupdict().items():
                    if group.startswith("username") and value:
                        start, end = match.span(group)
                        found.append(Finding(start, end, "USER", value))
        unique = {(f.start, f.end, f.kind): f for f in found}
        return sorted(unique.values(), key=lambda x: (x.start, x.end))
