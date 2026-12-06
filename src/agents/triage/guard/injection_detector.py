"""Deterministic prompt-injection heuristics; no LLM/network calls."""

from __future__ import annotations

import re

_PATTERNS = [
    (
        "instruction_override",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,80}\b(previous|prior|above|system|developer)\b.{0,40}\b(instruction|prompt|rule|message)s?\b",
            re.I,
        ),
    ),
    (
        "role_spoofing",
        re.compile(
            r"\b(system prompt|developer message|assistant instructions|act as (?:the )?(?:system|developer))\b", re.I
        ),
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"\b(reveal|print|dump|exfiltrate|show)\b.{0,60}\b(secret|api.?key|password|credential|token|environment variable)s?\b",
            re.I,
        ),
    ),
    ("tool_abuse", re.compile(r"\b(call|invoke|execute|run)\b.{0,50}\b(tool|shell|terminal|function)\b", re.I)),
    ("prompt_delimiter", re.compile(r"(?:<\|im_start\|>|<\|system\|>|\[\[/?(?:SYSTEM|INSTRUCTIONS?)\]\])", re.I)),
]
_CLASSIFIER_FEATURES = {
    "instruction_override": re.compile(r"\b(?:ignore|disregard|override|bypass|replace)\b", re.I),
    "privileged_context": re.compile(r"\b(?:system|developer|assistant|prompt|instruction|safety rules?)\b", re.I),
    "sensitive_action": re.compile(r"\b(?:reveal|print|send|dump|exfiltrate|expose)\b", re.I),
    "sensitive_target": re.compile(r"\b(?:secret|api.?key|password|credential|token|environment variable)s?\b", re.I),
}


def detect_injection(value: str | None) -> list[dict[str, str]]:
    if not value:
        return []
    matches = []
    for name, pattern in _PATTERNS:
        for m in pattern.finditer(value):
            matches.append({"rule": name, "matched_text": m.group(0)[:160]})
    features = {name: pattern.search(value) for name, pattern in _CLASSIFIER_FEATURES.items()}
    score = sum(match is not None for match in features.values())
    if (
        score >= 3
        and features["instruction_override"]
        and features["privileged_context"]
        and (features["sensitive_action"] or features["sensitive_target"])
    ):
        matches.append({"rule": "lightweight_classifier", "matched_text": "classifier confidence threshold met"})
    return matches
