"""Data structures for the AlertSense Privacy & Injection Guard (D1.1)."""

from dataclasses import dataclass, field
from typing import Any


@dataclass
class GuardResult:
    alert: dict[str, Any]
    injection_matches: list[dict[str, str]] = field(default_factory=list)
