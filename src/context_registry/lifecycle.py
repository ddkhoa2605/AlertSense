"""Vòng đời event-sourced và hiệu lực thực (docs/context_registry.md 3.8, 7).

Trạng thái KHÔNG đọc từ "hiện tại": dựng lại từ sự kiện có `recorded_at <= as_of`. Hết hạn tính theo thời gian lúc đọc, không cần worker;
sự kiện `EXPIRY_RECORDED` chỉ là bản ghi hậu kiểm và không dùng cho quyết định.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from src.context_registry.contract import parse_time

# Sự kiện -> trạng thái ghi. EXPIRY_RECORDED và EVIDENCE_CORRECTED không đổi trạng thái quyết định.
EVENT_STATUS = {
    "PROPOSED": "CANDIDATE",
    "SUBMITTED": "UNDER_REVIEW",
    "APPROVED": "APPROVED",
    "REJECTED": "REJECTED",
    "REVOKED": "REVOKED",
    "INVALIDATED": "NEEDS_REVIEW",
    "SUPERSEDED": "SUPERSEDED",
}
ALLOWED_FROM: dict[str, set[str]] = {
    "SUBMITTED": {"CANDIDATE", "NEEDS_REVIEW"},
    "APPROVED": {"UNDER_REVIEW"},
    "REJECTED": {"CANDIDATE", "UNDER_REVIEW", "NEEDS_REVIEW"},
    "REVOKED": {"APPROVED", "NEEDS_REVIEW"},
    "INVALIDATED": {"APPROVED"},
    "SUPERSEDED": {"APPROVED", "NEEDS_REVIEW"},
}
HOST_DEPENDENT_KINDS = {"asset_identity", "dns_resolver", "package_repository", "known_application_behavior"}
POINT_DEPENDENT_KINDS = {"dns_resolver", "package_repository", "known_application_behavior"}


class LifecycleError(ValueError):
    """Chuyển trạng thái không hợp lệ."""


def content_hash(item: dict[str, Any]) -> str:
    """Băm nội dung người duyệt phải thấy: claim + scope + evidence (duyệt gắn với băm này, mục 5)."""
    payload = {k: item[k] for k in ("kind", "environment", "lineage_id", "version", "claim", "scope", "evidence", "requires", "config_fingerprint") if k in item}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def events_at(events: list[dict[str, Any]], as_of: datetime) -> list[dict[str, Any]]:
    """Chỉ sự kiện đã ghi tại `as_of`, theo thứ tự `seq` (không dùng tương lai)."""
    return sorted((e for e in events if parse_time(e["recorded_at"]) <= as_of), key=lambda e: e["seq"])


def materialize(base: dict[str, Any], events: list[dict[str, Any]], as_of: datetime) -> dict[str, Any] | None:
    """Mục tại `as_of`: None nếu mục chưa được ghi lúc đó. `status` là trạng thái ghi, KHÔNG phải hiệu lực thực."""
    if parse_time(base["recorded_at"]) > as_of:
        return None
    item = copy.deepcopy(base)
    item["status"] = "CANDIDATE"
    for event in events_at(events, as_of):
        kind = event["type"]
        if kind == "EVIDENCE_UPDATED":
            item["evidence"] = copy.deepcopy(event["payload"]["evidence"])
        elif kind == "EVIDENCE_CORRECTED":
            item.setdefault("_corrected_evidence", []).append(event["payload"]["evidence_id"])
        elif kind in EVENT_STATUS:
            item["status"] = EVENT_STATUS[kind]
            payload = event.get("payload", {})
            if kind == "APPROVED":
                if "config_fingerprint" in payload:
                    item["config_fingerprint"] = dict(payload["config_fingerprint"])
                item.update(approved_by=event["actor"], approved_at=event["recorded_at"], expires_at=payload["expires_at"], provenance_class="APPROVED")
            elif kind == "REVOKED":
                item.update(revoked_by=event["actor"], revoked_at=event["recorded_at"], revoke_reason=payload["reason"])
    return item


def decision_status(item: dict[str, Any]) -> str:
    return item["status"]


@dataclass
class Request:
    """Một câu hỏi về hiệu lực: host đã resolve (M3), điểm quan sát, path, thời điểm quan sát."""

    host_id: str | None = None
    identity_state: str = "UNKNOWN"
    observation_point: str | None = None
    path: str | None = None
    event_time: datetime | None = None


@dataclass
class Effective:
    authorized: bool
    reasons: list[str] = field(default_factory=list)
    status: str = "CANDIDATE"


def effective_authorization(base: dict[str, Any], events: list[dict[str, Any]], request: Request, as_of: datetime, dependency_ok: Any = None) -> Effective:
    """Tính hiệu lực thực tại `as_of`. `dependency_ok(requires_item) -> bool` quyết định điều kiện 6."""
    item = materialize(base, events, as_of)
    if item is None:
        return Effective(False, ["NOT_YET_RECORDED"])
    reasons: list[str] = []
    status = item["status"]
    if status != "APPROVED":
        reasons.append(f"STATUS_{status}")
        return Effective(False, reasons, status)
    if as_of >= parse_time(item["expires_at"]):
        reasons.append("EXPIRED")
    reasons += _scope_reasons(item, request)
    corrected = set(item.get("_corrected_evidence", ()))
    if corrected & {e["evidence_id"] for e in item["evidence"]}:
        reasons.append("EVIDENCE_CORRECTED")
    for dep in item.get("requires", ()):
        if dependency_ok is None or not dependency_ok(dep):
            reasons.append(f"DEPENDENCY_NOT_EFFECTIVE:{dep['kind']}")
    return Effective(not reasons, reasons, status)


def _path_within(path: str, allowed: str) -> bool:
    """`scope.paths` là TIỀN TỐ theo ranh giới thư mục: `/ubuntu` chứa `/ubuntu/dists/x` nhưng không chứa `/ubuntu-evil`."""
    allowed = allowed.rstrip("/")
    return path == allowed or path.startswith(allowed + "/")


def _scope_reasons(item: dict[str, Any], request: Request) -> list[str]:
    reasons: list[str] = []
    kind, scope = item["kind"], item["scope"]
    if kind in HOST_DEPENDENT_KINDS:
        if request.identity_state != "RESOLVED" or request.host_id is None:
            reasons.append(f"IDENTITY_{request.identity_state}")
        elif request.host_id not in scope.get("hosts", ()):
            reasons.append("HOST_OUT_OF_SCOPE")
    if (kind in POINT_DEPENDENT_KINDS or scope.get("observation_points")) and request.observation_point not in scope.get("observation_points", ()):
        reasons.append("OBSERVATION_POINT_OUT_OF_SCOPE")
    if scope.get("paths"):
        if request.path is None:
            reasons.append("PATH_REQUIRED")  # mục giới hạn path không được authorize khi yêu cầu không nói path (fail-closed)
        elif not any(_path_within(request.path, allowed) for allowed in scope["paths"]):
            reasons.append("PATH_OUT_OF_SCOPE")
    if request.event_time is not None and request.event_time.tzinfo is None:
        reasons.append("EVENT_TIME_NAIVE")
    elif kind == "asset_identity" and request.event_time is not None:
        windows = item["claim"]["addresses"]
        if not any(parse_time(a["valid_from"]) <= request.event_time and ("valid_to" not in a or request.event_time < parse_time(a["valid_to"])) for a in windows):
            reasons.append("EVENT_TIME_OUTSIDE_VALIDITY")
    return reasons
