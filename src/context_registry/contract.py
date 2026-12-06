"""Ràng buộc chéo của ContextItem mà JSON Schema không diễn đạt được (docs/context_registry.md mục 3).

`check_context_item` gọi schema trước, rồi kiểm các quy tắc giữa nhiều trường. Trả danh sách lỗi (rỗng = hợp lệ);
không ném ngoại lệ vì dữ liệu sai là kết quả bình thường của người nhập, không phải lỗi chương trình.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from src.agents.triage.contracts import validate

# Trần hiệu lực (ngày) tính từ approved_at, theo kind (mục 3.3). Mặc định 90.
DEFAULT_EXPIRY_DAYS = 90
EXPIRY_CAP_DAYS: dict[str, int] = {"asset_identity": 180, "dns_resolver": 180, "sensor_declaration": 180}
PERSONAL_ARCHIVE_EXPIRY_DAYS = 30

# Status chưa qua duyệt không được mang provenance APPROVED.
_UNAPPROVED_STATUSES = {"CANDIDATE", "UNDER_REVIEW", "REJECTED"}


def parse_time(value: str) -> datetime:
    """ISO-8601 có múi giờ (hoặc `Z`) -> datetime UTC. Không có múi giờ bị coi là lỗi dữ liệu."""
    parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value[-1:] in "Zz" else value)
    if parsed.tzinfo is None:
        raise ValueError(f"thiếu múi giờ: {value}")
    return parsed.astimezone(UTC)


def expiry_cap_days(item: dict[str, Any]) -> int:
    if item["kind"] == "package_repository" and item["claim"].get("personal_archive"):
        return PERSONAL_ARCHIVE_EXPIRY_DAYS
    return EXPIRY_CAP_DAYS.get(item["kind"], DEFAULT_EXPIRY_DAYS)


def _covered(item: dict[str, Any], covers_key: str) -> set[str]:
    """Hợp phần bao phủ của evidence CÒN hiệu lực (bỏ evidence đã bị thay). Giới hạn M1: hợp theo từng chiều, không kiểm tổ hợp host × path."""
    covered: set[str] = set()
    for evidence in item["evidence"]:
        if "superseded_by" not in evidence:
            covered.update(evidence.get("covers", {}).get(covers_key, ()))
    return covered


def check_context_item(item: dict[str, Any]) -> list[str]:
    errors = validate(item, "context_item")
    if errors:
        return errors
    out: list[str] = []
    kind, claim, scope, status = item["kind"], item["claim"], item["scope"], item["status"]

    # Thời gian: parse được và đúng thứ tự.
    try:
        times = {k: parse_time(item[k]) for k in ("recorded_at", "approved_at", "expires_at", "revoked_at", "valid_from", "valid_to") if k in item}
    except ValueError as exc:
        return [f"thời gian không hợp lệ: {exc}"]
    if "approved_at" in times and "expires_at" in times:
        if times["expires_at"] <= times["approved_at"]:
            out.append("expires_at phải sau approved_at")
        elif times["expires_at"] - times["approved_at"] > timedelta(days=expiry_cap_days(item)):
            out.append(f"expires_at vượt trần {expiry_cap_days(item)} ngày của kind {kind}")
    if "valid_from" in times and "valid_to" in times and times["valid_to"] <= times["valid_from"]:
        out.append("valid_to phải sau valid_from")
    if "revoked_at" in times and "approved_at" in times and times["revoked_at"] < times["approved_at"]:
        out.append("revoked_at không được trước approved_at")

    # Tách nhiệm: người duyệt khác người đề xuất.
    if item.get("approved_by") and item["approved_by"].strip().lower() == item["proposed_by"].strip().lower():
        out.append("approved_by trùng proposed_by (tự duyệt)")

    # provenance APPROVED chỉ đi với status đã qua duyệt.
    if item["provenance_class"] == "APPROVED" and status in _UNAPPROVED_STATUSES:
        out.append(f"provenance_class APPROVED không đi với status {status}")

    # scope phải nằm trong phần evidence bao phủ.
    for scope_key, covers_key in (("hosts", "host_ids"), ("observation_points", "observation_points"), ("paths", "paths"), ("zones", "zones")):
        extra = set(scope.get(scope_key, ())) - _covered(item, covers_key)
        if extra:
            out.append(f"scope.{scope_key} vượt phần evidence bao phủ: {sorted(extra)}")

    # Nhất quán host theo kind.
    hosts = set(scope.get("hosts", ()))
    if kind == "asset_identity" and hosts != {claim["host_id"]}:
        out.append("asset_identity: scope.hosts phải đúng là host_id của claim")
    if kind == "dns_resolver" and claim["host_id"] not in hosts:
        out.append("dns_resolver: scope.hosts phải chứa host_id của claim")
    if kind == "known_application_behavior" and not hosts <= set(claim["host_ids"]):
        out.append("known_application_behavior: scope.hosts phải nằm trong claim.host_ids")
    if kind == "package_repository" and claim["personal_archive"] and not scope.get("paths"):
        out.append("package_repository personal_archive: scope.paths bắt buộc (cùng host có thể chứa kho khác)")
    try:
        if kind == "asset_identity":
            for address in claim["addresses"]:
                if "valid_to" in address and parse_time(address["valid_to"]) <= parse_time(address["valid_from"]):
                    out.append(f"asset_identity: địa chỉ {address['ip']} có valid_to không sau valid_from")
        if kind == "sensor_declaration":
            for source in claim["sources"]:
                if "expected_from" in source and "expected_to" in source and parse_time(source["expected_to"]) <= parse_time(source["expected_from"]):
                    out.append(f"sensor_declaration: {source['source_id']} có expected_to không sau expected_from")
    except ValueError as exc:
        out.append(f"thời gian không hợp lệ: {exc}")
    return out


LAYER_PROVES = {
    "operational": {"SENSOR_PROCESS_ALIVE", "SENSOR_CAPTURING", "SENSOR_VIEW", "E2E_CANARY"},
    "data": {"COLLECTOR_DELIVERY", "COLLECTOR_ORDER", "REPLICA_AGREEMENT", "E2E_CANARY"},
}


def check_observation_evidence(ev: dict[str, Any]) -> list[str]:
    """Ràng buộc chéo của bằng chứng quan sát: `proves` đúng lớp, scope.source_id khớp, interval đúng thứ tự, không tự thay chính mình."""
    errors = validate(ev, "observation_evidence")
    if errors:
        return errors
    out: list[str] = []
    bad = set(ev["proves"]) - LAYER_PROVES[ev["layer"]]
    if bad:
        out.append(f"proves {sorted(bad)} không thuộc lớp {ev['layer']}")
    if ev["scope"]["source_id"] != ev["source_id"]:
        out.append("scope.source_id phải bằng source_id")
    if ev.get("supersedes_id") == ev["id"]:
        out.append("supersedes_id không được bằng id")
    try:
        if parse_time(ev["interval"]["to"]) <= parse_time(ev["interval"]["from"]):
            out.append("interval.to phải sau interval.from")
    except ValueError as exc:
        out.append(f"thời gian không hợp lệ: {exc}")
    return out
