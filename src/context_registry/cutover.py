"""M5/M8: cờ cutover theo kind (LEGACY / SHADOW / ACTIVE) và quy tắc chuyển trạng thái (docs/context_registry.md mục 11).

Mặc định MỌI kind là LEGACY. ACTIVE bị chặn trừ khi toàn bộ cổng nghiệm thu được xác nhận tường minh và các kind mà nó phụ thuộc đã ACTIVE.
Ở ACTIVE không có fallback sang legacy: lỗi Registry cho kết quả fail-safe (NEEDS_EVIDENCE), không đọc nguồn cũ.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from src.context_registry.keys import natural_key
from src.context_registry.store import InMemoryRegistryStore

MODES = ("LEGACY", "SHADOW", "ACTIVE")
# Thứ tự kích hoạt theo dependency (mục 11): kind phụ thuộc các kind đứng trước nó.
ACTIVATION_ORDER = ("asset_identity", "sensor_declaration", "dns_resolver", "package_repository", "known_application_behavior")
DEPENDS_ON = {"sensor_declaration": ("asset_identity",), "dns_resolver": ("asset_identity",), "package_repository": ("asset_identity", "dns_resolver"), "known_application_behavior": ("asset_identity",)}
ACCEPTANCE_GATES = ("flags_off_equivalent", "empty_registry_fail_safe", "counterexamples_green", "revoke_during_triage", "shadow_diff_explained", "dependency_tracking", "security_review", "eval_final_unchanged", "rollback_rehearsed")


class CutoverError(ValueError):
    pass


@dataclass
class CutoverFlags:
    modes: dict[str, str] = field(default_factory=lambda: dict.fromkeys(ACTIVATION_ORDER, "LEGACY"))
    audit: list[dict[str, Any]] = field(default_factory=list)

    def mode(self, kind: str) -> str:
        return self.modes.get(kind, "LEGACY")

    def transition(self, kind: str, to: str, by: str, at: datetime, gates: dict[str, bool] | None = None, confirmed_by: tuple[str, ...] = ()) -> None:
        if kind not in self.modes or to not in MODES:
            raise CutoverError(f"kind hoặc chế độ không hợp lệ: {kind}, {to}")
        current = self.modes[kind]
        if current == to:
            raise CutoverError(f"{kind} đã ở {to}")
        if to == "ACTIVE":
            missing = [g for g in ACCEPTANCE_GATES if (gates or {}).get(g) is not True]
            if missing:
                raise CutoverError(f"chưa đủ cổng nghiệm thu để ACTIVE: {missing}")
            not_ready = [d for d in DEPENDS_ON.get(kind, ()) if self.modes[d] != "ACTIVE"]
            if not_ready:
                raise CutoverError(f"{kind} phụ thuộc {not_ready} chưa ACTIVE")
            if current != "SHADOW":
                raise CutoverError("phải qua SHADOW trước khi ACTIVE")
        if current == "ACTIVE" and to != "ACTIVE":
            dependents = [k for k, deps in DEPENDS_ON.items() if kind in deps and self.modes[k] == "ACTIVE"]
            if dependents:
                raise CutoverError(f"không rollback {kind} khi {dependents} đang ACTIVE (rollback theo thứ tự ngược)")
        self.modes[kind] = to
        self.audit.append({"at": at.isoformat(), "by": by, "kind": kind, "from": current, "to": to, "gates": dict(gates or {}), "confirmed_by": list(confirmed_by)})


def rollback_export(store: InMemoryRegistryStore, environment: str, kind: str, legacy_entries: list[dict[str, Any]], as_of: datetime) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Bản export legacy dùng khi rollback: loại mục có khóa tự nhiên khớp một mục Registry đã thu hồi/hết hạn/bị thay,
    và loại mục legacy không có khóa khớp (fail-safe: không đưa lại cái không kiểm được). Trả (giữ, loại kèm lý do)."""
    # Mỗi khóa lấy PHIÊN BẢN MỚI NHẤT (version cao nhất, hòa thì id lớn nhất); chỉ APPROVED còn hạn mới được giữ (allowlist, không phải danh sách đen).
    latest: dict[str, tuple[int, str, str]] = {}
    for item_id in store.item_ids(environment, kind):
        item = store.get(item_id, as_of)
        if item is None:
            continue
        status = item["status"]
        if status == "APPROVED" and as_of >= datetime.fromisoformat(item["expires_at"].replace("Z", "+00:00")):
            status = "EXPIRED"
        key = natural_key(kind, item["claim"])
        rank = (item["version"], item_id, status)
        if key not in latest or rank[:2] > latest[key][:2]:
            latest[key] = rank
    kept, dropped = [], []
    for entry in legacy_entries:
        key = entry.get("claim_natural_key")
        found = latest.get(key) if key else None
        if found is None:
            dropped.append({"entry": entry, "reason": "NO_MATCHING_REGISTRY_KEY"})
        elif found[2] != "APPROVED":
            dropped.append({"entry": entry, "reason": f"REGISTRY_{found[2]}"})
        else:
            kept.append(entry)
    return kept, dropped


def decide(
    mode: str,
    legacy: Callable[[], bool],
    registry: Callable[[], bool],
    on_diff: Callable[[dict[str, Any]], None] | None = None,
    on_registry_error: Callable[[Exception], None] | None = None,
) -> bool:
    """Có được gợi ý đóng không, theo chế độ. LEGACY: chỉ legacy. SHADOW: legacy quyết định; Registry chạy song song, chỉ ghi diff, mọi lỗi
    (kể cả của `on_diff`) bị cô lập. ACTIVE: chỉ Registry; lỗi -> không đóng (không fallback sang legacy) và gọi `on_registry_error` để cảnh báo vận hành."""
    if mode == "LEGACY":
        return bool(legacy())
    if mode == "SHADOW":
        result = bool(legacy())
        try:
            shadow, error = bool(registry()), None
        except Exception as exc:  # noqa: BLE001 - shadow không được làm hỏng đường chính
            shadow, error = False, repr(exc)
        if on_diff is not None:
            category = "SAME" if shadow == result else "REGISTRY_WOULD_BLOCK" if result else "REGISTRY_WOULD_OPEN"
            try:
                on_diff({"legacy": result, "registry": shadow, "category": "REGISTRY_ERROR" if error else category, "error": error})
            except Exception:  # noqa: BLE001, S110 - ghi diff hỏng không được đổi verdict
                pass
        return result
    if mode == "ACTIVE":
        try:
            return bool(registry())
        except Exception as exc:  # noqa: BLE001
            if on_registry_error is not None:
                on_registry_error(exc)
            return False
    raise CutoverError(f"chế độ lạ: {mode}")
