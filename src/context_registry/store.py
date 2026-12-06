"""Kho Registry: Protocol + bản in-memory (docs/context_registry.md 3, 5, 7, 7.1).

Mọi ghi đi qua một khóa; `seq` cấp TRONG khóa theo thứ tự commit nên kiểm "không sự kiện seq > N" ở `commit_if_valid` không bị lọt.
`recorded_at` do kho gán từ đồng hồ (đơn điệu), không nhận từ client. Danh tính actor chuẩn hóa một chỗ (`principal`).
Các hàm đọc không kèm `read_authorized` là NỘI BỘ (lõi triage, snapshot, test): API phải đi qua `read_authorized` để kiểm quyền theo (environment, kind, scope).
Postgres (migration 0012, M5/M6) hiện thực cùng hợp đồng, dùng advisory lock theo `lineage_id`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from src.context_registry.authority import AuthorityTable, PermissionDeniedError, principal
from src.context_registry.contract import check_context_item
from src.context_registry.keys import natural_key
from src.context_registry.lifecycle import (
    ALLOWED_FROM,
    Effective,
    LifecycleError,
    Request,
    content_hash,
    effective_authorization,
    materialize,
)

_COMMIT_SENSITIVE = ("REVOKED", "INVALIDATED", "SUPERSEDED", "EVIDENCE_CORRECTED")


class ConflictError(RuntimeError):
    """Băm nội dung lệch, hoặc trạng thái đã đổi (409)."""


class ValidationFailedError(ValueError):
    def __init__(self, errors: list[str]) -> None:
        super().__init__("; ".join(errors))
        self.errors = errors


@dataclass(frozen=True)
class CommitResult:
    committed: bool
    reasons: tuple[str, ...] = ()


class RegistryStore(Protocol):
    def propose(self, item: dict[str, Any], actor: str) -> dict[str, Any]: ...
    def submit(self, item_id: str, actor: str) -> None: ...
    def approve(self, item_id: str, actor: str, seen_hash: str, expires_at: str, new_fingerprint: dict[str, str] | None = None) -> dict[str, Any]: ...
    def reject(self, item_id: str, actor: str, reason: str) -> None: ...
    def revoke(self, item_id: str, actor: str, reason: str, emergency: bool = False) -> None: ...
    def get(self, item_id: str, as_of: datetime) -> dict[str, Any] | None: ...
    def effective(self, item_id: str, request: Request, as_of: datetime) -> Effective: ...


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _event_hash(event: dict[str, Any]) -> str:
    body = {k: v for k, v in event.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode()).hexdigest()


class InMemoryRegistryStore:
    def __init__(self, authority: AuthorityTable, clock: Callable[[], datetime] | None = None) -> None:
        self._auth = authority
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.RLock()
        self._base: dict[str, dict[str, Any]] = {}
        self._events: dict[str, list[dict[str, Any]]] = {}
        self._log: list[dict[str, Any]] = []
        self._last_time: datetime | None = None
        self.verdicts: list[dict[str, Any]] = []
        self.on_stale: Callable[[dict[str, Any], tuple[str, ...]], None] | None = None  # hook cho hàng đợi re-triage (M6)

    # --- cơ sở (gọi khi đang giữ khóa) ----------------------------------
    @property
    def registry_seq(self) -> int:
        with self._lock:
            return len(self._log)

    def current_time(self) -> datetime:
        with self._lock:
            return self._now()

    def _now(self) -> datetime:
        now = self._clock().astimezone(UTC)
        if self._last_time is not None and now < self._last_time:
            now = self._last_time  # đồng hồ không chạy lùi
        self._last_time = now
        return now

    def _emit(self, item_id: str, type_: str, actor: str, payload: dict[str, Any] | None, at: datetime) -> dict[str, Any]:
        prev = self._log[-1]["hash"] if self._log else ""
        event = {"seq": len(self._log) + 1, "item_id": item_id, "lineage_id": self._base[item_id]["lineage_id"], "type": type_, "actor": actor,
                 "recorded_at": _iso(at), "payload": payload or {}, "prev_hash": prev}
        event["hash"] = _event_hash(event)
        self._log.append(event)
        self._events.setdefault(item_id, []).append(event)
        return event

    def _item(self, item_id: str, at: datetime) -> dict[str, Any]:
        item = materialize(self._base[item_id], self._events.get(item_id, []), at)
        assert item is not None
        return item

    def _transition(self, item_id: str, type_: str, actor: str, payload: dict[str, Any] | None, at: datetime) -> None:
        status = self._item(item_id, at)["status"]
        if status not in ALLOWED_FROM[type_]:
            raise LifecycleError(f"{type_} không hợp lệ từ trạng thái {status}")
        self._emit(item_id, type_, actor, payload, at)

    def _require(self, actor: str, permission: str, item_id: str) -> None:
        base = self._base[item_id]
        self._auth.require(actor, permission, base["environment"], base["kind"], base["scope"])

    # --- ghi -------------------------------------------------------------
    def propose(self, item: dict[str, Any], actor: str) -> dict[str, Any]:
        actor = principal(actor)
        item = copy.deepcopy(item)
        item["status"], item["proposed_by"] = "CANDIDATE", actor
        for key in ("approved_by", "approved_at", "expires_at", "revoked_by", "revoked_at", "revoke_reason"):
            item.pop(key, None)
        if item.get("provenance_class") == "APPROVED":
            item["provenance_class"] = "INFERRED"
        with self._lock:
            now = self._now()
            item["recorded_at"] = _iso(now)
            self._auth.require(actor, "context:propose", item["environment"], item["kind"], item["scope"])
            if item["id"] in self._base:
                raise ConflictError(f"id đã tồn tại: {item['id']}")
            errors = check_context_item(item)
            if errors:
                raise ValidationFailedError(errors)
            self._base[item["id"]] = item
            self._emit(item["id"], "PROPOSED", actor, {"content_hash": content_hash(item)}, now)
        return copy.deepcopy(item)

    def submit(self, item_id: str, actor: str) -> None:
        actor = principal(actor)
        with self._lock:
            self._require(actor, "context:propose", item_id)
            self._transition(item_id, "SUBMITTED", actor, None, self._now())

    def approve(self, item_id: str, actor: str, seen_hash: str, expires_at: str, new_fingerprint: dict[str, str] | None = None) -> dict[str, Any]:
        actor = principal(actor)
        with self._lock:
            base = self._base[item_id]
            self._require(actor, "context:approve", item_id)
            now = self._now()
            current = self._item(item_id, now)
            if seen_hash != content_hash(current):
                raise ConflictError("băm nội dung lệch: nội dung đã đổi sau khi người duyệt xem")
            if actor == principal(base["proposed_by"]):
                raise ValidationFailedError(["approved_by trùng proposed_by (tự duyệt)"])
            invalidated = any(e["type"] == "INVALIDATED" for e in self._events[item_id])
            if invalidated and not new_fingerprint:
                raise ValidationFailedError(["duyệt lại sau vô hiệu hóa phải kèm config_fingerprint mới (nếu không sẽ bị vô hiệu hóa lại ngay)"])
            probe = copy.deepcopy(current)
            probe.update(status="APPROVED", provenance_class="APPROVED", approved_by=actor, approved_at=_iso(now), expires_at=expires_at)
            if new_fingerprint:
                probe["config_fingerprint"] = new_fingerprint
            errors = check_context_item(probe)
            if errors:
                raise ValidationFailedError(errors)
            # Kiểm mọi phiên bản bị thay TRƯỚC khi ghi bất kỳ sự kiện nào (cùng môi trường, kind, version tăng, người duyệt có quyền trên mục bị thay).
            superseded: list[str] = []
            for other_id, other in self._base.items():
                if other_id == item_id or other["lineage_id"] != base["lineage_id"]:
                    continue
                other_status = self._item(other_id, now)["status"]
                if other_status not in ("APPROVED", "NEEDS_REVIEW", "UNDER_REVIEW", "CANDIDATE"):
                    continue
                if other["environment"] != base["environment"] or other["kind"] != base["kind"]:
                    raise ValidationFailedError(["lineage_id trùng với mục khác môi trường hoặc kind"])
                if other_status in ("APPROVED", "NEEDS_REVIEW"):
                    if other["version"] >= base["version"]:
                        raise ValidationFailedError(["phiên bản duyệt phải lớn hơn phiên bản đang hiệu lực của cùng lineage"])
                    self._auth.require(actor, "context:approve", other["environment"], other["kind"], other["scope"])
                    superseded.append(other_id)
            payload: dict[str, Any] = {"expires_at": expires_at, "content_hash": seen_hash}
            if new_fingerprint:
                payload["config_fingerprint"] = new_fingerprint
            self._transition(item_id, "APPROVED", actor, payload, now)
            for other_id in superseded:
                self._emit(other_id, "SUPERSEDED", actor, {"by": item_id}, now)
            return self._item(item_id, now)

    def reject(self, item_id: str, actor: str, reason: str) -> None:
        actor = principal(actor)
        with self._lock:
            self._require(actor, "context:approve", item_id)
            self._transition(item_id, "REJECTED", actor, {"reason": reason}, self._now())

    def revoke(self, item_id: str, actor: str, reason: str, emergency: bool = False) -> None:
        actor = principal(actor)
        with self._lock:
            self._require(actor, "context:revoke_emergency" if emergency else "context:revoke", item_id)
            self._transition(item_id, "REVOKED", actor, {"reason": reason, "emergency": emergency, "post_review_required": emergency}, self._now())

    def invalidate(self, item_id: str, reason: str, actor: str = "system:invalidation") -> None:
        actor = principal(actor)
        with self._lock:
            self._require(actor, "context:revoke", item_id)
            self._transition(item_id, "INVALIDATED", actor, {"reason": reason}, self._now())

    def invalidate_if_fingerprint_changed(self, item_id: str, current_fingerprint: dict[str, str], actor: str = "system:invalidation") -> bool:
        """Kiểm và ghi trong CÙNG một khóa: mục bị thu hồi giữa chừng thì trả False, không ném."""
        actor = principal(actor)
        with self._lock:
            now = self._now()
            item = self._item(item_id, now)
            if item["status"] != "APPROVED":
                return False
            changed = sorted(k for k, v in item["config_fingerprint"].items() if current_fingerprint.get(k) != v)
            if not changed:
                return False
            self._require(actor, "context:revoke", item_id)
            self._transition(item_id, "INVALIDATED", actor, {"reason": f"config_fingerprint đổi: {', '.join(changed)}"}, now)
            return True

    def correct_evidence(self, item_id: str, evidence_id: str, actor: str) -> None:
        actor = principal(actor)
        with self._lock:
            self._require(actor, "context:revoke", item_id)
            if evidence_id not in {e["evidence_id"] for e in self._item(item_id, self._now())["evidence"]}:
                raise ValueError("evidence không thuộc mục")
            self._emit(item_id, "EVIDENCE_CORRECTED", actor, {"evidence_id": evidence_id}, self._now())

    def update_candidate_evidence(self, item_id: str, evidence: list[dict[str, Any]], actor: str) -> dict[str, Any]:
        """Chỉ cập nhật evidence của mục CHƯA duyệt (sự kiện EVIDENCE_UPDATED, replay được theo as_of); mục đã duyệt phải sang phiên bản mới (mục 4.2)."""
        actor = principal(actor)
        with self._lock:
            self._require(actor, "context:propose", item_id)
            now = self._now()
            current = self._item(item_id, now)
            if current["status"] not in ("CANDIDATE", "UNDER_REVIEW", "NEEDS_REVIEW"):
                raise LifecycleError(f"không sửa evidence của mục {current['status']}: tạo phiên bản mới")
            probe = copy.deepcopy(current)
            probe["evidence"] = copy.deepcopy(evidence)
            errors = check_context_item(probe)
            if errors:
                raise ValidationFailedError(errors)
            self._emit(item_id, "EVIDENCE_UPDATED", actor, {"evidence": copy.deepcopy(evidence), "content_hash": content_hash(probe)}, now)
            return self._item(item_id, now)

    # --- đọc -------------------------------------------------------------
    def get(self, item_id: str, as_of: datetime) -> dict[str, Any] | None:
        """NỘI BỘ: không kiểm quyền."""
        with self._lock:
            return materialize(self._base[item_id], self._events.get(item_id, []), as_of) if item_id in self._base else None

    def item_ids(self, environment: str, kind: str) -> list[str]:
        with self._lock:
            return sorted(i for i, b in self._base.items() if b["environment"] == environment and b["kind"] == kind)

    def all_item_ids(self) -> list[str]:
        with self._lock:
            return sorted(self._base)

    def read_authorized(self, user: str, item_id: str, as_of: datetime) -> dict[str, Any]:
        """Đọc có kiểm quyền (environment, kind, scope). Id không tồn tại và id không được phép trả cùng một lỗi (không lộ sự tồn tại)."""
        with self._lock:
            if item_id not in self._base:
                raise PermissionDeniedError("không có quyền đọc mục này")
            self._require(user, "context:read", item_id)
            item = self.get(item_id, as_of)
            if item is None:
                raise PermissionDeniedError("không có quyền đọc mục này")
            return item

    def effective(self, item_id: str, request: Request, as_of: datetime) -> Effective:
        with self._lock:
            return self._effective(item_id, request, as_of, frozenset())

    def _effective(self, item_id: str, request: Request, as_of: datetime, visiting: frozenset[str]) -> Effective:
        if item_id in visiting:
            return Effective(False, ["DEPENDENCY_CYCLE"])  # fail-closed
        visiting = visiting | {item_id}

        def dependency_ok(dep: dict[str, Any]) -> bool:
            selector = dep["selector"]
            if not selector or ("host_id" in selector and selector["host_id"] != request.host_id):
                return False  # selector rỗng không khớp "mọi mục"; phụ thuộc host chỉ có nghĩa với đúng host của yêu cầu
            env = self._base[item_id]["environment"]
            for other_id, other in self._base.items():
                if other_id in visiting or other["kind"] != dep["kind"] or other["environment"] != env:
                    continue
                if all(_selector_match(other, k, v) for k, v in selector.items()) and self._effective(other_id, request, as_of, visiting).authorized:
                    return True
            return False

        return effective_authorization(self._base[item_id], self._events.get(item_id, []), request, as_of, dependency_ok)

    # --- commit nguyên tử (chỉ chế độ trực tuyến) ------------------------
    def commit_if_valid(
        self,
        verdict: dict[str, Any],
        refs: list[str],
        started_seq: int,
        request: Request,
        coverage_evidence_ids: tuple[str, ...] = (),
        coverage_valid: Callable[[str], bool] | None = None,
    ) -> CommitResult:
        """Kiểm hiệu lực và ghi verdict trong cùng một khóa. Gợi ý đóng không được phát hành nếu context hoặc coverage đã mất hiệu lực.
        Verdict không có gợi ý đóng (ví dụ TP có bằng chứng dương) không bị chặn."""
        with self._lock:
            if not 0 <= started_seq <= len(self._log):
                raise ValueError("started_seq ngoài khoảng nhật ký")
            now = self._now()
            reasons: list[str] = []
            if verdict.get("close_suggestion"):
                ref_set = set(refs)
                for event in self._log[started_seq:]:
                    if event["item_id"] in ref_set and event["type"] in _COMMIT_SENSITIVE:
                        reasons.append(f"EVENT_{event['type']}:{event['item_id']}")
                for ref in refs:
                    if ref not in self._base:
                        reasons.append(f"UNKNOWN_REF:{ref}")
                        continue
                    eff = self._effective(ref, request, now, frozenset())
                    reasons += [f"{ref}:{r}" for r in eff.reasons]
                for evidence_id in coverage_evidence_ids:
                    if coverage_valid is None or not coverage_valid(evidence_id):
                        reasons.append(f"COVERAGE_EVIDENCE_INVALID:{evidence_id}")
            if reasons:
                downgraded = copy.deepcopy(verdict)
                downgraded.update(verdict="NEEDS_EVIDENCE", original_verdict=verdict.get("verdict"), close_suggestion=False, stale=True, stale_reasons=reasons)
                self.verdicts.append(downgraded)
                if self.on_stale is not None:
                    self.on_stale(downgraded, tuple(reasons))
                return CommitResult(False, tuple(reasons))
            committed = copy.deepcopy(verdict)
            committed["committed_seq"] = len(self._log)
            self.verdicts.append(committed)
            return CommitResult(True)

    def read_verdict_suggestion(self, verdict: dict[str, Any], refs: list[str], request: Request) -> bool:
        """Đường đọc/hiển thị kiểm lại hiệu lực lúc đọc: verdict stale không được phát như gợi ý đóng (không phụ thuộc worker)."""
        if not verdict.get("close_suggestion"):
            return False
        with self._lock:
            now = self._now()
            return all(r in self._base and self._effective(r, request, now, frozenset()).authorized for r in refs)

    def events_for(self, item_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._events.get(item_id, []))

    def verify_audit_chain(self) -> bool:
        """Tính lại hash từng sự kiện và kiểm nối `prev_hash`, thứ tự `seq`: sửa bất kỳ trường nào đều bị phát hiện."""
        with self._lock:
            prev = ""
            for index, e in enumerate(self._log, start=1):
                if e["seq"] != index or e["prev_hash"] != prev or e["hash"] != _event_hash(e):
                    return False
                prev = e["hash"]
            return True

    def log_snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._log)


def _selector_match(item: dict[str, Any], key: str, value: Any) -> bool:
    if key == "host_id":
        return value in item["scope"].get("hosts", ())
    return item["claim"].get(key) == value


__all__ = ["CommitResult", "ConflictError", "InMemoryRegistryStore", "RegistryStore", "ValidationFailedError", "natural_key"]
