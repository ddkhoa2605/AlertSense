"""Kho phiên bản policy đã duyệt (`policy_versions`) và feedback làm đầu vào cho gợi ý (6.8).

Duyệt chạy trong `locked()`: một `actor_transaction` giữ khoá advisory theo family, nên hai Lead bấm cùng lúc thì người
sau chờ rồi đọc lại trạng thái mới. Audit do trigger `trg_policy_versions_audit` (0002) ghi. Không có DELETE và không sửa
nội dung bản cũ (quyền ở 0005): mỗi lần duyệt thêm một dòng, bản trước chuyển `retired`.

`InMemoryPolicyRepository` cho test API không cần Postgres; đọc feedback từ `InMemoryTriageRepository`.
"""

from __future__ import annotations

import hashlib
import logging
import threading
from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from datetime import UTC, datetime
from typing import Any, Protocol

import psycopg

from src.api.auth.rbac import Actor
from src.api.core.db import actor_transaction

logger = logging.getLogger("alertsense.policy")


class PolicyConflictError(RuntimeError):
    """Policy hoặc gợi ý đã đổi (người khác vừa duyệt), hoặc DB từ chối. API trả 409."""


class PolicyRepository(Protocol):
    def approved(self) -> list[dict[str, Any]]: ...
    def history(self) -> list[dict[str, Any]]: ...
    def feedback(self) -> list[dict[str, Any]]: ...
    def locked(self, family: str, actor: Actor) -> AbstractContextManager[None]: ...
    def replace_approved(self, family: str, version: int, content_yaml: str, actor: Actor) -> None: ...


def content_sha256(content_yaml: str) -> str:
    return hashlib.sha256(content_yaml.encode("utf-8")).hexdigest()


def _iso(value: datetime | None) -> str | None:
    return None if value is None else value.isoformat().replace("+00:00", "Z")


_HISTORY = ("family", "version", "content_yaml", "sha256", "status", "source", "created_by", "approved_by", "approved_at",
            "created_at")  # fmt: skip
_FEEDBACK = ("id", "action", "human_label", "family", "policy_version", "matched_row")


class PostgresPolicyRepository:
    def __init__(self, conn: psycopg.Connection):
        self.conn = conn

    def approved(self) -> list[dict[str, Any]]:
        with self.conn.transaction():
            rows = self.conn.execute(
                "SELECT family, version, sha256, content_yaml FROM policy_versions WHERE status = 'approved' ORDER BY family"
            ).fetchall()
        return [dict(zip(("family", "version", "sha256", "content_yaml"), r, strict=True)) for r in rows]

    def history(self) -> list[dict[str, Any]]:
        with self.conn.transaction():
            rows = self.conn.execute(
                """SELECT p.family, p.version, p.content_yaml, p.sha256, p.status, p.source, c.email, a.email, p.approved_at,
                          p.created_at
                     FROM policy_versions p
                     LEFT JOIN users c ON c.id = p.created_by
                     LEFT JOIN users a ON a.id = p.approved_by
                    ORDER BY p.family, p.version DESC"""
            ).fetchall()
        out = [dict(zip(_HISTORY, r, strict=True)) for r in rows]
        return [{**r, "approved_at": _iso(r["approved_at"]), "created_at": _iso(r["created_at"])} for r in out]

    def feedback(self) -> list[dict[str, Any]]:
        """Feedback của cụm trong family. Các trường policy do trigger 0002 chép từ verdict mà người sửa đã xem, nên
        feedback trên verdict cũ (cụm triage lại sau đó) vẫn mang đúng phiên bản policy cũ."""
        with self.conn.transaction():
            rows = self.conn.execute(
                f"SELECT {', '.join(_FEEDBACK)} FROM feedback WHERE family IS NOT NULL ORDER BY id"
            ).fetchall()
        return [dict(zip(_FEEDBACK, r, strict=True)) for r in rows]

    @contextmanager
    def locked(self, family: str, actor: Actor) -> Iterator[None]:
        try:
            with actor_transaction(self.conn, actor.id, actor.role, actor.request_id):
                # Khoá nhả khi transaction kết thúc; câu SELECT sau đó thấy mọi bản đã commit (READ COMMITTED).
                self.conn.execute("SELECT pg_advisory_xact_lock(hashtextextended('policy_versions:' || %s, 0))", (family,))
                yield
        except (psycopg.errors.IntegrityError, psycopg.errors.RaiseException) as exc:
            logger.warning("DB từ chối phiên bản policy %s: %s", family, exc.diag.message_primary or exc)
            raise PolicyConflictError("DB từ chối phiên bản policy: tải lại rồi thử lại") from exc

    def replace_approved(self, family: str, version: int, content_yaml: str, actor: Actor) -> None:
        """Gọi trong `locked()`: cho nghỉ bản đang approved (kể cả bản cũ hơn file, bản hỏng) rồi ghi bản mới."""
        self.conn.execute(
            "UPDATE policy_versions SET status = 'retired' WHERE family = %s AND status = 'approved'", (family,)
        )
        self.conn.execute(
            """INSERT INTO policy_versions (family, version, content_yaml, sha256, status, source, created_by, approved_by,
                   approved_at)
               VALUES (%s, %s, %s, %s, 'approved', 'suggested', %s, %s, now())""",
            (family, version, content_yaml, content_sha256(content_yaml), actor.id, actor.id),
        )


class InMemoryPolicyRepository:
    """Cùng hành vi với bản Postgres. `triage` là InMemoryTriageRepository; `emails` thay cho JOIN users."""

    def __init__(self, triage: Any = None, emails: Mapping[str, str] | None = None):
        self.triage = triage
        self.emails = dict(emails or {})
        self.rows: list[dict[str, Any]] = []
        self._lock = threading.RLock()

    def approved(self) -> list[dict[str, Any]]:
        return [dict(r) for r in list(self.rows) if r["status"] == "approved"]

    def history(self) -> list[dict[str, Any]]:
        return [dict(r) for r in sorted(self.rows, key=lambda r: (r["family"], -r["version"]))]

    def feedback(self) -> list[dict[str, Any]]:
        if self.triage is None:
            return []
        verdicts = {r.run["run_id"]: r.verdict for r in self.triage.records}
        out = []
        for i, d in enumerate(self.triage.decisions, start=1):
            v = verdicts[d["run_id"]]
            if v.get("family") is not None:
                out.append({"id": i, "action": d["action"], "human_label": d["label"], "family": v["family"],
                            "policy_version": v["policy_version"], "matched_row": v["matched_row"]})  # fmt: skip
        return out

    @contextmanager
    def locked(self, family: str, actor: Actor) -> Iterator[None]:
        with self._lock:
            yield

    def replace_approved(self, family: str, version: int, content_yaml: str, actor: Actor) -> None:
        if any((r["family"], r["version"]) == (family, version) for r in self.rows):
            raise PolicyConflictError("DB từ chối phiên bản policy: trùng (family, version)")
        now = _iso(datetime.now(UTC))
        who = self.emails.get(actor.id, actor.id)
        rows = [{**r, "status": "retired"} if r["family"] == family and r["status"] == "approved" else r for r in self.rows]
        self.rows = [*rows, {
            "family": family, "version": version, "content_yaml": content_yaml, "sha256": content_sha256(content_yaml),
            "status": "approved", "source": "suggested", "created_by": who, "approved_by": who, "approved_at": now,
            "created_at": now}]  # fmt: skip
