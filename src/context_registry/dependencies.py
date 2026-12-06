"""M6: dependency tracking và hàng đợi re-triage bền (docs/context_registry.md 7.1).

SQLite thay cho Postgres ở giai đoạn thư viện (cùng hợp đồng, bền qua khởi động lại). `UNIQUE(event_id, cluster_id)` chống trùng;
lease + backoff + dead-letter; kết quả re-triage là QUYẾT ĐỊNH MỚI (append-only), không sửa quyết định cũ và không tự đóng/mở lại incident analyst đã xử lý.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from src.context_registry.keys import natural_key
from src.context_registry.store import InMemoryRegistryStore

_SCHEMA = """
CREATE TABLE IF NOT EXISTS dep(verdict_id TEXT NOT NULL, cluster_id TEXT NOT NULL, kind TEXT NOT NULL, context_id TEXT, context_version INTEGER,
  evidence_id TEXT, missing_kind TEXT, missing_key TEXT, registry_seq INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS dep_context ON dep(context_id);
CREATE INDEX IF NOT EXISTS dep_evidence ON dep(evidence_id);
CREATE INDEX IF NOT EXISTS dep_missing ON dep(missing_kind, missing_key);
CREATE TABLE IF NOT EXISTS queue(event_id TEXT NOT NULL, cluster_id TEXT NOT NULL, reason TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 5,
  status TEXT NOT NULL DEFAULT 'PENDING', attempts INTEGER NOT NULL DEFAULT 0, not_before TEXT NOT NULL, lease_until TEXT, worker TEXT, last_error TEXT,
  PRIMARY KEY(event_id, cluster_id));
CREATE TABLE IF NOT EXISTS decision(cluster_id TEXT NOT NULL, n INTEGER NOT NULL, body TEXT NOT NULL, event_id TEXT, PRIMARY KEY(cluster_id, n));
CREATE UNIQUE INDEX IF NOT EXISTS decision_event ON decision(cluster_id, event_id) WHERE event_id IS NOT NULL;
"""
_CONTEXT_EVENTS = ("REVOKED", "INVALIDATED", "SUPERSEDED", "EVIDENCE_CORRECTED")


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


class DependencyDb:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self._db = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
        self._mutex = threading.RLock()  # một kết nối dùng chung giữa các thread: tuần tự hóa
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    # --- dependency ---------------------------------------------------
    def record(self, verdict_id: str, cluster_id: str, deps: list[dict[str, Any]], registry_seq: int) -> None:
        """Ghi các phụ thuộc của một verdict (khớp `contracts/context_dependency.json`). Ghi lại cùng verdict thay thế bộ cũ."""
        self._db.execute("BEGIN")
        try:
            self._db.execute("DELETE FROM dep WHERE verdict_id=?", (verdict_id,))
            for d in deps:
                missing = d.get("missing") or {}
                self._db.execute("INSERT INTO dep VALUES(?,?,?,?,?,?,?,?,?)", (verdict_id, cluster_id, d["kind"], d.get("context_id"), d.get("context_version"), d.get("evidence_id"), missing.get("kind"), missing.get("claim_natural_key"), registry_seq))
            self._db.execute("COMMIT")
        except Exception:
            self._db.execute("ROLLBACK")
            raise

    def clusters_for_context(self, context_id: str) -> set[str]:
        return {r[0] for r in self._db.execute("SELECT DISTINCT cluster_id FROM dep WHERE context_id=?", (context_id,))}

    def clusters_for_evidence(self, evidence_id: str) -> set[str]:
        return {r[0] for r in self._db.execute("SELECT DISTINCT cluster_id FROM dep WHERE evidence_id=?", (evidence_id,))}

    def clusters_missing(self, kind: str, key: str) -> set[str]:
        return {r[0] for r in self._db.execute("SELECT DISTINCT cluster_id FROM dep WHERE kind='MISSING_CONTEXT' AND missing_kind=? AND missing_key=?", (kind, key))}

    # --- hàng đợi -----------------------------------------------------
    def enqueue(self, event_id: str, cluster_id: str, reason: str, now: datetime, priority: int = 5) -> bool:
        """True nếu mới; False nếu đã có (chống trùng, idempotent)."""
        cur = self._db.execute("INSERT OR IGNORE INTO queue(event_id,cluster_id,reason,priority,not_before) VALUES(?,?,?,?,?)", (event_id, cluster_id, reason, priority, _iso(now)))
        return cur.rowcount == 1

    def lease(self, worker: str, now: datetime, ttl: timedelta = timedelta(minutes=5), max_attempts: int = 5) -> dict[str, Any] | None:
        """Nhận một mục. Mục LEASED đã hết lease mà quá `max_attempts` (worker chết trước khi `fail`) vào DEAD, không nhận lại vô hạn."""
        with self._mutex:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute("UPDATE queue SET status='DEAD', last_error='lease hết hạn quá max_attempts', lease_until=NULL WHERE status='LEASED' AND lease_until<=? AND attempts>=?", (_iso(now), max_attempts))
                row = self._db.execute(
                    "SELECT event_id,cluster_id,reason,attempts FROM queue WHERE ((status='PENDING' AND not_before<=?) OR (status='LEASED' AND lease_until<=?)) ORDER BY priority, not_before LIMIT 1",
                    (_iso(now), _iso(now)),
                ).fetchone()
                if row is None:
                    self._db.execute("COMMIT")
                    return None
                until = _iso(now + ttl)
                self._db.execute("UPDATE queue SET status='LEASED', worker=?, lease_until=?, attempts=attempts+1 WHERE event_id=? AND cluster_id=?", (worker, until, row[0], row[1]))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return {"event_id": row[0], "cluster_id": row[1], "reason": row[2], "attempts": row[3] + 1, "worker": worker, "lease_until": until}

    def ack(self, event_id: str, cluster_id: str, worker: str, now: datetime) -> bool:
        """Chỉ worker đang giữ lease còn hạn mới ack được; ack muộn (lease đã hết hoặc đã chuyển người) trả False và không đổi gì."""
        with self._mutex:
            cur = self._db.execute("UPDATE queue SET status='DONE', lease_until=NULL WHERE event_id=? AND cluster_id=? AND status='LEASED' AND worker=? AND lease_until>?", (event_id, cluster_id, worker, _iso(now)))
            return cur.rowcount == 1

    def fail(self, event_id: str, cluster_id: str, worker: str, now: datetime, error: str, max_attempts: int = 5, base_backoff: timedelta = timedelta(seconds=30), max_backoff: timedelta = timedelta(hours=1)) -> str | None:
        """Trả 'PENDING' / 'DEAD', hoặc None nếu không còn giữ lease (không đổi gì)."""
        with self._mutex:
            row = self._db.execute("SELECT attempts FROM queue WHERE event_id=? AND cluster_id=? AND status='LEASED' AND worker=? AND lease_until>?", (event_id, cluster_id, worker, _iso(now))).fetchone()
            if row is None:
                return None
            attempts = row[0]
            if attempts >= max_attempts:
                self._db.execute("UPDATE queue SET status='DEAD', last_error=?, lease_until=NULL WHERE event_id=? AND cluster_id=?", (error, event_id, cluster_id))
                return "DEAD"
            delay = min(base_backoff * (2 ** (attempts - 1)), max_backoff)
            self._db.execute("UPDATE queue SET status='PENDING', not_before=?, last_error=?, lease_until=NULL WHERE event_id=? AND cluster_id=?", (_iso(now + delay), error, event_id, cluster_id))
            return "PENDING"

    def dead_letters(self) -> list[dict[str, Any]]:
        """Hàng chết để cảnh báo vận hành (mục 7.1)."""
        rows = self._db.execute("SELECT event_id,cluster_id,reason,attempts,last_error FROM queue WHERE status='DEAD' ORDER BY event_id").fetchall()
        return [dict(zip(("event_id", "cluster_id", "reason", "attempts", "last_error"), r, strict=True)) for r in rows]

    def counts(self) -> dict[str, int]:
        return dict(self._db.execute("SELECT status, COUNT(*) FROM queue GROUP BY status").fetchall())

    # --- quyết định (append-only) --------------------------------------
    def add_decision(self, cluster_id: str, decision: dict[str, Any], event_id: str | None = None) -> tuple[int, bool]:
        """Thêm quyết định mới. Có `event_id`: idempotent theo (cluster, event) -> trả quyết định đã có và False."""
        with self._mutex:
            if event_id is not None:
                row = self._db.execute("SELECT n FROM decision WHERE cluster_id=? AND event_id=?", (cluster_id, event_id)).fetchone()
                if row:
                    return row[0], False
            n = (self._db.execute("SELECT COALESCE(MAX(n),0) FROM decision WHERE cluster_id=?", (cluster_id,)).fetchone()[0]) + 1
            self._db.execute("INSERT INTO decision VALUES(?,?,?,?)", (cluster_id, n, json.dumps({**decision, "n": n}, sort_keys=True, ensure_ascii=False), event_id))
            return n, True

    def decisions(self, cluster_id: str) -> list[dict[str, Any]]:
        return [json.loads(r[0]) for r in self._db.execute("SELECT body FROM decision WHERE cluster_id=? ORDER BY n", (cluster_id,))]

    def current_decision(self, cluster_id: str) -> dict[str, Any] | None:
        """Quyết định hiện hành = mới nhất KHÔNG phải đề xuất (đề xuất cho incident analyst đã xử lý không thay quyết định)."""
        real = [d for d in self.decisions(cluster_id) if not d.get("proposal_only")]
        return real[-1] if real else None


@dataclass
class SyncResult:
    enqueued: int = 0
    duplicates: int = 0
    last_seq: int = 0


def sync_events(store: InMemoryRegistryStore, db: DependencyDb, since_seq: int, now: datetime, only_clusters: set[str] | None = None) -> SyncResult:
    """Đọc nhật ký Registry từ `since_seq`, xác định cụm bị ảnh hưởng qua chỉ mục và đưa vào hàng đợi. Idempotent: chạy lại không trùng.
    - REVOKED/INVALIDATED/SUPERSEDED/EVIDENCE_CORRECTED: cụm đã dựa vào mục đó (hoặc evidence đó).
    - APPROVED: cụm đang thiếu đúng context đó (missing_context khớp khóa tự nhiên) có thể đóng được -> re-triage."""
    result = SyncResult(last_seq=since_seq)
    for event in store.log_snapshot()[since_seq:]:
        clusters: set[str] = set()
        reason = event["type"]
        if event["type"] in _CONTEXT_EVENTS:
            clusters |= db.clusters_for_context(event["item_id"])
            if event["type"] == "EVIDENCE_CORRECTED":
                clusters |= db.clusters_for_evidence(event["payload"]["evidence_id"])
        elif event["type"] == "APPROVED":
            item = store.get(event["item_id"], store.current_time())
            if item is not None:
                clusters |= db.clusters_missing(item["kind"], natural_key(item["kind"], item["claim"]))
        priority = 1 if event["type"] in ("REVOKED", "INVALIDATED") else 5  # mất hiệu lực trước, cơ hội đóng sau
        for cluster in sorted(clusters if only_clusters is None else clusters & only_clusters):
            if db.enqueue(f"{event['seq']}:{event['type']}:{event['item_id']}", cluster, reason, now, priority):
                result.enqueued += 1
            else:
                result.duplicates += 1
        result.last_seq = event["seq"]
    return result


_PROPOSAL_FIELDS = ("verdict", "close_suggestion", "evidence_refs", "context_refs", "coverage_evidence_ids", "context_snapshot_id", "as_of", "missing_context")


def record_and_check(store: InMemoryRegistryStore, db: DependencyDb, verdict_id: str, cluster_id: str, deps: list[dict[str, Any]], registry_seq: int, now: datetime) -> SyncResult:
    """Ghi phụ thuộc của verdict rồi đối chiếu NGAY các sự kiện `seq > registry_seq` (verdict ghi muộn không làm lọt sự kiện đã xảy ra giữa chừng)."""
    db.record(verdict_id, cluster_id, deps, registry_seq)
    return sync_events(store, db, registry_seq, now, only_clusters={cluster_id})


def apply_retriage(db: DependencyDb, cluster_id: str, new_decision: dict[str, Any], reason: str, analyst_handled: bool, event_id: str | None = None, at: datetime | None = None) -> dict[str, Any]:
    """Quyết định MỚI, giữ lịch sử, idempotent theo `event_id`. Incident analyst đã xử lý: chỉ GHI ĐỀ XUẤT (allowlist trường), `close_suggestion` luôn False,
    và đề xuất không trở thành quyết định hiện hành (`current_decision` bỏ qua)."""
    allowed = {k: new_decision[k] for k in _PROPOSAL_FIELDS if k in new_decision}
    record: dict[str, Any] = {"retriage_reason": reason, "event_id": event_id, "at": at.isoformat() if at else None}
    if analyst_handled:
        record.update(proposal_only=True, proposal=allowed, close_suggestion=False, suggested_close=bool(allowed.get("close_suggestion")))
    else:
        record.update(allowed, proposal_only=False, close_suggestion=bool(allowed.get("close_suggestion")))
    n, created = db.add_decision(cluster_id, record, event_id)
    return {**record, "n": n, "created": created}
