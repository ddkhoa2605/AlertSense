"""Lưu kết quả triage (C2.1): run, cụm, evidence, verdict, routing vào Postgres; đọc lại cho hàng đợi.

Một lần triage ghi trong MỘT transaction có actor (`actor_transaction`): trigger audit ghi đúng người bấm triage, và
lỗi ở bất kỳ bảng nào (ràng buộc R17, trigger routing 0007) thì không để lại run dở. Các trigger của C1.1 kiểm lại
mọi quy tắc của hợp đồng ở phía DB, nên dữ liệu sai bị từ chối ngay cả khi code phía trên sai.

`InMemoryTriageRepository` cho test API không cần Postgres.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

import psycopg
from psycopg.types.json import Jsonb

from src.api.approvals.repository import in_memory_proposed, insert_proposed, proposed_approval
from src.api.auth.rbac import Actor
from src.api.core.db import actor_transaction, insert_cluster_if_missing
from src.api.review.rules import DecisionPlan


class TriageConflictError(RuntimeError):
    """DB từ chối bản ghi (trùng run_id, lệch phạm vi run / cụm, routing trái verdict). API trả 409."""


class DecisionConflictError(RuntimeError):
    """Trạng thái hàng đợi đã đổi giữa lúc đọc và lúc ghi (hai người quyết định cùng lúc), hoặc DB từ chối. API trả 409."""


@dataclass(frozen=True)
class TriageRecord:
    run: dict[str, Any]
    cluster: Mapping[str, Any]
    ledger: Sequence[dict[str, Any]]
    verdict: dict[str, Any]
    routing: dict[str, Any]


class TriageRepository(Protocol):
    """`latest()` / `latest_for()` trả {verdict, routing, verdict_id, created_at, queue_status, decision} của lần triage
    gần nhất; `created_at` là giờ lưu verdict (ISO 8601 UTC, `snapshot_at` của Investigation Summary, D13); `decision` là
    quyết định gần nhất của analyst (C2.2) hoặc None."""

    def save(self, record: TriageRecord, actor: Actor) -> None: ...
    def latest(self) -> dict[str, dict[str, Any]]: ...
    def latest_for(self, cluster_id: str) -> dict[str, Any] | None: ...
    def decide(self, cluster_id: str, verdict_id: int | str, plan: DecisionPlan, actor: Actor) -> dict[str, Any]: ...
    def decisions_for(self, cluster_id: str) -> list[dict[str, Any]]: ...
    def feedback_stats(self) -> list[dict[str, Any]]: ...
    def get_run(self, run_id: str) -> dict[str, Any] | None: ...
    def get_ledger(self, run_id: str) -> list[dict[str, Any]] | None: ...
    def llm_cost_since(self, ts: datetime) -> float: ...


def _iso(value: datetime | str) -> str:
    """ISO 8601 UTC có hậu tố Z. Postgres trả timestamptz theo múi giờ của phiên (máy demo +07:00), nên phải đổi về UTC
    để cùng một thời điểm luôn ra cùng một chuỗi (D13: `snapshot_at` nằm trong body tất định của Investigation Summary)."""
    if isinstance(value, str):
        return value
    if value.tzinfo is not None:
        value = value.astimezone(UTC)
    return value.isoformat().replace("+00:00", "Z")


_EVIDENCE_COLUMNS = (
    "evidence_id, run_id, cluster_id, question_id, tool, query_template, params, status, source_index, "
    "source_doc_id, source_field, value, host_alert_count_in_window, untrusted, query_hash, retrieved_at"
)


def _evidence_row(row: tuple) -> dict[str, Any]:
    (evidence_id, run_id, cluster_id, question_id, tool, query_template, params, status, index, doc_id, field,
     value, host_count, untrusted, query_hash, retrieved_at) = row  # fmt: skip
    return {
        "schema_version": "1",
        "evidence_id": evidence_id,
        "run_id": run_id,
        "cluster_id": cluster_id,
        "question_id": question_id,
        "tool": tool,
        "query_template": query_template,
        "params": params,
        "status": status,
        "source": {"index": index, "doc_id": doc_id, "field": field} if index is not None else None,
        "value": value,
        "host_alert_count_in_window": host_count,
        "untrusted": untrusted,
        "query_hash": query_hash,
        "retrieved_at": _iso(retrieved_at),
    }


class PostgresTriageRepository:
    def __init__(self, conn: psycopg.Connection):
        self.conn = conn

    def save(self, record: TriageRecord, actor: Actor) -> None:
        run, cluster = record.run, record.cluster
        try:
            with actor_transaction(self.conn, actor.id, actor.role, actor.request_id):
                self.conn.execute(
                    """INSERT INTO runs (run_id, config, split, git_sha, git_tag, cluster_config_version, context_tag,
                           model, temperature, repeat_index, started_at, finished_at, payload)
                       VALUES (%(run_id)s, %(config)s, %(split)s, %(git_sha)s, %(git_tag)s, %(cluster_config_version)s,
                           %(context_tag)s, %(model)s, %(temperature)s, %(repeat_index)s, %(started_at)s,
                           %(finished_at)s, %(payload)s)""",
                    {**{k: run.get(k) for k in (
                        "run_id", "config", "split", "git_sha", "git_tag", "cluster_config_version", "context_tag",
                        "model", "temperature", "repeat_index", "started_at", "finished_at")}, "payload": Jsonb(run)},
                )  # fmt: skip
                # Lần triage sau của cùng cụm dùng lại bản ghi cũ.
                insert_cluster_if_missing(self.conn, cluster)
                for ev in record.ledger:
                    source = ev["source"] or {}
                    self.conn.execute(
                        f"INSERT INTO evidence ({_EVIDENCE_COLUMNS}) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        (
                            ev["evidence_id"], ev["run_id"], ev["cluster_id"], ev["question_id"], ev["tool"],
                            ev["query_template"], Jsonb(ev["params"]), ev["status"], source.get("index"),
                            source.get("doc_id"), source.get("field"),
                            None if ev["value"] is None else Jsonb(ev["value"]),
                            ev["host_alert_count_in_window"], ev["untrusted"], ev["query_hash"], ev["retrieved_at"],
                        ),
                    )  # fmt: skip
                verdict_id = self.conn.execute(
                    "INSERT INTO verdicts (payload) VALUES (%s) RETURNING id", (Jsonb(record.verdict),)
                ).fetchone()[0]
                # C6.3: verdict đề xuất chặn IP / khoá tài khoản thì tạo approval chờ Tier-2, cùng transaction
                if (proposal := proposed_approval(record.verdict, cluster)) is not None:
                    insert_proposed(self.conn, verdict_id, proposal)
                routing = record.routing
                self.conn.execute(
                    "INSERT INTO routing_decisions (run_id, cluster_id, route, rule_applied, thresholds) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (routing["run_id"], routing["cluster_id"], routing["route"], routing["rule_applied"],
                     Jsonb(routing["thresholds"])),
                )  # fmt: skip
        except (psycopg.errors.IntegrityError, psycopg.errors.RaiseException) as exc:
            raise TriageConflictError(f"DB từ chối kết quả triage: {exc.diag.message_primary or exc}") from exc

    _LATEST_SQL = """SELECT DISTINCT ON (v.cluster_id) v.payload, r.run_id, r.cluster_id, r.route, r.rule_applied,
                            r.thresholds, v.id, c.queue_status, v.created_at
                       FROM verdicts v
                       JOIN routing_decisions r ON r.run_id = v.run_id AND r.cluster_id = v.cluster_id
                       JOIN clusters c ON c.cluster_id = v.cluster_id
                      {where}
                      ORDER BY v.cluster_id, v.created_at DESC, v.id DESC"""
    _DECISION_SQL = """SELECT DISTINCT ON (f.cluster_id) f.cluster_id, f.action, f.human_label, f.human_priority, f.reason,
                              f.created_at, u.email, v.run_id
                         FROM feedback f
                         JOIN users u ON u.id = f.user_id
                         JOIN verdicts v ON v.id = f.verdict_id
                        {where}
                        ORDER BY f.cluster_id, f.created_at DESC, f.id DESC"""

    @staticmethod
    def _entry(row: Sequence[Any], decision: dict[str, Any] | None) -> dict[str, Any]:
        return {"verdict": row[0], "routing": _routing(row[1:6]), "verdict_id": row[6], "queue_status": row[7],
                "created_at": _iso(row[8]), "decision": decision}  # fmt: skip

    def latest(self) -> dict[str, dict[str, Any]]:
        """cluster_id → kết quả triage gần nhất + trạng thái hàng đợi + quyết định gần nhất (trang hàng đợi)."""
        with self.conn.transaction():
            rows = self.conn.execute(self._LATEST_SQL.format(where="")).fetchall()
            decisions = {d["cluster_id"]: d for d in map(_decision, self.conn.execute(
                self._DECISION_SQL.format(where="")).fetchall())}  # fmt: skip
        return {row[2]: self._entry(row, decisions.get(row[2])) for row in rows}

    def latest_for(self, cluster_id: str) -> dict[str, Any] | None:
        """Như `latest()` nhưng chỉ một cụm (trang chi tiết), dùng `ix_verdicts_cluster` thay vì quét mọi verdict."""
        with self.conn.transaction():
            row = self.conn.execute(
                self._LATEST_SQL.format(where="WHERE v.cluster_id = %s"), (cluster_id,)
            ).fetchone()
            decision = self.conn.execute(
                self._DECISION_SQL.format(where="WHERE f.cluster_id = %s"), (cluster_id,)
            ).fetchone()
        return None if row is None else self._entry(row, _decision(decision) if decision else None)

    def decide(self, cluster_id: str, verdict_id: int | str, plan: DecisionPlan, actor: Actor) -> dict[str, Any]:
        """Ghi feedback + đổi queue_status trong một transaction có actor (trigger audit ghi cả hai).

        UPDATE chỉ áp khi trạng thái vẫn là `plan.expected_status`: hai người bấm cùng lúc thì người sau nhận 409.
        """
        try:
            with actor_transaction(self.conn, actor.id, actor.role, actor.request_id):
                # cluster_id / rule_id / family / matched_row do trigger chép từ verdict (0002), không tin client
                self.conn.execute(
                    """INSERT INTO feedback (verdict_id, user_id, action, human_label, human_priority, reason, cluster_id,
                           rule_id)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, '')""",
                    (verdict_id, actor.id, plan.action, plan.human_label, plan.human_priority, plan.reason, cluster_id),
                )  # fmt: skip
                updated = self.conn.execute(
                    "UPDATE clusters SET queue_status = %s WHERE cluster_id = %s AND queue_status = %s",
                    (plan.new_status, cluster_id, plan.expected_status),
                ).rowcount
                if updated != 1:
                    raise DecisionConflictError("Trạng thái cụm vừa đổi (có người khác vừa quyết định): tải lại")
        except (psycopg.errors.IntegrityError, psycopg.errors.RaiseException) as exc:
            raise DecisionConflictError(f"DB từ chối quyết định: {exc.diag.message_primary or exc}") from exc
        entry = self.latest_for(cluster_id)
        assert entry is not None
        return entry

    def decisions_for(self, cluster_id: str) -> list[dict[str, Any]]:
        """Mọi quyết định của analyst cho cụm, mới nhất trước (lịch sử ai xem, quyết gì, khi nào, lý do)."""
        with self.conn.transaction():
            rows = self.conn.execute(
                """SELECT f.cluster_id, f.action, f.human_label, f.human_priority, f.reason, f.created_at, u.email, v.run_id
                     FROM feedback f
                     JOIN users u ON u.id = f.user_id
                     JOIN verdicts v ON v.id = f.verdict_id
                    WHERE f.cluster_id = %s
                    ORDER BY f.created_at DESC, f.id DESC""",
                (cluster_id,),
            ).fetchall()
        return [_decision(r) for r in rows]

    def feedback_stats(self) -> list[dict[str, Any]]:
        """Số quyết định theo (family, rule): accept / override / escalate (MVP 6.11: override rate chỉ policy cần chỉnh)."""
        with self.conn.transaction():
            rows = self.conn.execute(
                """SELECT family, rule_id, count(*) FILTER (WHERE action = 'accept'),
                          count(*) FILTER (WHERE action = 'override'), count(*) FILTER (WHERE action = 'escalate')
                     FROM feedback GROUP BY family, rule_id ORDER BY family NULLS LAST, rule_id"""
            ).fetchall()
        return [{"family": f, "rule_id": r, "accept": a, "override": o, "escalate": e} for f, r, a, o, e in rows]

    def llm_cost_since(self, ts: datetime) -> float:
        """Tổng chi phí LLM (USD) của các verdict ghi từ `ts` (C6.2: CostGuard truyền 00:00 hôm nay giờ địa phương)."""
        with self.conn.transaction():
            row = self.conn.execute(
                "SELECT coalesce(sum(cost_usd), 0) FROM verdicts WHERE created_at >= %s", (ts,)
            ).fetchone()
        return float(row[0])

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self.conn.transaction():
            run = self.conn.execute("SELECT payload FROM runs WHERE run_id = %s", (run_id,)).fetchone()
            if run is None:
                return None
            verdicts = self.conn.execute(
                "SELECT payload FROM verdicts WHERE run_id = %s ORDER BY cluster_id", (run_id,)
            ).fetchall()
            routing = self.conn.execute(
                "SELECT run_id, cluster_id, route, rule_applied, thresholds FROM routing_decisions "
                "WHERE run_id = %s ORDER BY cluster_id",
                (run_id,),
            ).fetchall()
        return {"run": run[0], "verdicts": [v[0] for v in verdicts], "routing": [_routing(r) for r in routing]}

    def get_ledger(self, run_id: str) -> list[dict[str, Any]] | None:
        with self.conn.transaction():
            if self.conn.execute("SELECT 1 FROM runs WHERE run_id = %s", (run_id,)).fetchone() is None:
                return None
            rows = self.conn.execute(
                f"SELECT {_EVIDENCE_COLUMNS} FROM evidence WHERE run_id = %s ORDER BY evidence_id", (run_id,)
            ).fetchall()
        return [_evidence_row(r) for r in rows]


def _decision(row: Sequence[Any]) -> dict[str, Any]:
    cluster_id, action, label, priority, reason, created_at, email, run_id = row
    return {"cluster_id": cluster_id, "action": action, "label": label, "priority": priority, "reason": reason,
            "decided_at": _iso(created_at), "decided_by": email, "run_id": run_id}  # fmt: skip


def _routing(row: Sequence[Any]) -> dict[str, Any]:
    run_id, cluster_id, route, rule_applied, thresholds = row
    return {
        "schema_version": "1",
        "run_id": run_id,
        "cluster_id": cluster_id,
        "route": route,
        "rule_applied": rule_applied,
        "thresholds": thresholds,
    }


class InMemoryTriageRepository:
    """Kho trong bộ nhớ cho test API không cần Postgres (cùng hành vi trùng run_id, cùng luật trạng thái hàng đợi)."""

    def __init__(self) -> None:
        self.records: list[TriageRecord] = []
        self.actors: list[Actor] = []
        self.queue_status: dict[str, str] = {}
        self.decisions: list[dict[str, Any]] = []
        self.approvals: list[dict[str, Any]] = []  # dùng chung với InMemoryApprovalRepository
        self.saved_at: list[datetime] = []  # như verdicts.created_at

    def save(self, record: TriageRecord, actor: Actor) -> None:
        if any(r.run["run_id"] == record.run["run_id"] for r in self.records):
            raise TriageConflictError(f"run_id {record.run['run_id']} đã có")
        if (proposal := proposed_approval(record.verdict, record.cluster)) is not None:
            in_memory_proposed(self.approvals, len(self.records), proposal)  # verdict_id = chỉ số trong records
        self.records.append(record)
        self.saved_at.append(datetime.now(UTC))
        self.actors.append(actor)
        self.queue_status.setdefault(record.cluster["cluster_id"], "new")  # như insert_cluster_if_missing

    def _entry(self, index: int, r: TriageRecord) -> dict[str, Any]:
        cid = r.cluster["cluster_id"]
        decision = next((d for d in reversed(self.decisions) if d["cluster_id"] == cid), None)
        return {"verdict": r.verdict, "routing": r.routing, "verdict_id": index, "queue_status": self.queue_status[cid],
                "created_at": _iso(self.saved_at[index]), "decision": decision}  # fmt: skip

    def latest(self) -> dict[str, dict[str, Any]]:
        return {r.cluster["cluster_id"]: self._entry(i, r) for i, r in enumerate(self.records)}

    def latest_for(self, cluster_id: str) -> dict[str, Any] | None:
        return self.latest().get(cluster_id)

    def decide(self, cluster_id: str, verdict_id: int | str, plan: DecisionPlan, actor: Actor) -> dict[str, Any]:
        if self.queue_status.get(cluster_id) != plan.expected_status:
            raise DecisionConflictError("Trạng thái cụm vừa đổi (có người khác vừa quyết định): tải lại")
        record = self.records[int(verdict_id)]
        self.decisions.append({
            "cluster_id": cluster_id, "action": plan.action, "label": plan.human_label,
            "priority": plan.human_priority, "reason": plan.reason, "decided_at": "2026-11-19T00:00:00Z",
            "decided_by": actor.id, "run_id": record.run["run_id"],
        })  # fmt: skip
        self.queue_status[cluster_id] = plan.new_status
        return self.latest_for(cluster_id)  # type: ignore[return-value]

    def decisions_for(self, cluster_id: str) -> list[dict[str, Any]]:
        return [d for d in reversed(self.decisions) if d["cluster_id"] == cluster_id]

    def feedback_stats(self) -> list[dict[str, Any]]:
        by_cluster = {r.cluster["cluster_id"]: r for r in self.records}
        counts: dict[tuple[str | None, str], dict[str, int]] = {}
        for d in self.decisions:
            r = by_cluster[d["cluster_id"]]
            key = (r.verdict.get("family"), r.cluster["key"]["rule_id"])
            counts.setdefault(key, {"accept": 0, "override": 0, "escalate": 0})[d["action"]] += 1
        return [{"family": f, "rule_id": rule, **c} for (f, rule), c in sorted(counts.items(), key=lambda kv: str(kv[0]))]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        found = [r for r in self.records if r.run["run_id"] == run_id]
        if not found:
            return None
        return {"run": found[0].run, "verdicts": [r.verdict for r in found], "routing": [r.routing for r in found]}

    def get_ledger(self, run_id: str) -> list[dict[str, Any]] | None:
        found = [r for r in self.records if r.run["run_id"] == run_id]
        return [e for r in found for e in r.ledger] if found else None

    def llm_cost_since(self, ts: datetime) -> float:
        return float(sum(r.verdict["cost_usd"] for r, at in zip(self.records, self.saved_at, strict=True) if at >= ts))
