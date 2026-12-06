"""Kết nối Postgres cho API.

API kết nối bằng user thuộc role `alertsense_app` (db/README.md). Mọi thao tác ghi của người phải
đặt danh tính bằng `actor_transaction`, để trigger audit (0002, 0005) ghi đúng người thực hiện.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg.types.json import Jsonb


class DatabaseUnavailableError(RuntimeError):
    """DATABASE_URL không phải Postgres hoặc không kết nối được."""


def connect(database_url: str) -> psycopg.Connection:
    # Nhận URL postgres(ql):// hoặc chuỗi conninfo "key=value"; từ chối scheme khác (sqlite:// của template).
    if "://" in database_url and not database_url.startswith(("postgresql://", "postgres://")):
        raise DatabaseUnavailableError("DATABASE_URL phải là Postgres cho API AlertSense")
    try:
        return psycopg.connect(database_url, connect_timeout=5)
    except psycopg.OperationalError as exc:
        raise DatabaseUnavailableError("Không kết nối được Postgres") from exc


@contextmanager
def actor_transaction(
    conn: psycopg.Connection, actor_id: str, role: str, request_id: str | None = None
) -> Iterator[psycopg.Connection]:
    """Transaction có SET LOCAL app.actor_id / app.actor_role / app.request_id."""
    with conn.transaction():
        conn.execute("SELECT set_config('app.actor_id', %s, true)", (str(actor_id),))
        conn.execute("SELECT set_config('app.actor_role', %s, true)", (str(role),))
        if request_id:
            conn.execute("SELECT set_config('app.request_id', %s, true)", (request_id,))
        yield conn


def insert_cluster_if_missing(conn: psycopg.Connection, cluster: Mapping[str, Any]) -> None:
    """Ghi một Cluster (contracts/cluster.json) nếu chưa có. Cụm là dữ liệu của pre-triage (B1.4), không sửa."""
    key = cluster["key"]
    conn.execute(
        """INSERT INTO clusters (cluster_id, cluster_config_version, scenario, split, rule_id, host, src_ip,
               first_ts, last_ts, alert_count, doc_ids, representative_doc_id, suricata_signatures,
               suppression, reopen, payload)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
           ON CONFLICT (cluster_id) DO NOTHING""",
        (
            cluster["cluster_id"], cluster["cluster_config_version"], cluster["scenario"], cluster["split"],
            key["rule_id"], key["host"], key["src_ip"], cluster["first_ts"], cluster["last_ts"],
            cluster["alert_count"], list(cluster["doc_ids"]), cluster["representative_doc_id"],
            list(cluster.get("suricata_signatures") or []), cluster.get("suppression"), cluster.get("reopen", False),
            Jsonb(dict(cluster)),
        ),
    )  # fmt: skip
