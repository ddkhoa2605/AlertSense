"""Helper nạp dữ liệu theo hợp đồng vào schema C1.1 (chỉ dùng trong test)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import psycopg
import pytest
from psycopg.types.json import Jsonb

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "contracts" / "examples"


def load_example(name: str):
    return copy.deepcopy(json.loads((EXAMPLES / name).read_text(encoding="utf-8")))


def make_run(run_id: str = "run-20261116-dev-D-01", config: str = "D") -> dict:
    run = load_example("run.valid.json")
    run.update(run_id=run_id, config=config)
    return run


def make_cluster(cluster_id: str = "cl-russellmitchell-31", split: str = "dev") -> dict:
    """Cluster theo contracts/cluster.json (hợp đồng của Hạnh)."""
    scenario = cluster_id.split("-")[1]
    return {
        "schema_version": "1",
        "cluster_id": cluster_id,
        "cluster_config_version": "v1",
        "scenario": scenario,
        "split": split,
        "key": {"rule_id": "31151", "host": "HOST_004", "src_ip": "NET_EXT.122"},
        "first_ts": "2022-01-24T03:00:00Z",
        "last_ts": "2022-01-24T03:46:00Z",
        "alert_count": 2,
        "doc_ids": ["1642996740.88211", "1642996741.88212"],
        "representative_doc_id": "1642996740.88211",
        "suricata_signatures": [],
        "suppression": None,
        "reopen": False,
    }


def insert_run(conn: psycopg.Connection, run: dict) -> None:
    conn.execute(
        """INSERT INTO runs (run_id, config, split, git_sha, git_tag, cluster_config_version,
               context_tag, model, temperature, repeat_index, started_at, finished_at, payload)
           VALUES (%(run_id)s, %(config)s, %(split)s, %(git_sha)s, %(git_tag)s, %(cluster_config_version)s,
               %(context_tag)s, %(model)s, %(temperature)s, %(repeat_index)s, %(started_at)s,
               %(finished_at)s, %(payload)s)""",
        {**{k: run.get(k) for k in (
            "run_id", "config", "split", "git_sha", "git_tag", "cluster_config_version", "context_tag",
            "model", "temperature", "repeat_index", "started_at", "finished_at")}, "payload": Jsonb(run)},
    )


def insert_cluster(conn: psycopg.Connection, cluster: dict) -> None:
    conn.execute(
        """INSERT INTO clusters (cluster_id, cluster_config_version, scenario, split, rule_id, host, src_ip,
               first_ts, last_ts, alert_count, doc_ids, representative_doc_id, suricata_signatures,
               suppression, reopen, payload)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            cluster["cluster_id"], cluster["cluster_config_version"], cluster["scenario"], cluster["split"],
            cluster["key"]["rule_id"], cluster["key"]["host"], cluster["key"]["src_ip"],
            cluster["first_ts"], cluster["last_ts"], cluster["alert_count"], cluster["doc_ids"],
            cluster["representative_doc_id"], cluster["suricata_signatures"], cluster["suppression"],
            cluster["reopen"], Jsonb(cluster),
        ),
    )


def insert_evidence(conn: psycopg.Connection, ev: dict) -> None:
    source = ev["source"] or {}
    conn.execute(
        """INSERT INTO evidence (run_id, evidence_id, cluster_id, question_id, tool, query_template, params,
               status, source_index, source_doc_id, source_field, value, host_alert_count_in_window,
               untrusted, query_hash, retrieved_at)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            ev["run_id"], ev["evidence_id"], ev["cluster_id"], ev["question_id"], ev["tool"],
            ev["query_template"], Jsonb(ev["params"]), ev["status"], source.get("index"),
            source.get("doc_id"), source.get("field"),
            None if ev["value"] is None else Jsonb(ev["value"]),
            ev["host_alert_count_in_window"], ev["untrusted"], ev["query_hash"], ev["retrieved_at"],
        ),
    )


def insert_verdict(conn: psycopg.Connection, verdict: dict) -> int:
    return conn.execute("INSERT INTO verdicts (payload) VALUES (%s) RETURNING id", (Jsonb(verdict),)).fetchone()[0]


def seed_family_case(conn: psycopg.Connection) -> int:
    """Run D + cụm + 3 evidence mẫu + verdict family mẫu. Trả về verdict id."""
    insert_run(conn, make_run())
    insert_cluster(conn, make_cluster())
    for ev in load_example("evidence.valid.json"):
        insert_evidence(conn, ev)
    return insert_verdict(conn, load_example("verdict.family.valid.json"))


def rejected(conn: psycopg.Connection, fn, *args) -> psycopg.Error:
    """Chạy fn trong SAVEPOINT, khẳng định DB từ chối; trả về lỗi để kiểm thêm.

    Chỉ nhận lỗi vi phạm ràng buộc (CHECK / FK / UNIQUE / NOT NULL) hoặc lỗi do
    trigger RAISE — không nhận "bảng không tồn tại" hay lỗi cú pháp.
    """
    with pytest.raises((psycopg.errors.IntegrityError, psycopg.errors.RaiseException)) as info:
        with conn.transaction():
            fn(conn, *args)
    return info.value


def insert_user(conn: psycopg.Connection, role: str = "tier1", email: str | None = None) -> str:
    email = email or f"{role}-{conn.execute('SELECT gen_random_uuid()').fetchone()[0]}@alertsense.local"
    row = conn.execute(
        "INSERT INTO users (email, display_name, role, password_hash) VALUES (%s, %s, %s, 'argon2$fake') RETURNING id",
        (email, email.split("@")[0], role),
    ).fetchone()
    return str(row[0])


def act_as(conn: psycopg.Connection, user_id: str, role: str, request_id: str | None = None) -> None:
    """Giống API: SET LOCAL danh tính người thao tác cho transaction hiện tại."""
    conn.execute("SELECT set_config('app.actor_id', %s, true)", (user_id,))
    conn.execute("SELECT set_config('app.actor_role', %s, true)", (role,))
    if request_id:
        conn.execute("SELECT set_config('app.request_id', %s, true)", (request_id,))
