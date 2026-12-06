"""Dữ liệu giả theo hợp đồng NormalizedAlert cho test công cụ gán nhãn."""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

T0 = datetime(2022, 1, 24, 3, 0, tzinfo=UTC)


def make_alert(
    doc_id: str,
    minutes: float,
    *,
    rule_id: str = "31101",
    host: str = "intranet_server",
    src_ip: str | None = "192.168.230.122",
    dst_ip: str | None = None,
    signature: str | None = None,
    full_log: str = "GET / 404",
    url: str | None = None,
    scenario: str = "russellmitchell",
) -> dict:
    ts = (T0 + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
    return {
        "schema_version": "1.0.0",
        "doc_id": doc_id,
        "scenario": scenario,
        "split": "dev",
        "@timestamp": ts,
        "rule": {"id": rule_id, "level": 5, "groups": ["web"], "mitre": [], "description": f"Rule {rule_id}"},
        "suricata_signature": signature,
        "host": host,
        "location": "/var/log/apache2/access.log",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "user": None,
        "url": url,
        "user_agent": None,
        "process": None,
        "command_line": None,
        "full_log": full_log,
        "untrusted_fields": ["full_log", "url", "user_agent", "command_line"],
        "injection_suspect": False,
        "pseudonymized": False,
    }


@pytest.fixture
def alerts() -> list[dict]:
    return [
        # cụm A: rule 31101, 3 alert cách nhau 10 phút
        make_alert("a1", 0),
        make_alert("a2", 10),
        make_alert("a3", 20),
        # cùng khóa nhưng cách 40 phút sau a3 -> cụm mới
        make_alert("a4", 60),
        # khác src_ip -> cụm khác
        make_alert("b1", 5, src_ip="10.0.0.9"),
        # lân cận cùng host, trước last_ts của cụm A 30 phút
        make_alert("n1", -10, rule_id="5503", src_ip=None),
        # Suricata: cảm biến làm host, attacker chỉ thấy qua dst_ip
        make_alert(
            "s1",
            100,
            rule_id="86601",
            host="agent-172.19.130.1",
            src_ip="172.19.130.4",
            dst_ip="192.168.230.122",
            signature="SURICATA TLS invalid record",
        ),
        make_alert(
            "s2",
            105,
            rule_id="86601",
            host="agent-172.19.130.2",
            src_ip="192.168.230.122",
            dst_ip="172.19.130.4",
            signature="ET SCAN Possible Nmap User-Agent Observed",
        ),
    ]


@pytest.fixture
def norm_dir(tmp_path: Path, alerts: list[dict]) -> Path:
    d = tmp_path / "normalized"
    d.mkdir()
    with gzip.open(d / "russellmitchell.jsonl.gz", "wt", encoding="utf-8") as f:
        for a in alerts:
            f.write(json.dumps(a) + "\n")
    return d
