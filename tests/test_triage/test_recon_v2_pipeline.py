"""Tích hợp recon_scan v2 (4.4b, 30/11): alert trong bộ nhớ -> tool THẬT -> Admissibility -> entailment -> Verifier.

Ca JSON ở tests/recon_scan/ chỉ bơm slot; ở đây các câu mới phải đi qua đúng template của chúng, và KHÔNG tổ hợp nào của chúng nâng
priority hay tạo TP (Codex review 4.4b vòng 1: chúng không theo cửa sổ priority C6).
"""

from __future__ import annotations

import gzip
import json
from typing import Any

from src.agents.triage.environment import build_environment
from src.agents.triage.pipeline import run_clusters
from tests.test_tools.fakes import InMemoryStore, make_alert
from tests.test_tools.test_privilege_v4 import FakeCmdb

CID = "cl-shaw-902"
SRC = "NET_EXT.33"


def _alert(doc: str, ts: str, rule: str, groups: list[str], *, host: str = "HOST_MAIL") -> dict[str, Any]:
    a = make_alert(doc, ts, rule, host=host, src_ip=SRC)
    a["rule"]["groups"] = groups
    return a


def _triage(tmp_path, other: list[dict[str, Any]]) -> dict[str, Any]:
    own = [_alert("o1", "2022-01-29T10:00:00Z", "5706", ["syslog", "sshd", "recon"], host="HOST_SSH")]
    cluster = {
        "schema_version": "1", "cluster_id": CID, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": "5706", "host": "HOST_SSH", "src_ip": SRC}, "first_ts": own[0]["@timestamp"], "last_ts": own[-1]["@timestamp"],
        "alert_count": 1, "doc_ids": ["o1"], "representative_doc_id": "o1", "suricata_signatures": [], "suppression": None, "reopen": False,
    }
    alerts = [*own, *other]
    norm = tmp_path / "norm"
    norm.mkdir()
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    env = build_environment(InMemoryStore(alerts, {CID: cluster}), cmdb=FakeCmdb(), norm_dir=norm)
    return run_clusters([CID], env, config="D").verdicts[0]


SCAN = _alert("s1", "2022-01-29T09:40:00Z", "31151", ["web", "accesslog", "web_scan", "recon"], host="HOST_WEB")
FAIL = _alert("f1", "2022-01-29T10:05:00Z", "5710", ["syslog", "sshd", "authentication_failed", "invalid_login"], host="HOST_SSH")
LOGIN = _alert("ok", "2022-01-29T10:20:00Z", "5715", ["syslog", "sshd", "authentication_success"], host="HOST_SSH")


def _slots(v: dict[str, Any]) -> dict[str, str]:
    return {k: f["value"] for k, f in v["fact_slots"].items()}


def test_scan_plus_failures_from_the_same_source_stays_low(tmp_path) -> None:
    """Codex vòng 1: thất bại xét ±60 phút trên mọi host, không theo C6 / C12, nên không nâng priority."""
    v = _triage(tmp_path, [SCAN, FAIL])
    assert (v["label"], v["priority"], v["matched_row"], v["verifier"]) == ("TP", "LOW", 1, "pass")
    assert _slots(v)["auth_failures_from_source"] == "FOUND" and _slots(v)["ssh_exchange_after"] == "FOUND"


def test_scan_failures_and_a_login_together_are_never_critical(tmp_path) -> None:
    """Codex vòng 1, MINOR 3: tổ hợp đủ ba (quét, thất bại, thành công) vẫn là TP LOW."""
    v = _triage(tmp_path, [SCAN, FAIL, LOGIN])
    assert {k: _slots(v)[k] for k in ("auth_failures_from_source", "auth_success_after_scan")} == {
        "auth_failures_from_source": "FOUND", "auth_success_after_scan": "FOUND"}
    assert (v["label"], v["priority"], v["matched_row"]) == ("TP", "LOW", 1)


def test_scan_then_a_successful_login_stays_low(tmp_path) -> None:
    v = _triage(tmp_path, [SCAN, LOGIN])
    assert _slots(v)["auth_success_after_scan"] == "FOUND"
    assert (v["label"], v["priority"], v["matched_row"]) == ("TP", "LOW", 1)


def test_failures_without_any_other_scan_are_flagged_not_tp(tmp_path) -> None:
    v = _triage(tmp_path, [FAIL])
    assert (v["label"], v["matched_row"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", 2, False)


def test_a_lone_scan_connection_never_closes(tmp_path) -> None:
    v = _triage(tmp_path, [])
    assert (v["label"], v["matched_row"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", 3, False)
