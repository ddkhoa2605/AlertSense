"""Tích hợp web_scan v4 (4.4c, 30/11): alert trong bộ nhớ -> tool THẬT -> Admissibility -> entailment -> Verifier -> gợi ý đóng.

Mỗi ca chỉ đổi đúng một chỗ so với ca đóng được (cụm 31101 chỉ có 404 ảnh thu nhỏ Nextcloud, nguồn không làm gì khác).
"""

from __future__ import annotations

import gzip
import json
from typing import Any

from src.agents.triage.environment import build_environment
from src.agents.triage.pipeline import run_clusters
from tests.test_tools.fakes import InMemoryStore, make_alert
from tests.test_tools.test_privilege_v4 import FakeCmdb

CID = "cl-shaw-903"
SRC = "NET_INT.15"
WEB = "HOST_WEB"
PREVIEW = "/remote.php/dav/files/USER_A/Photo.jpg?x=32&y=32&preview=1"


def _a(doc: str, ts: str, rule: str, groups: list[str], *, host: str = WEB, src: str | None = SRC, **extra: Any) -> dict[str, Any]:
    a = make_alert(doc, ts, rule, host=host, src_ip=src, **extra)
    a["rule"]["groups"] = groups
    return a


def _own(*urls: str) -> list[dict[str, Any]]:
    return [_a(f"o{i}", f"2022-01-29T10:0{i}:00Z", "31101", ["web", "accesslog", "attack"], url=u, user_agent="Mozilla/5.0")
            for i, u in enumerate(urls)]


def _triage(tmp_path, own: list[dict[str, Any]], other: list[dict[str, Any]] = ()) -> dict[str, Any]:
    cluster = {
        "schema_version": "1", "cluster_id": CID, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": "31101", "host": WEB, "src_ip": SRC}, "first_ts": own[0]["@timestamp"], "last_ts": own[-1]["@timestamp"],
        "alert_count": len(own), "doc_ids": [a["doc_id"] for a in own], "representative_doc_id": own[0]["doc_id"],
        "suricata_signatures": [], "suppression": None, "reopen": False,
    }
    # Host web còn ghi log trước / sau cụm (cửa sổ có quan sát) và khoảng dữ liệu phủ mọi cửa sổ.
    background = [_a("bg0", "2022-01-29T09:30:00Z", "52507", ["clamd"], src=None), _a("bg1", "2022-01-29T10:30:00Z", "52507", ["clamd"], src=None),
                  _a("e0", "2022-01-29T06:00:00Z", "52507", ["clamd"], host="HOST_X", src=None),
                  _a("e1", "2022-01-29T14:00:00Z", "52507", ["clamd"], host="HOST_X", src=None)]
    alerts = [*own, *other, *background]
    norm = tmp_path / "norm"
    norm.mkdir()
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    env = build_environment(InMemoryStore(alerts, {CID: cluster}), cmdb=FakeCmdb(), norm_dir=norm)
    return run_clusters([CID], env, config="D").verdicts[0]


def _slots(v: dict[str, Any]) -> dict[str, str]:
    return {k: f["value"] for k, f in v["fact_slots"].items()}


def test_nextcloud_preview_404s_from_a_quiet_source_close(tmp_path) -> None:
    v = _triage(tmp_path, _own(PREVIEW))
    assert (v["label"], v["matched_row"], v["close_suggestion_allowed"], v["verifier"]) == ("BTP", 10, True, "pass")
    assert _slots(v)["request_explained"] == "APP_BEHAVIOR" and _slots(v)["probe_paths"] == "NO_PROBE"


def test_an_ssh_login_from_the_source_right_after_blocks_closing(tmp_path) -> None:
    login = _a("l1", "2022-01-29T10:20:00Z", "5715", ["syslog", "sshd", "authentication_success"], host="HOST_SSH")
    v = _triage(tmp_path, _own(PREVIEW), [login])
    assert _slots(v)["web_followup"] == "FOUND"
    assert (v["label"], v["matched_row"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", 9, False)


def test_one_url_that_is_not_a_preview_blocks_closing(tmp_path) -> None:
    v = _triage(tmp_path, _own(PREVIEW, "/index.php"))
    assert _slots(v)["request_explained"] == "UNEXPLAINED"
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)


def test_a_crafted_preview_url_with_traversal_never_closes(tmp_path) -> None:
    v = _triage(tmp_path, _own("/remote.php/dav/files/USER_A/../../config/config.php?preview=1"))
    assert _slots(v)["request_explained"] == "UNEXPLAINED" and _slots(v)["probe_paths"] == "PROBING"
    assert (v["label"], v["matched_row"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", 11, False)


def test_a_probe_hidden_in_a_preview_path_never_closes(tmp_path) -> None:
    """Codex vòng 1, MAJOR 2: URL vừa khớp mẫu xem trước vừa là đường dò tìm. q7 phải loại, nếu không dòng đóng (đứng trước) thắng."""
    v = _triage(tmp_path, _own("/remote.php/dav/files/USER_A/etc/passwd?preview=1"))
    assert _slots(v)["probe_paths"] == "PROBING" and _slots(v)["request_explained"] == "UNEXPLAINED"
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)


def test_an_encoded_query_never_closes(tmp_path) -> None:
    v = _triage(tmp_path, _own("/remote.php/dav/files/USER_A/Photo.jpg?preview=1&target=%2Fetc%2Fpasswd"))
    assert _slots(v)["request_explained"] == "UNEXPLAINED"
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)


def test_an_alert_without_url_in_the_cluster_never_closes(tmp_path) -> None:
    """Codex vòng 1, MAJOR 4 ca A: một alert preview và một alert thiếu url: không biết đủ mọi request, q7 UNRESOLVED."""
    own = _own(PREVIEW) + [_a("o9", "2022-01-29T10:05:00Z", "31101", ["web", "accesslog", "attack"], user_agent="Mozilla/5.0")]
    v = _triage(tmp_path, own)
    assert _slots(v)["request_explained"] == "UNRESOLVED"
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)


def test_a_lone_probe_path_is_flagged_not_tp(tmp_path) -> None:
    v = _triage(tmp_path, _own("/HNAP1"))
    assert _slots(v)["probe_paths"] == "PROBING"
    assert (v["label"], v["matched_row"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", 11, False)
