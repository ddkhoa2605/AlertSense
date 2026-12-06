"""Tích hợp tls_noise v4 (4.4d, 30/11): pipeline thật trên store giả. q4 là lớp phòng thủ thứ hai: bộ chọn tin danh sách chữ ký của
cụm (pre-triage dựng), q4 đọc lại từng alert. Ca pre-triage lệch với alert phải không đóng."""

from __future__ import annotations

import gzip
import json
from typing import Any

import pytest

from src.agents.triage.environment import build_environment
from src.agents.triage.pipeline import run_clusters
from tests.test_tools.fakes import InMemoryStore, make_alert
from tests.test_tools.test_privilege_v4 import FakeCmdb

pytestmark = pytest.mark.usefixtures("attested_sensor")  # coverage gate B: dòng đóng cần phê duyệt bao phủ

CID = "cl-shaw-904"
A, B = "NET_INT.1", "NET_INT.2"
REC = "SURICATA TLS invalid record/traffic"


def _s(doc: str, ts: str, sig: str | None, dst: str = B) -> dict[str, Any]:
    return make_alert(doc, ts, "86601", host="HOST_SENSOR", src_ip=A, dst_ip=dst, signature=sig)


# Nguồn có quan sát trong 24 giờ trước cụm (nhiễu TLS tới một máy KHÁC), để q7 trả lời được (D2) mà không khớp cặp của cụm.
EARLIER_OTHER_PAIR = _s("p0", "2022-01-29T08:00:00Z", REC, dst="NET_INT.9")


def _triage(tmp_path, own: list[dict[str, Any]], listed: list[str], extra: list[dict[str, Any]] = (EARLIER_OTHER_PAIR,)) -> dict[str, Any]:
    cluster = {
        "schema_version": "1", "cluster_id": CID, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": "86601", "host": "HOST_SENSOR", "src_ip": A}, "first_ts": own[0]["@timestamp"], "last_ts": own[-1]["@timestamp"],
        "alert_count": len(own), "doc_ids": [a["doc_id"] for a in own], "representative_doc_id": own[0]["doc_id"],
        "suricata_signatures": listed, "suppression": None, "reopen": False,
    }
    # Quanh cụm chỉ có nhiễu TLS của cùng hai IP (cửa sổ có quan sát, không đáng ngờ); hai đầu dữ liệu phủ ±6 giờ và 24 giờ trước.
    other = [_s("t1", "2022-01-29T12:00:00Z", REC),
             make_alert("e0", "2022-01-28T06:00:00Z", "52507", host="HOST_X", src_ip=None),
             make_alert("e1", "2022-01-29T19:00:00Z", "52507", host="HOST_X", src_ip=None)]
    alerts = [*own, *other, *extra]
    norm = tmp_path / "norm"
    norm.mkdir(parents=True)
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    env = build_environment(InMemoryStore(alerts, {CID: cluster}), cmdb=FakeCmdb(), norm_dir=norm)
    return run_clusters([CID], env, config="D").verdicts[0]


def _slots(v: dict[str, Any]) -> dict[str, str]:
    return {k: f["value"] for k, f in v["fact_slots"].items()}


def test_tls_invalid_only_with_quiet_surroundings_still_closes(tmp_path) -> None:
    v = _triage(tmp_path, [_s("o1", "2022-01-29T10:00:00Z", REC)], [REC])
    assert (v["family"], v["label"], v["matched_row"], v["close_suggestion_allowed"], v["verifier"]) == ("tls_noise", "BTP", 2, True, "pass")
    assert _slots(v)["cluster_signatures"] == "TLS_INVALID_ONLY" and _slots(v)["pair_seen_before"] == "FIRST_SEEN"


def test_an_alert_whose_signature_disagrees_with_the_cluster_list_never_closes(tmp_path) -> None:
    """Danh sách của cụm chỉ có TLS invalid (bộ chọn nhận), nhưng một alert thật mang chữ ký khác: q4 OTHER, không đóng."""
    v = _triage(tmp_path, [_s("o1", "2022-01-29T10:00:00Z", REC), _s("o2", "2022-01-29T10:01:00Z", "ET MALWARE Something")], [REC])
    assert _slots(v)["cluster_signatures"] == "OTHER"
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)


def test_a_repeated_pair_changes_nothing_but_the_reading(tmp_path) -> None:
    """q7 chỉ để đọc: cùng cặp và chữ ký đã có 2 giờ trước (SEEN_BEFORE) thì verdict, dòng khớp và gợi ý đóng y như FIRST_SEEN."""
    own = [_s("o1", "2022-01-29T10:00:00Z", REC)]
    first = _triage(tmp_path / "first", own, [REC])
    seen = _triage(tmp_path / "seen", own, [REC], extra=[EARLIER_OTHER_PAIR, _s("p1", "2022-01-29T08:00:00Z", REC)])
    assert (_slots(first)["pair_seen_before"], _slots(seen)["pair_seen_before"]) == ("FIRST_SEEN", "SEEN_BEFORE")
    assert [(v["label"], v["matched_row"], v["close_suggestion_allowed"]) for v in (first, seen)] == [("BTP", 2, True)] * 2
