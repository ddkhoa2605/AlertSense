"""4.4d (30/11): hai template của tls_noise v4 và hàm trích cluster_signatures."""

from __future__ import annotations

from typing import Any

import src.tools.log_search  # noqa: F401 — đăng ký template
import src.tools.related_alerts  # noqa: F401
from src.agents.triage.contracts import validate
from src.agents.triage.facts import DETERMINISTIC_ONLY, EXTRACTORS, TLS_NOISE_SIGNATURES
from src.agents.triage.policy import load_policies
from src.tools.base import ToolContext, run
from tests.test_tools.fakes import InMemoryStore, make_alert

CID = "cl-shaw-800"
A, B, C = "NET_INT.1", "NET_INT.2", "NET_INT.3"
HS, REC = "SURICATA TLS invalid handshake message", "SURICATA TLS invalid record/traffic"


def _s(doc: str, ts: str, sig: str | None, src: str | None = A, dst: str | None = B) -> dict[str, Any]:
    return make_alert(doc, ts, "86601", host="HOST_SENSOR", src_ip=src, dst_ip=dst, signature=sig)


def _ctx(own: list[dict[str, Any]], other: list[dict[str, Any]] = ()) -> ToolContext:
    cluster = {"cluster_id": CID, "scenario": "shaw", "split": "dev", "doc_ids": [a["doc_id"] for a in own]}
    return ToolContext(store=InMemoryStore([*own, *other], {CID: cluster}), scenario="shaw", split="dev")


def _run(template: str, tool: str, own, other=(), **params: str) -> dict[str, Any]:
    res = run(tool, template, {"cluster_id": CID, **params}, _ctx(own, other))
    assert validate(res, "tool_result") == []
    return res


# --- log_search/signatures_in_cluster (q4) --------------------------------------------------------------------------


def test_every_distinct_signature_is_returned() -> None:
    res = _run("signatures_in_cluster", "log_search", [_s("o1", "2022-01-29T10:00:00Z", HS), _s("o2", "2022-01-29T10:01:00Z", REC),
                                                       _s("o3", "2022-01-29T10:02:00Z", HS)])
    assert res["status"] == "FOUND" and [r["value"] for r in res["records"]] == [HS, REC]


def test_an_alert_without_signature_is_an_error() -> None:
    res = _run("signatures_in_cluster", "log_search", [_s("o1", "2022-01-29T10:00:00Z", HS), _s("o2", "2022-01-29T10:01:00Z", None)])
    assert res["status"] == "ERROR" and "thiếu chữ ký" in res["error"]


def test_more_signatures_than_can_be_returned_is_an_error() -> None:
    own = [_s(f"o{i}", f"2022-01-29T10:{i // 60:02d}:{i % 60:02d}Z", f"SIG {i}") for i in range(51)]
    res = _run("signatures_in_cluster", "log_search", own)
    assert res["status"] == "ERROR" and "quá 50" in res["error"]


def test_the_extractor_constant_is_the_policy_selector_and_is_deterministic_only() -> None:
    selectors = load_policies()["tls_noise"]["selectors"]["suricata_signatures"]
    assert {s.removeprefix("^").removesuffix("$") for s in selectors} == TLS_NOISE_SIGNATURES
    assert "cluster_signatures" in DETERMINISTIC_ONLY


def test_cluster_signatures_extractor() -> None:
    def entries(*sigs: str) -> list[dict[str, Any]]:
        return [{"status": "FOUND", "evidence_id": f"e{i}", "value": v, "source": {"field": "suricata_signature"}} for i, v in enumerate(sigs)]
    assert EXTRACTORS["cluster_signatures"](entries(HS, REC))[0] == "TLS_INVALID_ONLY"
    assert EXTRACTORS["cluster_signatures"](entries(HS, "SURICATA TLS invalid handshake message MALWARE"))[0] == "OTHER"  # chuỗi chính xác
    assert EXTRACTORS["cluster_signatures"]([{"status": "NONE", "evidence_id": "n"}]) is None


# --- related_alerts/same_signature_pair_before (q7) -----------------------------------------------------------------


EDGE = make_alert("edge", "2022-01-28T00:00:00Z", "52507", host="HOST_X", src_ip=None)  # dữ liệu bắt đầu trước cửa sổ 24 giờ
OWN = [_s("o1", "2022-01-29T10:00:00Z", REC)]


def test_the_same_pair_and_signature_before_is_found() -> None:
    res = _run("same_signature_pair_before", "related_alerts", OWN, [EDGE, _s("p1", "2022-01-29T02:00:00Z", REC)], window="24h")
    assert res["status"] == "FOUND" and res["records"][0]["doc_id"] == "p1"


def test_another_destination_signature_or_time_does_not_count() -> None:
    other = [EDGE, _s("d", "2022-01-29T02:00:00Z", REC, dst=C), _s("s", "2022-01-29T03:00:00Z", HS),
             _s("after", "2022-01-29T11:00:00Z", REC), _s("old", "2022-01-28T09:00:00Z", REC)]
    res = _run("same_signature_pair_before", "related_alerts", OWN, other, window="24h")
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 2  # d và s: nguồn có quan sát trong cửa sổ


def test_a_source_quiet_before_is_none_with_zero_count() -> None:
    res = _run("same_signature_pair_before", "related_alerts", OWN, [EDGE], window="24h")
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] == 0  # Admissibility: UNRESOLVED


def test_a_window_before_the_collected_data_is_an_error() -> None:
    res = _run("same_signature_pair_before", "related_alerts", OWN, [], window="24h")
    assert res["status"] == "ERROR" and "trước dữ liệu" in res["error"]


def test_a_cluster_alert_missing_a_side_is_an_error() -> None:
    res = _run("same_signature_pair_before", "related_alerts", [_s("o1", "2022-01-29T10:00:00Z", REC, dst=None)], [EDGE], window="24h")
    assert res["status"] == "ERROR"


def test_a_collected_match_is_found_even_when_the_window_starts_before_the_data() -> None:
    """Codex vòng 1, MINOR 1: cặp khớp 2 giờ trước đã thu thập, dữ liệu bắt đầu chưa tới 24 giờ trước: vẫn FOUND."""
    res = _run("same_signature_pair_before", "related_alerts", OWN, [_s("p1", "2022-01-29T08:00:00Z", REC)], window="24h")
    assert res["status"] == "FOUND"


def test_a_known_match_survives_an_incomplete_sibling_alert() -> None:
    own = [_s("o1", "2022-01-29T10:00:00Z", REC), _s("o2", "2022-01-29T10:01:00Z", REC, dst=None)]
    res = _run("same_signature_pair_before", "related_alerts", own, [EDGE, _s("p1", "2022-01-29T08:00:00Z", REC)], window="24h")
    assert res["status"] == "FOUND"


def test_an_earlier_alert_with_unknown_signature_blocks_first_seen() -> None:
    """Codex vòng 1, MINOR 2: alert trước cùng nguồn / đích mà thiếu chữ ký có thể chính là cặp cần tìm: không kết luận 'chưa thấy'."""
    res = _run("same_signature_pair_before", "related_alerts", OWN, [EDGE, _s("p1", "2022-01-29T08:00:00Z", None)], window="24h")
    assert res["status"] == "ERROR" and "thiếu dst_ip hoặc chữ ký" in res["error"]
