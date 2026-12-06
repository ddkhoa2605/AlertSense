"""Regression theo đợt duyệt R25 (04/12): W5 (`web_scan` q5) và S1 (`recon_scan` q1). Alert trong bộ nhớ -> tool THẬT -> verdict.

Ca W5 từng đỏ trên policy v5 (cụm được gợi ý đóng); v6 chặn bằng source_peer_breadth ở dòng đóng.
Ca "rủi ro còn lại" ghim hành vi HIỆN TẠI để thấy rõ, không phải hành vi mong muốn. Ghi nhận: docs/r25_review.md.
"""

from __future__ import annotations

from typing import Any

import pytest

from src.tools.related_alerts import SURICATA_RULE
from tests.test_tools.fakes import InMemoryStore
from tests.test_triage.test_recon_v2_pipeline import LOGIN
from tests.test_triage.test_recon_v2_pipeline import _alert as recon_alert
from tests.test_triage.test_recon_v2_pipeline import _triage as recon_triage
from tests.test_triage.test_web_v4_pipeline import PREVIEW, SRC, _a, _own, _slots, _triage

# --- W5: source_host_breadth đếm bằng hosts_touched_by_source, bỏ mọi alert Suricata; dòng đóng đòi thêm đếm đối tác ---------------------------------------

POLICY_SIG = "ET POLICY Possible Kali Linux hostname in DHCP Request Packet"
NMAP_SIG = "ET SCAN Possible Nmap User-Agent Observed"


def _suricata_fanout(signature: str) -> list[dict[str, Any]]:
    """Cùng nguồn với cụm Apache, trong ±10 phút, tới ba đích khác; `host` của alert Suricata là cảm biến."""
    return [
        _a(f"n{i}", f"2022-01-29T10:0{i + 1}:00Z", SURICATA_RULE, ["ids", "suricata"], host="HOST_SENSOR", dst_ip=f"NET_INT.{40 + i}",
           suricata_signature=signature)
        for i in range(3)
    ]


def test_w5_peer_count_sees_the_fanout_that_the_host_count_drops() -> None:
    """Đối chứng: cùng dữ liệu, `peer_breadth_by_source` (đang dùng ở tls_noise / infra_noise) thấy từ ba đối tác trở lên."""
    from src.tools.base import ToolContext
    from src.tools.related_alerts import hosts_touched_by_source, peer_breadth_by_source

    own = _own(PREVIEW)
    alerts = [*own, *_suricata_fanout(POLICY_SIG), _a("e0", "2022-01-29T06:00:00Z", "52507", ["clamd"], src=None),
              _a("e1", "2022-01-29T14:00:00Z", "52507", ["clamd"], src=None)]
    ctx = ToolContext(store=InMemoryStore(alerts), scenario="shaw", split="dev")
    params = {"src_ip": SRC, "from": own[0]["@timestamp"], "to": own[-1]["@timestamp"], "margin": "10m"}
    assert [r.value for r in hosts_touched_by_source(params, ctx).records] == ["HOST_WEB"]
    assert len({r.value for r in peer_breadth_by_source(params, ctx).records}) >= 3


@pytest.mark.parametrize("signature", [POLICY_SIG, NMAP_SIG], ids=["policy_signature", "nmap_signature"])
def test_w5_an_apache_source_that_also_fans_out_on_suricata_is_not_closed(tmp_path, signature: str) -> None:
    v = _triage(tmp_path, _own(PREVIEW), _suricata_fanout(signature))
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)
    assert _slots(v)["source_host_breadth"] == "NARROW" and _slots(v)["source_peer_breadth"] == "BROAD"


# --- S1: TP LOW của recon_scan và khả năng báo nhầm ------------------------------------------------------------------------


def test_s1_a_lone_scan_connection_with_a_later_login_is_not_tp(tmp_path) -> None:
    """Ca lành tính: một kết nối 5706 rồi đăng nhập được, không có alert quét khác."""
    v = recon_triage(tmp_path, [LOGIN])
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)


def test_s1_a_web_error_outside_the_window_does_not_make_it_tp(tmp_path) -> None:
    late = recon_alert("w1", "2022-01-29T12:00:00Z", "31101", ["web", "accesslog", "attack"], host="HOST_WEB")
    v = recon_triage(tmp_path, [late])
    assert v["label"] == "NEEDS_EVIDENCE"


def test_s1_residual_one_ordinary_web_400_from_the_same_source_makes_it_tp_low(tmp_path) -> None:
    """Rủi ro còn lại: 31101 nằm trong định nghĩa "alert quét", nên một lỗi 400 thường (NAT, gõ nhầm URL) đủ để ra TP LOW."""
    web400 = recon_alert("w1", "2022-01-29T10:10:00Z", "31101", ["web", "accesslog", "attack"], host="HOST_WEB")
    v = recon_triage(tmp_path, [web400])
    assert (v["label"], v["priority"]) == ("TP", "LOW")


def test_s1_residual_an_authorized_scanner_is_reported_tp_low(tmp_path) -> None:
    """Rủi ro còn lại: pipeline không đọc danh sách `authorized_scanner`, nên lượt quét được phép trông y như trinh sát.
    Theo docs/label_definitions.md mục 1, hành vi có thật nhưng hợp lệ là BTP; hệ thống hiện báo TP LOW."""
    second_scan = recon_alert("s1", "2022-01-29T09:40:00Z", "31151", ["web", "accesslog", "web_scan", "recon"], host="HOST_WEB")
    v = recon_triage(tmp_path, [second_scan])
    assert (v["label"], v["priority"], v["close_suggestion_allowed"]) == ("TP", "LOW", False)
