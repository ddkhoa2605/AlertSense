"""Correlation engine (D2.1): tactic theo bảng, nối cụm tín hiệu, gắn cụm nhiễu không bắc cầu."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest

from src.correlation.engine import correlate
from src.correlation.tactics import alert_tactics, kill_chain_sorted


def alert(rule: str, mitre: Sequence[str] = (), *, sig: str | None = None, **extra: Any) -> dict[str, Any]:
    return {"rule": {"id": rule, "mitre": list(mitre)}, "suricata_signature": sig, **extra}


def cluster(cid: str, first: str, last: str | None = None, *, host="HOST_A", src=None, scenario="shaw") -> dict:
    return {"cluster_id": cid, "scenario": scenario, "first_ts": f"2022-01-24T{first}:00Z",
            "last_ts": f"2022-01-24T{last or first}:00Z", "key": {"rule_id": "x", "host": host, "src_ip": src}}  # fmt: skip


SCAN = [alert("31151", ["T1595.002"])]  # Reconnaissance
EXPLOIT = [alert("31104", ["T1190"])]  # Initial Access
SUDO = [alert("5402", ["T1548.003"])]  # Privilege Escalation
LOGIN = [alert("9701", ["T1078"])]  # nhiễu: Valid Accounts
QUIET = [alert("591")]  # không MITRE


def run(clusters: list[dict], alerts: dict[str, list[dict]]):
    return correlate(clusters, lambda cid: alerts[cid])


# ----------------------------------------------------------------- tactic
@pytest.mark.parametrize(
    "a,expected",
    [
        (alert("9701", ["T1078"]), set()),  # một đăng nhập bình thường không phải "chuỗi 4 tactic"
        (alert("5715", ["T1078", "T1021"]), set()),
        (alert("5402", ["T1548.003"]), {"TA0004"}),
        (alert("31104", ["T1055", "T1083", "T1190"]), {"TA0004", "TA0007", "TA0001"}),
        (alert("5706", ["T1021.004"]), {"TA0043"}),  # dò cổng SSH, không phải lateral movement
        (alert("86601", sig="ET SCAN Possible Nmap User-Agent Observed"), {"TA0043"}),
        (alert("86601", sig="SURICATA TLS invalid record/traffic"), set()),
    ],
)
def test_alert_tactics(a, expected):
    assert alert_tactics(a) == expected


def test_unknown_technique_is_reported_not_guessed():
    unknown: set[str] = set()

    assert alert_tactics(alert("999", ["T9999.001"]), unknown) == set() and unknown == {"T9999"}


def test_kill_chain_order():
    assert kill_chain_sorted(["TA0004", "TA0043", "TA0001", "TA0004"]) == ["TA0043", "TA0001", "TA0004"]


# ----------------------------------------------------------------- gom sự cố
def test_attack_chain_on_one_host_becomes_one_multi_tactic_incident():
    clusters = [cluster("cl-shaw-1", "03:00"), cluster("cl-shaw-2", "03:30"), cluster("cl-shaw-3", "05:00")]
    result = run(clusters, {"cl-shaw-1": SCAN, "cl-shaw-2": EXPLOIT, "cl-shaw-3": SUDO})

    [incident] = result.incidents
    assert incident.tactics == ["TA0043", "TA0001", "TA0004"]
    assert incident.signal_clusters == ["cl-shaw-1", "cl-shaw-2", "cl-shaw-3"]
    assert incident.incident_id == "inc-shaw-1"


def test_gap_longer_than_window_splits_incidents():
    clusters = [cluster("cl-shaw-1", "01:00"), cluster("cl-shaw-2", "03:01")]  # cách 2 giờ 1 phút

    result = run(clusters, {"cl-shaw-1": SCAN, "cl-shaw-2": SUDO})

    assert [i.tactics for i in result.incidents] == [["TA0043"], ["TA0004"]]


def test_link_through_shared_source_ip_across_hosts():
    clusters = [cluster("cl-shaw-1", "03:00", host="HOST_A", src="NET_X.1"),
                cluster("cl-shaw-2", "03:20", host="HOST_B", src="NET_X.1")]  # fmt: skip

    [incident] = run(clusters, {"cl-shaw-1": SCAN, "cl-shaw-2": EXPLOIT}).incidents

    assert incident.hosts == ["HOST_A", "HOST_B"] and len(incident.tactics) == 2


def test_link_through_shared_user():
    clusters = [cluster("cl-shaw-1", "03:00", host="HOST_A"), cluster("cl-shaw-2", "03:30", host="HOST_B")]
    alerts = {
        "cl-shaw-1": [alert("5503", ["T1110"], user="USER_1")],
        "cl-shaw-2": [alert("5402", ["T1548"], src_user="USER_1")],
    }

    [incident] = run(clusters, alerts).incidents

    assert incident.tactics == ["TA0004", "TA0006"]


def test_noise_cluster_attaches_but_does_not_bridge_or_extend():
    """Đăng nhập Dovecot liên tục trên cùng host không được nối hai đợt tấn công cách xa nhau."""
    clusters = [
        cluster("cl-shaw-1", "01:00"),  # quét
        cluster("cl-shaw-2", "02:30"),  # đăng nhập: gắn vào sự cố 1 (trong 2 giờ)
        cluster("cl-shaw-3", "04:00"),  # đăng nhập: nằm giữa, cách sự cố 1 quá 2 giờ
        cluster("cl-shaw-4", "05:30"),  # đăng nhập
        cluster("cl-shaw-5", "07:00"),  # sudo: cách quét 6 giờ
    ]
    alerts = {"cl-shaw-1": SCAN, "cl-shaw-2": LOGIN, "cl-shaw-3": LOGIN, "cl-shaw-4": LOGIN, "cl-shaw-5": SUDO}

    result = run(clusters, alerts)

    assert [i.tactics for i in result.incidents] == [["TA0043"], ["TA0004"]]  # không thành chuỗi 2 tactic
    first, second = result.incidents
    assert first.attached_clusters == ["cl-shaw-2"] and first.last_ts.hour == 1  # gắn không kéo dài cửa sổ
    assert second.attached_clusters == ["cl-shaw-4"]
    assert "cl-shaw-3" not in result.by_cluster()


def test_noise_cluster_attaches_to_earliest_matching_incident():
    clusters = [cluster("cl-shaw-1", "01:00"), cluster("cl-shaw-2", "05:00"), cluster("cl-shaw-3", "03:00")]

    result = run(clusters, {"cl-shaw-1": SCAN, "cl-shaw-2": SUDO, "cl-shaw-3": QUIET})

    assert result.by_cluster()["cl-shaw-3"].incident_id == "inc-shaw-1"


def test_scenarios_never_merge_even_with_same_token():
    clusters = [cluster("cl-shaw-1", "03:00", scenario="shaw"), cluster("cl-santos-1", "03:10", scenario="santos")]

    result = run(clusters, {"cl-shaw-1": SCAN, "cl-santos-1": SUDO})

    assert sorted(i.incident_id for i in result.incidents) == ["inc-santos-1", "inc-shaw-1"]


def test_result_is_deterministic_under_input_order():
    clusters = [cluster(f"cl-shaw-{i}", f"0{i}:00") for i in range(1, 6)]
    alerts = {c["cluster_id"]: (SCAN if i % 2 else EXPLOIT) for i, c in enumerate(clusters)}

    a = [i.to_record() for i in run(clusters, alerts).incidents]
    b = [i.to_record() for i in run(list(reversed(clusters)), alerts).incidents]

    assert a == b


def test_clusters_without_any_signal_form_no_incident():
    result = run([cluster("cl-shaw-1", "01:00")], {"cl-shaw-1": LOGIN})

    assert result.incidents == [] and result.by_cluster() == {}


def test_same_user_on_unrelated_hosts_links_by_design():
    """K10: nối theo user kể cả tài khoản chung (root) trên hai host khác nhau; hướng sai là thêm Tier-2, không bỏ sót."""
    clusters = [cluster("cl-shaw-1", "03:00", host="HOST_A"), cluster("cl-shaw-2", "04:00", host="HOST_B")]
    alerts = {
        "cl-shaw-1": [alert("31104", ["T1190"], user="USER_root")],
        "cl-shaw-2": [alert("5402", ["T1548"], user="USER_root")],
    }

    [incident] = run(clusters, alerts).incidents

    assert incident.hosts == ["HOST_A", "HOST_B"] and incident.tactics == ["TA0001", "TA0004"]
