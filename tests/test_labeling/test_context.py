"""Bảng bối cảnh kịch bản dạng token cho người gán (KHDL 5.1, task 1.2b)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from src.labeling.context import render_markdown, scenario_context


def _alert(doc_id, ts, *, rule="31101", host="HOST_AAA", src=None, dst=None, ua=None, sig=None):
    return {
        "doc_id": doc_id,
        "scenario": "shaw",
        "_ts": datetime.fromisoformat(ts).replace(tzinfo=UTC),
        "rule": {"id": rule},
        "host": host,
        "src_ip": src,
        "dst_ip": dst,
        "user_agent": ua,
        "suricata_signature": sig,
        "full_log": "",
    }


ATTACKER = "NET_A1.33.202"
MAIL = "NET_B2.130.4"

ALERTS = [
    _alert("1", "2022-01-29T10:00:00", rule="86601", host="HOST_SENSOR", src=ATTACKER, dst=MAIL,
           sig="ET SCAN Possible Nmap User-Agent Observed"),
    _alert("2", "2022-01-29T10:05:00", host="HOST_WEB", src=ATTACKER, ua="WPScan v3.8"),
    _alert("3", "2022-01-29T10:20:00", host="HOST_WEB", src=ATTACKER, ua="DirBuster"),
    _alert("4", "2022-01-29T11:00:00", rule="5402", host="HOST_WEB"),
    _alert("5", "2022-01-29T12:00:00", rule="5503", host="HOST_MAIL", src="NET_B2.34.215"),  # benign
]
STEPS = {"1": "service_scan", "2": "wpscan", "3": "dirb", "4": "escalated_sudo_command", "5": "-"}


def test_steps_are_ordered_by_time_with_window_count_and_hosts():
    ctx = scenario_context(ALERTS, STEPS)

    assert [s["step"] for s in ctx["steps"]] == ["service_scan", "wpscan", "dirb", "escalated_sudo_command"]
    wpscan = ctx["steps"][1]
    assert (wpscan["first_ts"], wpscan["last_ts"], wpscan["alerts"]) == (ALERTS[1]["_ts"], ALERTS[1]["_ts"], 1)
    assert wpscan["hosts"] == {"HOST_WEB": 1}


def test_suricata_host_is_a_sensor_not_a_victim():
    ctx = scenario_context(ALERTS, STEPS)

    scan = ctx["steps"][0]
    assert scan["hosts"] == {} and scan["sensors"] == {"HOST_SENSOR": 1}
    assert scan["ip_pairs"] == {(ATTACKER, MAIL): 1}


def test_attacker_ips_come_from_non_suricata_attack_alerts_or_nmap_engine():
    alerts = [
        *ALERTS,
        _alert("6", "2022-01-29T10:30:00", rule="31151", host="HOST_WEB", src="NET_C3.1.9",
               ua="Mozilla/5.00 (Nmap Scripting Engine; https://nmap.org/book/nse.html)"),
        _alert("7", "2022-01-29T09:59:00", rule="5706", host="HOST_DNS", src="NET_D4.33.202"),  # quét SSH
    ]  # fmt: skip

    ctx = scenario_context(alerts, {**STEPS, "6": "-", "7": "service_scan"})

    # Suricata (máy nạn nhân trả lời) và alert benign không thêm IP kẻ tấn công.
    assert ctx["attacker_ips"] == {ATTACKER: 2, "NET_C3.1.9": 1, "NET_D4.33.202": 1}


def test_alerts_without_label_are_ignored_and_benign_only_scenario_has_no_steps():
    ctx = scenario_context([ALERTS[4]], {})

    assert ctx["steps"] == [] and ctx["attacker_ips"] == {}


def test_markdown_shows_tokens_and_reveals_only_when_given():
    ctx = scenario_context(ALERTS, STEPS)

    plain = render_markdown({"shaw": ctx}, split="test")
    shown = render_markdown({"shaw": ctx}, split="dev", reveal={ATTACKER: "10.70.33.202", "HOST_WEB": "intranet"})

    assert ATTACKER in plain and "10.70.33.202" not in plain and "2022-01-29 10:05" in plain
    assert "10.70.33.202" in shown and "intranet" in shown


def test_reveal_is_refused_outside_dev():
    with pytest.raises(ValueError, match="dev"):
        render_markdown({}, split="test", reveal={"x": "y"})


def test_cli_refuses_blind_split_without_arbiter_and_reveal_outside_dev():
    from src.labeling.cli import main

    with pytest.raises(SystemExit, match="phân xử"):
        main(["context", "--split", "test"])
    with pytest.raises(SystemExit, match="dev"):
        main(["context", "--split", "test", "--arbiter", "--reveal"])


def test_attacker_ip_with_normal_traffic_is_flagged_with_days():
    alerts = [*ALERTS, _alert("8", "2022-01-27T06:39:00", rule="5715", host="HOST_MAIL", src=ATTACKER)]

    ctx = scenario_context(alerts, {**STEPS, "8": "-"})
    text = render_markdown({"shaw": ctx}, split="test")

    assert ctx["attacker_ip_other"] == {ATTACKER: (1, ["27/01"])}
    assert "ngoài** các bước tấn công đã gán nhãn (ngày 27/01)" in text
