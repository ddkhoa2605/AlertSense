"""Test nhãn L1 (B1.6): ghép theo thứ tự dòng, luật sửa R1–R3, gộp lên cụm."""

import pytest

from src.labels.l1 import cluster_labels, is_encoded_biz, join, label_alerts, rule_stats

ATTACKER, SHARE, WEB = "192.168.230.122", "192.168.104.218", "172.19.130.4"


def raw(i, rule="31101", loc="/var/log/apache2/intranet-access.log", agent=WEB, log="", host=None, src=None,
        sig=None, dns=None):
    a = {"id": f"d{i}", "rule": {"id": rule, "level": 5}, "location": loc, "agent": {"ip": agent},
         "full_log": log, "data": {}}
    if host:
        a["predecoder"] = {"hostname": host}
    if src:
        a["data"]["srcip" if rule != "86601" else "src_ip"] = src
    if sig:
        a["data"]["alert"] = {"signature": sig}
    if dns:
        a["data"]["dns"] = {"query": [{"rrname": dns}]}
    return a


def lab(agent, event="-", time_label="false_positive", name="Wazuh"):
    return {"name": name, "ip": agent, "time_label": time_label, "event_label": event}


def run(rows):
    """rows: list[(raw, label)] -> {doc_id: nhãn alert}."""
    return {r["doc_id"]: r for r in label_alerts(join([a for a, _ in rows], [b for _, b in rows]))}


def test_join_checks_row_count_and_agent_ip():
    with pytest.raises(ValueError, match="lệch số dòng"):
        join([raw(1)], [])
    with pytest.raises(ValueError, match="agent.ip"):
        join([raw(1)], [lab("10.0.0.9")])


def test_event_label_kept_and_duplicates_dropped():
    out = run([(raw(1, src=ATTACKER), lab(WEB, "wpscan", "wpscan")),
               (raw(2, loc="/var/log/suricata/fast.log"), lab(WEB)),
               (raw(3), lab(WEB))])
    assert out["d1"]["l1_step"] == "wpscan" and out["d1"]["fix"] == ""
    assert "d2" not in out
    assert out["d3"]["l1_step"] == "-"


def test_r1_nmap_user_agent_and_signature():
    out = run([(raw(1, log='GET / "Mozilla/5.0 (compatible; Nmap Scripting Engine)"'), lab(WEB)),
               (raw(2, rule="86601", loc="/var/log/suricata/eve.json", sig="ET SCAN Nmap Scripting Engine"), lab(WEB)),
               (raw(3, log='GET / "Mozilla/5.0"'), lab(WEB))])
    assert (out["d1"]["l1_step"], out["d1"]["fix"]) == ("service_scan", "R1_nmap")
    assert out["d2"]["fix"] == "R1_nmap"
    assert out["d3"]["l1_step"] == "-"


def test_r2_ssh_scan_only_from_attacker_ip():
    out = run([(raw(1, src=ATTACKER), lab(WEB, "wpscan")),
               (raw(2, rule="5706", loc="/var/log/auth.log", src=ATTACKER), lab(WEB)),
               (raw(3, rule="5706", loc="/var/log/auth.log", src="10.9.9.9"), lab(WEB))])
    assert (out["d2"]["l1_step"], out["d2"]["fix"]) == ("service_scan", "R2_ssh_scan")
    assert out["d3"]["l1_step"] == "-"


def test_r2_victim_replying_to_scan_is_not_attacker():
    """Review Khoa: máy mail trả lời nmap thành src_ip của alert service_scan; không được coi là kẻ tấn công."""
    victim = "172.19.130.4"
    out = run([(raw(1, src=victim), lab(WEB, "service_scan")),
               (raw(2, rule="86601", loc="/var/log/suricata/eve.json", src="10.143.2.4"), lab(WEB, "wpscan")),
               (raw(3, rule="5706", loc="/var/log/auth.log", src=victim), lab(WEB)),
               (raw(4, rule="5706", loc="/var/log/auth.log", src="10.143.2.4"), lab(WEB))])
    assert out["d3"]["l1_step"] == "-"
    assert out["d4"]["l1_step"] == "-"


def test_r2_nmap_user_agent_source_is_attacker():
    out = run([(raw(1, src=ATTACKER, log='GET / "Mozilla/5.0 (compatible; Nmap Scripting Engine)"'), lab(WEB)),
               (raw(2, rule="5706", loc="/var/log/auth.log", src=ATTACKER), lab(WEB))])
    assert out["d2"]["fix"] == "R2_ssh_scan"


def test_r2_time_label_service_scans_without_attacker_ip():
    """Review Khoa, ca 1 shaw: không có IP kẻ tấn công nhưng time_label = service_scans."""
    out = run([(raw(1, rule="5706", loc="/var/log/auth.log", src="10.70.33.202"),
                lab(WEB, time_label="service_scans"))])
    assert (out["d1"]["l1_step"], out["d1"]["fix"]) == ("service_scan", "R2_ssh_scan")


def test_blind_splits_require_arbiter(monkeypatch):
    import sys

    from src.labels import l1

    for split in ("val", "test"):
        monkeypatch.setattr(sys, "argv", ["l1", "--split", split])
        with pytest.raises(SystemExit):
            l1.main()


def test_r3_dnsteal_encoded_biz_from_internal_share_only():
    eve = "/var/log/suricata/eve.json"
    out = run([(raw(0, rule="52507", loc="/var/log/syslog", agent=SHARE, host="internal-share"), lab(SHARE)),
               (raw(1, rule="86601", loc=eve, src=SHARE, dns="a3f9c2e8b1d04f7a9e6c.customers.biz"), lab(WEB)),
               (raw(2, rule="86601", loc=eve, src=SHARE, dns="www.neustar.biz"), lab(WEB)),
               (raw(3, rule="86601", loc=eve, src="10.9.9.9", dns="a3f9c2e8b1d04f7a9e6c.customers.biz"), lab(WEB))])
    assert (out["d1"]["l1_step"], out["d1"]["fix"]) == ("dnsteal", "R3_dnsteal")
    assert out["d2"]["l1_step"] == "-"
    assert out["d3"]["l1_step"] == "-"


def test_is_encoded_biz():
    assert is_encoded_biz("4f6e2a9c1b7d3e8f0a5c.payroll.biz")
    assert not is_encoded_biz("neustar.biz") and not is_encoded_biz("www.neustar.biz")
    assert not is_encoded_biz("shop.example.com")


def test_cluster_label_mixed_and_any_attack_makes_malicious():
    alerts = run([(raw(1, src=ATTACKER), lab(WEB, "wpscan", "wpscan")), (raw(2), lab(WEB)), (raw(3), lab(WEB))])
    clusters = [
        {"cluster_id": "cl-shaw-1", "split": "dev", "scenario": "shaw", "cluster_config_version": "v1",
         "key": {"rule_id": "31101"}, "alert_count": 2, "doc_ids": ["d1", "d2"]},
        {"cluster_id": "cl-shaw-2", "split": "dev", "scenario": "shaw", "cluster_config_version": "v1",
         "key": {"rule_id": "31101"}, "alert_count": 1, "doc_ids": ["d3"]},
    ]
    rows = cluster_labels(clusters, alerts)
    assert (rows[0]["primary_label"], rows[0]["mixed"], rows[0]["attack_steps"]) == ("MALICIOUS", "yes", "wpscan")
    assert (rows[1]["primary_label"], rows[1]["mixed"]) == ("BENIGN", "no")
    stats = rule_stats(clusters, alerts, rows)
    assert stats[0]["clusters"] == 2 and stats[0]["malicious_clusters"] == 1


def test_cluster_with_unknown_doc_id_fails_loudly():
    with pytest.raises(ValueError, match="không có trong nhãn"):
        cluster_labels([{"cluster_id": "cl-shaw-9", "doc_ids": ["nope"], "split": "dev", "scenario": "shaw",
                         "cluster_config_version": "v1", "key": {"rule_id": "1"}, "alert_count": 1}], {})


def test_only_by_r2():
    from src.labels.l1 import only_by_r2

    base = {"primary_label": "MALICIOUS", "event_label_attack": "no", "fixed_by": "R2_ssh_scan"}
    assert only_by_r2(base)
    assert not only_by_r2({**base, "fixed_by": "R1_nmap|R2_ssh_scan"})
    assert not only_by_r2({**base, "event_label_attack": "yes"})
