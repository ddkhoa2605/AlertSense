"""A1a — manifest đếm dữ liệu dev / val qua từng chặng (raw -> normalized -> cụm -> nhãn)."""

from __future__ import annotations

import gzip
import json

import pytest

from src.evaluation.manifest import build_scenario


def _raw(doc_id: str, rule_id: str, location: str = "/var/log/suricata/eve.json", data: dict | None = None,
         agent_ip: str = "10.0.0.9") -> dict:
    return {"id": doc_id, "rule": {"id": rule_id}, "location": location, "data": data or {},
            "agent": {"ip": agent_ip, "name": "wazuh-client"}, "full_log": ""}


def _dns(doc_id: str, rrname: str) -> dict:
    return _raw(doc_id, "86601", data={"src_ip": "10.0.0.5", "alert": {"signature_id": 2027757},
                                       "dns": {"query": [{"rrname": rrname}]}})


def _write(tmp_path, scenario: str = "santos"):
    raw = [
        _dns("1", "abcdefghij0123456789.evil.biz"),
        _dns("2", "3x6-.1-.aaaa*bbbb.evil.biz"),
        _dns("3", "www.neustar.biz"),
        # alert syslog dạy HostResolver rằng 10.0.0.5 là máy internal_share (điều kiện máy nguồn của R3)
        {**_raw("4", "5503", location="/var/log/auth.log", data={"srcip": "10.0.0.7"}, agent_ip="10.0.0.5"),
         "predecoder": {"hostname": "internal-share"}},
        _raw("5", "86601", location="/var/log/suricata/fast.log", data={}),  # bản sao
    ]
    raw_path = tmp_path / f"{scenario}_wazuh.json"
    lines = [json.dumps(a) for a in raw] + ["The average number of alerts is 3"]
    raw_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    norm = [{"doc_id": d, "scenario": scenario, "rule": {"id": r}, "src_ip": ip, "flow_id": f}
            for d, r, ip, f in [("1", "86601", "x", "11"), ("2", "86601", "x", None),
                                ("3", "86601", "x", "13"), ("4", "5503", "y", None)]]  # fmt: skip
    norm_path = tmp_path / f"{scenario}.jsonl.gz"
    with gzip.open(norm_path, "wt", encoding="utf-8") as f:
        f.write("".join(json.dumps(d) + "\n" for d in norm))

    clusters = [
        {"cluster_id": f"cl-{scenario}-1", "scenario": scenario, "key": {"rule_id": "86601"}, "doc_ids": ["1", "2", "3"]},
        {"cluster_id": f"cl-{scenario}-2", "scenario": scenario, "key": {"rule_id": "5503"}, "doc_ids": ["4"]},
        {"cluster_id": "cl-shaw-1", "scenario": "shaw", "key": {"rule_id": "5503"}, "doc_ids": ["99"]},
    ]
    clusters_path = tmp_path / "val.jsonl"
    clusters_path.write_text("".join(json.dumps(c) + "\n" for c in clusters), encoding="utf-8")

    labels_path = tmp_path / "final.csv"
    labels_path.write_text(f"cluster_id,primary_label,attack_steps\ncl-{scenario}-2,MALICIOUS,online_cracking\n",
                           encoding="utf-8")
    return raw_path, norm_path, clusters_path, labels_path


def test_counts_each_stage_by_wazuh_rule_or_suricata_signature(tmp_path):
    m = build_scenario("santos", *_write(tmp_path))

    assert m["stages"]["raw"] == {"alerts": 5, "skipped_lines": 1, "duplicate_location": 1}
    assert m["stages"]["normalized"] == {"alerts": 4, "filtered_not_in_normalized": 0}
    assert m["stages"]["clusters"] == {"clusters": 2, "alerts": 4}
    assert m["stages"]["labels"] == {"clusters": 1, "alerts": 1, "primary_label": {"MALICIOUS": 1}}
    assert m["by_key"]["S:2027757"] == {"raw": 3, "normalized": 3, "clustered": 3, "labeled": 0}
    assert m["by_key"]["W:5503"] == {"raw": 1, "normalized": 1, "clustered": 1, "labeled": 1}


def test_traces_where_dns_tunnel_alerts_drop_out(tmp_path):
    t = build_scenario("santos", *_write(tmp_path))["dnsteal_trace"]

    # .biz không hợp lệ: 1 và 2; luật R3 chỉ bắt 1 (nhãn đầu có ký tự ngoài [a-z0-9] thì trượt)
    assert t["biz_query"] == {"raw": 2, "normalized": 2, "clustered": 2, "clusters": 1, "labeled": 0}
    assert t["r3_name_pattern"] == {"raw": 1, "normalized": 1, "clustered": 1, "clusters": 1, "labeled": 0}
    assert t["labeled_clusters_with_dnsteal_step"] == 0


def test_reports_field_capability_per_key_and_hashes_inputs(tmp_path):
    m = build_scenario("santos", *_write(tmp_path))

    assert m["capability"]["S:2027757"]["flow_id"] == 2
    assert m["capability"]["S:2027757"]["src_ip"] == 3
    assert m["capability"]["W:5503"]["flow_id"] == 0
    assert set(m["sha256"]) == {"raw", "normalized_content", "clusters", "labels"}
    assert all(len(h) == 64 for h in m["sha256"].values())


def test_output_carries_no_ip_or_query_name(tmp_path):
    text = json.dumps(build_scenario("santos", *_write(tmp_path)))

    assert "10.0.0." not in text and "evil.biz" not in text


@pytest.mark.parametrize("scenario", ["fox", "harrison", "wardbeck", "wheeler", "wilson", "unknown"])
def test_refuses_test_scenarios_before_opening_any_file(tmp_path, scenario):
    missing = tmp_path / "does-not-exist"
    with pytest.raises(ValueError, match="dev / val"):
        build_scenario(scenario, missing, missing, missing, missing)
