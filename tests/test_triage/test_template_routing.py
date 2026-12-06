"""R23: định tuyến cụm lẫn nhiều chữ ký Suricata theo `priority`. Dùng bản draft thật (chỉ định tuyến, không chạy câu hỏi)."""

from __future__ import annotations

import collections
import json
import re
from pathlib import Path
from typing import Any

import pytest

from src.agents.triage.templates import DEFAULT_PRIORITY, TEMPLATES_DIR, select_template

DRAFTS = TEMPLATES_DIR / "drafts"
DEV_CLUSTERS = Path(__file__).resolve().parents[2] / "clusters" / "dev.jsonl"
NOISE = ("SURICATA TLS invalid record/traffic", "SURICATA TLS invalid handshake message")
DNS = "ET INFO Observed DNS Query to .cloud TLD"
SNI = "ET INFO Suspicious Domain (*.ga) in TLS SNI"
POLICY = "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"
SMTP = "SURICATA SMTP invalid reply"
SSLV2 = "SURICATA TLS invalid SSLv2 header"
HTTP = "SURICATA HTTP gzip decompression failed"


def _load(name: str) -> dict[str, Any]:
    return json.loads((DRAFTS / f"{name}.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def templates() -> dict[str, dict[str, Any]]:
    """Bốn template Suricata bản đích, dựng thẳng từ JSON (chưa có tool nên không qua load_template)."""
    return {n: _load(n) for n in ("protocol-anomaly", "dns-suricata", "policy-info", "suricata-sensor")}


def _cluster(*signatures: str) -> dict[str, Any]:
    return {"cluster_id": "cl-shaw-1", "key": {"rule_id": "86601", "host": "HOST_001", "src_ip": "NET_1.1"},
            "suricata_signatures": list(signatures)}


def _route(templates: dict[str, dict[str, Any]], *signatures: str) -> str | None:
    chosen = select_template(_cluster(*signatures), templates)
    return chosen["template_id"] if chosen else None


def test_priorities_follow_the_agreed_order(templates) -> None:
    assert [templates[n]["priority"] for n in ("protocol-anomaly", "dns-suricata", "policy-info")] == [2, 3, 4]
    assert "priority" not in templates["suricata-sensor"]  # dự phòng: mặc định 100, không có mẫu chữ ký


@pytest.mark.parametrize("signatures, expected", [
    # cụm lẫn thường gặp trên dev
    ((DNS, NOISE[0], NOISE[1]), "dns-suricata"),
    ((SNI, NOISE[0]), "dns-suricata"),
    ((POLICY, NOISE[0]), "policy-info"),
    ((DNS, POLICY, NOISE[0]), "dns-suricata"),          # DNS thắng policy
    ((SMTP, NOISE[0]), "protocol-anomaly"),             # không để TLS nuốt SMTP (3 / 3 cụm tấn công)
    ((SSLV2, NOISE[0]), "protocol-anomaly"),
    ((HTTP,), "protocol-anomaly"),
    # chưa gặp trên dev nhưng quy tắc phải rõ
    ((SMTP, DNS), "protocol-anomaly"),                  # protocol-anomaly (2) thắng dns (3)
    ((SMTP, POLICY, DNS), "protocol-anomaly"),
    # cặp nhiễu TLS và chữ ký không có template chữ ký: rơi về suricata-sensor
    ((NOISE[0], NOISE[1]), "suricata-sensor"),
    ((NOISE[0],), "suricata-sensor"),
    (("ET SCAN Behavioral Unusual Port 445 traffic Potential Scan or Infection",), "suricata-sensor"),
    ((), "suricata-sensor"),
])
def test_mixed_signature_routing(templates, signatures, expected) -> None:
    assert _route(templates, *signatures) == expected


def test_result_does_not_depend_on_load_order(templates) -> None:
    mixed = _cluster(SMTP, DNS, POLICY, NOISE[0])
    forward = select_template(mixed, templates)["template_id"]
    backward = select_template(mixed, dict(reversed(list(templates.items()))))["template_id"]
    assert forward == backward == "protocol-anomaly"


def test_priority_beats_template_id_and_ties_fall_back_to_id() -> None:
    def tpl(tid: str, priority: int | None) -> dict[str, Any]:
        t: dict[str, Any] = {"template_id": tid, "applies_to": {"suricata_signatures": ["X"], "generic": False}}
        if priority is not None:
            t["priority"] = priority
        return t

    cluster = _cluster("X")
    assert select_template(cluster, {"a": tpl("a", 9), "z": tpl("z", 1)})["template_id"] == "z"  # priority thắng id
    assert select_template(cluster, {"b": tpl("b", 5), "a": tpl("a", 5)})["template_id"] == "a"  # hòa: id nhỏ
    assert select_template(cluster, {"a": tpl("a", None), "z": tpl("z", DEFAULT_PRIORITY - 1)})["template_id"] == "z"
    assert DEFAULT_PRIORITY == 100  # khớp `default` của contracts/question_template.json


def test_noise_pair_is_the_only_tls_signature_left_out_of_protocol_anomaly(templates) -> None:
    rx = re.compile(templates["protocol-anomaly"]["applies_to"]["suricata_signatures"][0])
    assert not any(rx.search(s) for s in NOISE)
    for sig in (SMTP, SSLV2, HTTP, "SURICATA TLS invalid record type", "SURICATA STREAM reassembly overlap"):
        assert rx.search(sig), sig
    assert not rx.search(DNS) and not rx.search(POLICY)


@pytest.mark.skipif(not DEV_CLUSTERS.exists(), reason="cần clusters/dev.jsonl (dữ liệu dev đã gom cụm)")
def test_every_dev_suricata_cluster_follows_the_priority_order(templates) -> None:
    """Trên 3.852 cụm 86601 của dev: template chọn đúng thứ tự protocol-anomaly > dns > policy-info > suricata-sensor.
    Cụm có chữ ký Nmap bị bỏ qua vì thuộc family web_scan (chọn trước template, việc 2.3)."""
    dns_rx = [re.compile(r) for r in templates["dns-suricata"]["applies_to"]["suricata_signatures"]]
    anomaly_rx = re.compile(templates["protocol-anomaly"]["applies_to"]["suricata_signatures"][0])
    clusters = [c for c in map(json.loads, DEV_CLUSTERS.read_text(encoding="utf-8").splitlines())
                if c["key"]["rule_id"] == "86601"]
    seen: collections.Counter[str] = collections.Counter()
    for c in clusters:
        sigs = c["suricata_signatures"]
        if any(re.search(r"(?i)\bnmap\b", s) for s in sigs):
            continue
        if any(anomaly_rx.search(s) for s in sigs):
            expected = "protocol-anomaly"
        elif any(rx.search(s) for rx in dns_rx for s in sigs):
            expected = "dns-suricata"
        elif any(re.search(r"^ET (POLICY|INFO) ", s) for s in sigs):
            expected = "policy-info"
        else:
            expected = "suricata-sensor"
        assert _route(templates, *sigs) == expected, (c["cluster_id"], sigs)
        seen[expected] += 1
    # mỗi nhánh có ít nhất một cụm thật, và cụm nhiễu TLS thuần chiếm đa số rơi về suricata-sensor
    assert set(seen) == {"protocol-anomaly", "dns-suricata", "policy-info", "suricata-sensor"}, seen
    assert seen["suricata-sensor"] > 3000
