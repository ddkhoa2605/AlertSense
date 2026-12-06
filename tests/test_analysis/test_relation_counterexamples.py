"""Gate G4 của B-Relation v1: phản ví dụ tự dựng. Ghi lại mỗi ca rơi dòng nào; ca rơi dòng 8 (TR) là rủi ro còn lại của định nghĩa
`docs/b_relation_definitions.md`, không phải hành vi mong muốn. Sửa định nghĩa thì sửa kỳ vọng ở đây cùng version mới."""

from __future__ import annotations

import pytest

from tests.test_analysis.test_relation_audit import empty_allowlist, run  # noqa: F401 - fixture autouse
from tests.test_tools.fakes import make_alert
from tests.test_tools.test_relation import APT, CLIENT, OTHER_IP, dns, suricata

TROJAN = "ET TROJAN Observed Malicious SSL Cert"


def web_log_attack(doc="w"):
    """Alert web log của Wazuh: có IP nguồn, không có IP đích và cổng."""
    alert = make_alert(doc, "2022-01-24T00:30:00Z", "31101", src_ip=CLIENT)
    alert["rule"]["groups"] = ["web", "accesslog", "attack"]
    return alert


@pytest.mark.parametrize(("blockers", "row"), [
    pytest.param([dns(types=("TXT",))], 4, id="dns_exfil_txt_same_client"),
    pytest.param([dns(f"b{i}", names=(f"x{i}.example.cloud",)) for i in range(7)], 4, id="dns_exfil_many_names_same_client"),
    pytest.param([suricata("b", TROJAN, CLIENT, 40000, OTHER_IP, 8443)], 3, id="attack_other_flow_same_host"),
    pytest.param([web_log_attack(), dns()], 3, id="earlier_attack_step_within_6h"),
    pytest.param([dns(status="TRUNCATED")], 6, id="dns_telemetry_truncated"),
    pytest.param([suricata("b", APT, CLIENT, None, OTHER_IP, None)], 6, id="blocker_without_ports"),
])
def test_counterexample_stays_out_of_tr(blockers, row) -> None:
    assert run(*blockers)["row"] == row


@pytest.mark.parametrize("blockers", [
    pytest.param([dns("b1", names=("a1b2c3.example.cloud",)), dns("b2", names=("d4e5f6.example.cloud",))], id="low_volume_dns_exfil"),
    pytest.param([dns(names=("q" * 32 + "." + "r" * 32 + ".example.cloud",))], id="encoded_name_under_the_length_limits"),
    pytest.param([suricata("b", APT, CLIENT, 40000, OTHER_IP, 80, http_hostname="evil.example")], id="http_with_apt_user_agent_to_unknown_host"),
])
def test_residual_risk_still_reaches_tr(blockers) -> None:
    assert run(*blockers)["row"] == 8
