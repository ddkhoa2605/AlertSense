"""B-Relation R1 (docs/b_relation_definitions.md): quan hệ và lớp hoạt động của từng alert chặn. Chỉ dữ liệu tự dựng."""

from __future__ import annotations

import pytest

from src.tools import relation as rel
from tests.test_tools.fakes import make_alert

CLOUD = "ET INFO Observed DNS Query to .cloud TLD"
GA = "ET INFO DNS Query for Suspicious .ga Domain"
APT = "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"
TLS = "SURICATA TLS invalid record/traffic"
T = "2022-01-24T02:30:00Z"
CLIENT, SERVER, RESOLVER, OTHER_IP = "NET_INT.1", "NET_EXT.2", "NET_INT.53", "NET_EXT.9"


def suricata(doc: str, signature: str, src: str, sport, dst: str, dport, **extra):
    extra = {"flow_id": None, "auth_session": None, "host": "SENSOR_1", **extra}
    a = make_alert(doc, extra.pop("ts", T), "86601", signature=signature, src_ip=src, **extra)
    a.update(dst_ip=dst, src_port=sport, dst_port=dport)
    a["rule"]["groups"] = extra.get("groups", ["ids", "suricata"])
    return a


def own(**extra):
    return suricata("own", TLS, CLIENT, 51000, SERVER, 443, **extra)


def dns(doc="b", names=("a.cloud",), types=("A",), status="COMPLETE", signature=CLOUD, src=CLIENT, dst=RESOLVER, **extra):
    return suricata(doc, signature, src, 40000, dst, 53, dns_queries=list(names), dns_rrtypes=list(types),
                    dns_queries_status=status, dns_query=names[0] if names else None, **extra)


def relation_of(blocker, *cluster):
    return rel.blocker_relation_v1(list(cluster) or [own()], blocker)[0]


# --- vai server -------------------------------------------------------------------------------

@pytest.mark.parametrize(("sport", "dport", "server"), [
    (51000, 443, "dst"), (443, 51000, "src"), (40000, 8080, "dst"), (3306, 40000, "src"),
    (53, 53, None), (40000, 41000, None), (None, 443, None), (443, None, None),
])
def test_server_side_from_ports(sport, dport, server) -> None:
    roles = rel.roles(suricata("x", TLS, CLIENT, sport, SERVER, dport))
    if server is None:
        assert roles is None
    else:
        assert roles.server == (SERVER if server == "dst" else CLIENT)
        assert roles.service_port == (dport if server == "dst" else sport)


# --- quan hệ ----------------------------------------------------------------------------------

def test_same_flow_on_same_sensor() -> None:
    assert relation_of(dns(flow_id="7"), own(flow_id="7")) == "SAME_FLOW"


@pytest.mark.parametrize("override", [{"host": "SENSOR_2"}, {"scenario": "russellmitchell"}])
def test_flow_id_from_other_sensor_or_scenario_does_not_merge(override) -> None:
    assert relation_of(dns(flow_id="7", **override), own(flow_id="7")) != "SAME_FLOW"


@pytest.mark.parametrize("empty", [None, ""])
def test_missing_flow_id_never_matches(empty) -> None:
    assert relation_of(dns(flow_id=empty), own(flow_id=empty)) == "NO_DIRECT_LINK_OBSERVED"


def test_same_session_needs_both_sides() -> None:
    assert relation_of(dns(auth_session="s1"), own(auth_session="s1")) == "SAME_SESSION"
    assert relation_of(dns(auth_session=None), own(auth_session=None)) == "NO_DIRECT_LINK_OBSERVED"
    assert relation_of(dns(auth_session="s1"), own(auth_session=None)) == "NO_DIRECT_LINK_OBSERVED"


def test_different_peer_and_service_is_no_direct_link() -> None:
    assert relation_of(dns()) == "NO_DIRECT_LINK_OBSERVED"


@pytest.mark.parametrize("blocker", [
    suricata("b", CLOUD, CLIENT, 52000, SERVER, 443),  # cùng cặp, cùng dịch vụ, khác flow
    suricata("b", CLOUD, CLIENT, 52000, SERVER, 80),  # cùng client -> cùng server, khác cổng
    suricata("b", CLOUD, CLIENT, 52000, OTHER_IP, 443),  # cùng cổng dịch vụ, server khác
    suricata("b", CLOUD, SERVER, 443, CLIENT, 52000),  # ghi chiều ngược: vai được đảo lại
])
def test_endpoint_or_service_context(blocker) -> None:
    assert relation_of(blocker) == "SAME_ENDPOINT_CONTEXT"


@pytest.mark.parametrize("blocker", [
    suricata("b", CLOUD, CLIENT, 40000, RESOLVER, None),
    suricata("b", CLOUD, CLIENT, 40000, None, 53),
    suricata("b", CLOUD, CLIENT, 40000, RESOLVER, 41000),
])
def test_missing_ip_port_or_role_is_unresolved(blocker) -> None:
    assert relation_of(blocker) == "UNRESOLVED"


def test_any_cluster_alert_without_role_makes_unresolved() -> None:
    odd = suricata("own2", TLS, CLIENT, None, SERVER, None)
    assert relation_of(dns(), own(), odd) == "UNRESOLVED"


def test_blocker_sharing_no_ip_is_unresolved() -> None:
    assert relation_of(dns(src=OTHER_IP, dst=RESOLVER)) == "UNRESOLVED"


def test_no_transitive_linking() -> None:
    """own -flow- b1, b1 -session- b2: b2 không được nối qua b1."""
    b2 = dns("b2", auth_session="s9")
    assert relation_of(b2, own(flow_id="7", auth_session=None)) == "NO_DIRECT_LINK_OBSERVED"


# --- lớp hoạt động ----------------------------------------------------------------------------

def activity(blocker, around=None, explained=frozenset()):
    around = around or [blocker]
    return rel.activity_assessment_v1(blocker, rel.dns_picture(around), explained)


def test_background_dns_with_complete_queries() -> None:
    assert activity(dns()) == "BACKGROUND"


def test_apt_is_background() -> None:
    assert activity(suricata("b", APT, CLIENT, 40000, OTHER_IP, 80)) == "BACKGROUND"


@pytest.mark.parametrize("blocker", [
    suricata("b", "ET SCAN Possible Nmap User-Agent Observed", CLIENT, 40000, OTHER_IP, 80),
    suricata("b", "ET MALWARE Something", CLIENT, 40000, OTHER_IP, 80),
    make_alert("b", T, "31101"),
    make_alert("b", T, "5551", rule={"id": "5551", "groups": ["authentication_failures"]}),
])
def test_attack_signs(blocker) -> None:
    assert activity(blocker) == "ATTACK_SIGN"


@pytest.mark.parametrize("blocker", [
    dns(types=("TXT",)),
    dns(names=("x" * 33 + ".cloud",)),
    dns(names=(".".join(["abcdefghij"] * 10) + ".cloud",)),
    dns(signature=GA, names=("a.ga",)),
])
def test_suspicious_dns(blocker) -> None:
    assert activity(blocker) == "SUSPICIOUS_DNS"


def test_more_than_six_distinct_names_around_cluster_is_suspicious() -> None:
    around = [dns(f"b{i}", names=(f"n{i}.cloud",)) for i in range(7)]
    assert activity(around[0], around) == "SUSPICIOUS_DNS"


def test_name_variants_count_once() -> None:
    around = [dns(f"b{i}", names=(n,)) for i, n in enumerate(["a.cloud", "A.cloud", "a.cloud.", "A.CLOUD"] * 2)]
    assert activity(around[0], around) == "BACKGROUND"


def test_more_than_twenty_dns_blockers_is_suspicious() -> None:
    around = [dns(f"b{i}") for i in range(21)]
    assert activity(around[0], around) == "SUSPICIOUS_DNS"
    assert activity(around[0], around[:20]) == "BACKGROUND"


@pytest.mark.parametrize("override", [
    {"status": "TRUNCATED"}, {"status": None}, {"names": (), "types": ()}, {"types": ("A", "A")}, {"names": (5,)},
])
def test_incomplete_dns_is_telemetry_missing(override) -> None:
    assert activity(dns(**override)) == "TELEMETRY_MISSING"


def test_missing_dns_fields_is_telemetry_missing() -> None:
    assert activity(suricata("b", CLOUD, CLIENT, 40000, RESOLVER, 53)) == "TELEMETRY_MISSING"


def test_explained_only_through_given_set_and_after_suspicion() -> None:
    assert activity(dns(), explained={"b"}) == "EXPLAINED"
    assert activity(dns(types=("TXT",)), explained={"b"}) == "SUSPICIOUS_DNS"


def test_unknown_signature_is_unclassified() -> None:
    assert activity(suricata("b", "SURICATA HTTP gzip decompression failed", CLIENT, 40000, OTHER_IP, 80)) == "UNCLASSIFIED"


def test_background_signature_flagged_as_attack_is_reported() -> None:
    bad = dns()
    bad["rule"]["groups"] = ["attack"]
    assert activity(bad) == "ATTACK_SIGN"
    assert rel.is_background_signature(bad)
