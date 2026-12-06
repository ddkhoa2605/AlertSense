"""Policy demo (policies/*.yaml) và bảng entailment: nạp, chọn family, và mọi ca trong tests/<family>/*.json."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from src.agents.triage.contracts import check_policy, validate
from src.agents.triage.entailment import UNRESOLVED, applicable_slots, evaluate
from src.agents.triage.policy import POLICIES_DIR, PolicyError, load_policies, load_policy, select_family

ROOT = Path(__file__).resolve().parents[2]
CASE_FILES = sorted(ROOT.glob("tests/*/*.json"))
FAMILY_DIRS = ("web_scan", "privilege_escalation", "tls_noise", "infra_noise", "recon_scan", "suricata_mixed")
# Family chọn cụm BẰNG CHỮ KÝ Suricata, không có `rule_ids`: các test đếm rule bỏ qua chúng.
SIGNATURE_ONLY_FAMILIES = ("tls_noise", "infra_noise", "suricata_mixed")


APT_SIG = "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"


@pytest.fixture(scope="module")
def policies() -> dict[str, dict[str, Any]]:
    return load_policies()


def _case(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _cluster(rule_id: str, signatures: list[str] | None = None) -> dict[str, Any]:
    return {"cluster_id": "cl-shaw-1", "key": {"rule_id": rule_id, "host": "HOST_001", "src_ip": None},
            "suricata_signatures": signatures or []}


# --- Policy ---------------------------------------------------------------------------------


def test_demo_policies_are_valid(policies) -> None:
    assert set(policies) == set(FAMILY_DIRS)
    for policy in policies.values():
        assert validate(policy, "family_policy") == []
        assert check_policy(policy) == []
    # web_scan / privilege_escalation từ 2.2c, tls_noise sau hai vòng siết của 2b; infra_noise / recon_scan là family mới (29/11).
    assert {f: p["version"] for f, p in policies.items()} == {
        "web_scan": 6, "privilege_escalation": 4, "tls_noise": 9, "infra_noise": 6, "recon_scan": 2, "suricata_mixed": 3}


def test_policies_cover_exactly_the_thirteen_rules(policies) -> None:
    """13 rule trong rule_ids (86601 chỉ vào qua chữ ký Suricata, không nằm trong rule_ids; 5706 của recon_scan từ 29/11)."""
    rules = {r for p in policies.values() for r in p["selectors"].get("rule_ids", [])}
    assert rules == {"31101", "31151", "31104", "31122", "31516", "30305", "30306", "5304", "5402", "5403", "5501", "5502", "5706"}


def test_every_question_uses_a_template_that_has_a_spec(policies) -> None:
    """Câu hỏi trong policy phải gọi query_template có trong DEMO_SPECS với đúng bộ tham số."""
    from src.tools.base import spec

    for policy in policies.values():
        for q in policy["questions"]:
            assert set(q["params"]) == set(spec(q["tool"], q["query_template"]).params), q["id"]


def test_yaml_files_declare_tests_that_exist(policies) -> None:
    for policy in policies.values():
        for pattern in policy["tests"]:
            assert list(ROOT.glob(pattern)), f"{policy['family']}: {pattern} không có file nào"


@pytest.mark.parametrize(
    ("rule_id", "signatures", "family"),
    [
        ("31101", [], "web_scan"),
        ("5501", [], "privilege_escalation"),
        ("5402", [], "privilege_escalation"),
        ("31151", [], "web_scan"),  # v2 pha 1
        ("5503", [], None),  # đăng nhập thất bại: ngoài family
        ("86601", ["ET SCAN Possible Nmap User-Agent Observed"], "web_scan"),  # v2 pha 1: bộ chọn Nmap
        ("86601", ["ET SCAN Possible Nmap User-Agent Observed", "ET MALWARE Win32/Trojan CnC Checkin"], None),  # R24
        ("5706", [], "recon_scan"),
        # Dấu vết giao thức của Nmap mà thiếu Nmap UA: KHÔNG thuộc recon_scan (Codex review vòng 2, bỏ 86601 khỏi family).
        # R42: bất thường giao thức SMTP + TLS noise thuộc suricata_mixed (trước đó ngoài family, mã NO_TEMPLATE).
        ("86601", ["SURICATA SMTP invalid reply", "SURICATA TLS invalid record/traffic"], "suricata_mixed"),
        ("86601", ["SURICATA TLS invalid record type", "ET SCAN Possible Nmap User-Agent Observed"], "web_scan"),
        ("86601", ["SURICATA TLS invalid record/traffic"], "tls_noise"),
        ("86601", [APT_SIG], "infra_noise"),
        ("86601", [APT_SIG, "SURICATA TLS invalid handshake message"], "infra_noise"),
        # R42: DNS TLD nằm TRONG cụm. infra_noise / tls_noise vẫn không nhận (Codex review 29/11); suricata_mixed nhận và chỉ đóng khi DNS / APT được giải thích.
        ("86601", [APT_SIG, "ET INFO Observed DNS Query to .cloud TLD"], "suricata_mixed"),
        ("86601", ["ET INFO Observed DNS Query to .cloud TLD"], "suricata_mixed"),
        ("86601", ["ET INFO Observed DNS Query to .cloud TLD", "ET MALWARE Win32/Trojan CnC"], None),  # chữ ký ngoài tập: ngoài family
        ("86601", ["ET INFO DNS Query for Suspicious .ga Domain", "SURICATA TLS invalid handshake message"], "suricata_mixed"),
        ("86601", ["ET INFO Observed DNS Query to .cloud TLD", "ET SCAN Possible Nmap User-Agent Observed"], None),  # Nmap không thuộc family nào ở đây
        ("86601", [APT_SIG + "x", "ET INFO Observed DNS Query to .cloud TLD"], None),  # chữ ký neo hai đầu
        ("86601", [APT_SIG + " MALWARE C2"], None),  # chữ ký neo hai đầu
    ],
)
def test_select_family(policies, rule_id, signatures, family) -> None:
    chosen = select_family(_cluster(rule_id, signatures), policies)
    assert (chosen["family"] if chosen else None) == family


def test_select_family_by_suricata_signature(policies) -> None:
    custom = copy.deepcopy(policies["web_scan"])
    custom["selectors"] = {"suricata_signatures": ["(?i)nmap"]}
    only = {"web_scan": custom}
    assert select_family(_cluster("86601", ["ET SCAN Possible Nmap UA"]), only)
    assert select_family(_cluster("86601", ["SURICATA TLS invalid"]), only) is None
    assert select_family(_cluster("31101", ["ET SCAN Possible Nmap UA"]), only) is None  # chỉ áp cho 86601
    # R24: chữ ký ngoài danh sách thì cụm không thuộc family, dù có chữ ký Nmap; chỉ chữ ký ĐI KÈM mới được chấp nhận
    mixed = _cluster("86601", ["SURICATA TLS invalid", "ET SCAN Possible Nmap UA"])
    assert select_family(mixed, only) is None
    custom["selectors"]["suricata_companion_signatures"] = ["^SURICATA TLS invalid"]
    assert select_family(mixed, only)
    assert select_family(_cluster("86601", ["ET SCAN Possible Nmap UA", "ET MALWARE Win32/Trojan CnC"]), only) is None


def test_select_family_is_independent_of_policy_order(policies) -> None:
    custom = copy.deepcopy(policies["web_scan"])
    custom["selectors"] = {"suricata_signatures": ["(?i)nmap"]}
    cluster = _cluster("86601", ["ET SCAN Possible Nmap UA"])
    forward = {"web_scan": custom, **{k: v for k, v in policies.items() if k != "web_scan"}}
    backward = dict(reversed(list(forward.items())))
    assert select_family(cluster, forward)["family"] == select_family(cluster, backward)["family"] == "web_scan"


def test_overlapping_policies_are_rejected(tmp_path) -> None:
    for name in ("web_scan", "privilege_escalation"):
        doc = yaml.safe_load((POLICIES_DIR / f"{name}.yaml").read_text(encoding="utf-8"))
        if name == "privilege_escalation":
            doc["selectors"]["rule_ids"].append("31101")  # trùng rule của web_scan
        (tmp_path / f"{name}.yaml").write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")
    with pytest.raises(PolicyError, match="31101"):
        load_policies(tmp_path)


def test_invalid_policy_is_rejected(tmp_path) -> None:
    doc = yaml.safe_load((POLICIES_DIR / "web_scan.yaml").read_text(encoding="utf-8"))
    doc["entailment"].pop()  # mất dòng otherwise
    bad = tmp_path / "web_scan.yaml"
    bad.write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_cross_check_catches_unknown_slot_in_when(tmp_path) -> None:
    doc = yaml.safe_load((POLICIES_DIR / "web_scan.yaml").read_text(encoding="utf-8"))
    doc["entailment"][0]["when"]["khong_co"] = "FOUND"
    bad = tmp_path / "web_scan.yaml"
    bad.write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")
    with pytest.raises(PolicyError, match="khong_co"):
        load_policy(bad)


# --- Các ca trong tests/<family>/*.json ----------------------------------------------------------


def test_case_files_exist_for_both_families() -> None:
    assert {p.parent.name for p in CASE_FILES} >= set(FAMILY_DIRS)


@pytest.mark.parametrize("path", CASE_FILES, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_case_matches_entailment(policies, path: Path) -> None:
    case = _case(path)
    assert case["name"] == path.stem
    policy = policies[path.parent.name]
    decision = evaluate(policy, case["rule_id"], case["fact_slots"])
    expect = case["expect"]
    assert (decision.label, decision.priority, decision.matched_row, decision.close_suggestion_allowed) == (
        expect["label"], expect["priority"], expect["matched_row"], expect["close_suggestion"]
    ), case["description"]


def test_every_rule_has_a_tp_case_and_a_non_tp_case(policies) -> None:
    """Plan 3.4: mỗi rule ít nhất một ca TP và một ca còn lại (5402 dùng ca tổng hợp, ghi rõ trong tên file)."""
    labels: dict[str, set[str]] = {}
    for path in CASE_FILES:
        case = _case(path)
        labels.setdefault(case["rule_id"], set()).add(case["expect"]["label"])
    for policy in policies.values():
        for rule_id in policy["selectors"].get("rule_ids", []):
            assert "TP" in labels.get(rule_id, set()), f"{rule_id}: thiếu ca TP"
            assert labels[rule_id] - {"TP"}, f"{rule_id}: thiếu ca không phải TP"


def test_case_files_declare_every_applicable_slot(policies) -> None:
    for path in CASE_FILES:
        case = _case(path)
        policy = policies[path.parent.name]
        assert set(case["fact_slots"]) == set(applicable_slots(policy, case["rule_id"])), path.name


# --- Ca âm của evaluate ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("family", "rule_id", "slots"),
    [
        pytest.param("web_scan", "31101", {"khong_co": "FOUND"}, id="unknown-slot"),
        pytest.param("web_scan", "31101", {"scanner_signature": "TUY_Y"}, id="value-outside-values"),
        pytest.param("privilege_escalation", "5402", {"session_via": "SSH"}, id="slot-not-applicable-to-rule"),
    ],
)
def test_evaluate_rejects_bad_input(policies, family, rule_id, slots) -> None:
    with pytest.raises(ValueError):
        evaluate(policies[family], rule_id, slots)


def test_no_slots_at_all_is_needs_evidence(policies) -> None:
    for family, rule_id in (("web_scan", "31101"), ("privilege_escalation", "5402")):
        d = evaluate(policies[family], rule_id, {})
        assert d.label == "NEEDS_EVIDENCE" and not d.close_suggestion_allowed


def test_unresolved_never_matches_a_when(policies) -> None:
    """UNRESOLVED không khớp điều kiện nào, kể cả khi mọi slot khác đều đúng dòng TP."""
    slots = {"scanner_signature": "WPSCAN", "scan_activity_same_source": UNRESOLVED, "scan_breadth": "WIDE"}
    d = evaluate(policies["web_scan"], "31101", slots)
    assert d.label == "NEEDS_EVIDENCE" and d.matched_row == len(policies["web_scan"]["entailment"])


def test_row_order_is_part_of_the_policy(policies) -> None:
    """Đảo thứ tự dòng NMAP (dòng 2) và WIDE (dòng 4, sau dòng riêng của 86601) thì nmap quét nhiều URL thành HIGH: chốt thứ tự bằng test."""
    swapped = copy.deepcopy(policies["web_scan"])
    assert swapped["entailment"][1]["when"].get("scanner_signature") == "NMAP"
    assert swapped["entailment"][3]["when"].get("scan_breadth") == "WIDE"
    swapped["entailment"][1], swapped["entailment"][3] = swapped["entailment"][3], swapped["entailment"][1]
    slots = {"scanner_signature": "NMAP", "scan_activity_same_source": "FOUND", "scan_breadth": "WIDE"}
    assert evaluate(policies["web_scan"], "31101", slots).priority == "LOW"
    assert evaluate(swapped, "31101", slots).priority == "HIGH"


def test_no_dev_cluster_matches_two_families(policies) -> None:
    """Bộ chọn chữ ký Suricata không được chồng nhau: loader chỉ cấm trùng rule_ids, còn chữ ký thì `select_family` lấy family
    đầu tiên theo thứ tự file. Kiểm trên MỌI cụm dev (cụm thật mang tổ hợp chữ ký thật), độc lập với thứ tự (29/11)."""
    clusters_path = ROOT / "clusters" / "dev.jsonl"
    if not clusters_path.exists():
        pytest.skip("cần clusters/dev.jsonl")
    for line in clusters_path.read_text(encoding="utf-8").splitlines():
        cluster = json.loads(line)
        hits = [f for f, p in policies.items() if select_family(cluster, {f: p})]
        assert len(hits) <= 1, (cluster["cluster_id"], hits)
