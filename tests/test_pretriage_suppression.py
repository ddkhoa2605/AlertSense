"""Test task 3.3: đọc config/suppression.yaml và ghi AUTO_BENIGN_CANDIDATE (src/pretriage/suppression.py)."""

from pathlib import Path

import pytest

from src.pretriage import suppression as sup
from src.pretriage.cluster import apply_suppression

ROOT = Path(__file__).resolve().parents[1]
TLS = ["SURICATA TLS invalid handshake message", "SURICATA TLS invalid record/traffic"]


def cfg(tmp_path, text):
    p = tmp_path / "suppression.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def cluster(cid, rule, sigs=(), src=None, host="HOST_001", first="2022-01-24T02:00:00Z", last=None):
    return {"cluster_id": cid, "key": {"rule_id": rule, "host": host, "src_ip": src},
            "suricata_signatures": list(sigs), "suppression": None, "doc_ids": [f"{cid}-a"],
            "first_ts": first, "last_ts": last or first}


SELINUX = 'rules:\n  - id: selinux\n    rule_ids: ["80730"]\n    why: "x"\n'


REPO_CONFIG = ROOT / "config" / "suppression.yaml"
APT_SIG = "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"


def test_repo_config_has_exactly_the_approved_rules():
    """Review #152: file thật chỉ gồm đúng hai rule đã duyệt ở D1.8 / task 3.2 (ClamAV 52507, SELinux 80730).

    Thêm hay bớt rule là quyết định của nhóm: sửa test này cùng lúc với config/suppression.yaml.
    """
    rules = sup.load_rules(REPO_CONFIG)
    assert sorted(x for r in rules for x in r["rule_ids"]) == ["52507", "80730"]
    assert not any("all_signatures_in" in r or "all_signatures_regex" in r for r in rules)


def test_repo_config_suppresses_approved_rules():
    rules = sup.load_rules(REPO_CONFIG)
    rs = [cluster("c1", "52507"), cluster("c2", "80730")]
    apply_suppression(rs, rules)
    assert [r["suppression"] for r in rs] == [sup.AUTO_BENIGN, sup.AUTO_BENIGN]


@pytest.mark.parametrize("rule, sigs", [
    ("86601", TLS),                 # TLS invalid: không đạt điều kiện (3)
    ("86601", [APT_SIG]),           # APT User-Agent: chưa duyệt
    ("9701", []),                   # Dovecot: nhóm đăng nhập, không đạt điều kiện (4)
], ids=["tls_invalid", "apt", "dovecot_9701"])
def test_repo_config_does_not_suppress_rejected_candidates(rule, sigs):
    """Review #152: ứng viên bị loại ở task 3.2 không được suppress với cấu hình THẬT (không phải cấu hình giả)."""
    rs = [cluster("c1", rule, sigs)]
    assert apply_suppression(rs, sup.load_rules(REPO_CONFIG)) == ({}, {})
    assert rs[0]["suppression"] is None


def test_missing_config_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        sup.load_rules(tmp_path / "none.yaml")


def test_empty_config_file_is_rejected(tmp_path):
    """File rỗng (YAML ra None) báo lỗi, không lặng lẽ thành 'không suppress gì'."""
    with pytest.raises(sup.SuppressionConfigError, match="rules"):
        sup.load_rules(cfg(tmp_path, ""))


def test_suppression_only_changes_the_suppression_field():
    """Review #152 (hồi quy): suppression không đổi cluster_id, khoá hay thành viên cụm, chỉ đổi trường suppression."""
    import copy

    rs = [cluster("c1", "52507"), cluster("c2", "80730", src="NET_ATK"),
          cluster("s1", "31101", src="NET_ATK", host="HOST_WEB"), cluster("c3", "86601", TLS)]
    before = copy.deepcopy(rs)
    apply_suppression(rs, sup.load_rules(REPO_CONFIG))
    for b, a in zip(before, rs, strict=True):
        assert {k: v for k, v in a.items() if k != "suppression"} == {k: v for k, v in b.items() if k != "suppression"}
    assert [r["suppression"] for r in rs] == [sup.AUTO_BENIGN, None, None, None]


@pytest.mark.parametrize("split", ["dev", "val"])
def test_committed_clusters_follow_repo_config(split):
    """Hồi quy trên file cụm đã commit: chỉ cụm 52507 / 80730 mang suppression, và giá trị luôn là AUTO_BENIGN."""
    import json

    path = ROOT / "clusters" / f"{split}.jsonl"
    if not path.exists():
        pytest.skip(f"chưa có {path}")
    approved = {x for r in sup.load_rules(REPO_CONFIG) for x in r["rule_ids"]}
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    marked = [r for r in records if r.get("suppression") is not None]
    assert marked and {r["suppression"] for r in marked} == {sup.AUTO_BENIGN}
    assert {r["key"]["rule_id"] for r in marked} <= approved


def test_empty_list_changes_nothing():
    rs = [cluster("c1", "52507"), cluster("c2", "86601", TLS)]
    assert apply_suppression(rs, []) == ({}, {})
    assert [r["suppression"] for r in rs] == [None, None]


def test_rule_id_match_sets_auto_benign(tmp_path):
    rules = sup.load_rules(cfg(tmp_path, SELINUX))
    rs = [cluster("c1", "80730"), cluster("c2", "5503")]
    assert apply_suppression(rs, rules) == ({"selinux": 1}, {})
    assert [r["suppression"] for r in rs] == [sup.AUTO_BENIGN, None]


def test_all_signatures_in_requires_every_signature(tmp_path):
    """Ca 4 của families.yaml: cụm có TLS invalid lẫn chữ ký nmap KHÔNG được suppress."""
    rules = sup.load_rules(cfg(tmp_path, (
        "rules:\n  - id: tls_invalid_only\n    rule_ids: [\"86601\"]\n"
        f"    all_signatures_in: [\"{TLS[0]}\", \"{TLS[1]}\"]\n")))
    only_tls = cluster("c1", "86601", TLS)
    mixed = cluster("c2", "86601", [TLS[0], "ET SCAN Possible Nmap User-Agent Observed"])
    no_sig = cluster("c3", "86601")
    apply_suppression([only_tls, mixed, no_sig], rules)
    assert [c["suppression"] for c in (only_tls, mixed, no_sig)] == [sup.AUTO_BENIGN, None, None]


def test_all_signatures_regex(tmp_path):
    rules = sup.load_rules(cfg(tmp_path, (
        "rules:\n  - id: apt\n    rule_ids: [\"86601\"]\n"
        "    all_signatures_regex: [\"^ET POLICY GNU/Linux APT User-Agent Outbound\"]\n")))
    ok = cluster("c1", "86601", ["ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"])
    bad = cluster("c2", "86601", ["ET POLICY curl User-Agent Outbound"])
    assert apply_suppression([ok, bad], rules)[0] == {"apt": 1}


# --- Rào chắn IP nghi vấn ------------------------------------------------------------


def test_guard_blocks_cluster_whose_src_ip_is_a_scanner(tmp_path):
    """IP nguồn của cụm web_scan (31101) là IP nghi vấn: cụm SELinux cùng src_ip không được suppress."""
    rules = sup.load_rules(cfg(tmp_path, SELINUX))
    scan = cluster("s1", "31101", src="NET_ATK", host="HOST_WEB")
    hit = cluster("c1", "80730", src="NET_ATK")
    ok = cluster("c2", "80730", src="NET_OTHER")
    assert apply_suppression([scan, hit, ok], rules) == ({"selinux": 1}, {"selinux": 1})
    assert [hit["suppression"], ok["suppression"]] == [None, sup.AUTO_BENIGN]


def test_guard_checks_dst_ip_of_every_alert(tmp_path):
    """Máy nạn nhân trả lời kẻ tấn công: IP nghi vấn nằm ở dst_ip của một alert trong cụm, không ở khoá."""
    rules = sup.load_rules(cfg(tmp_path, SELINUX))
    scan = cluster("s1", "86601", ["ET SCAN Possible Nmap User-Agent Observed"], src="NET_ATK")
    hit = cluster("c1", "80730", src="NET_VICTIM")
    hit["doc_ids"] = ["x1", "x2"]
    ips_of = {"x1": {"NET_VICTIM"}, "x2": {"NET_VICTIM", "NET_ATK"}}
    assert apply_suppression([scan, hit], rules, ips_of) == ({}, {"selinux": 1})
    assert hit["suppression"] is None


def test_guard_ignores_clusters_that_are_not_scans(tmp_path):
    """Cụm SELinux khác (không phải dấu hiệu quét) không biến src_ip thành IP nghi vấn."""
    rules = sup.load_rules(cfg(tmp_path, SELINUX))
    rs = [cluster("c1", "80730", src="NET_A"), cluster("c2", "80730", src="NET_A")]
    assert apply_suppression(rs, rules) == ({"selinux": 2}, {})


def test_suspicious_ips_from_web_scan_rules_and_nmap_signatures():
    rs = [cluster("a", "31151", src="NET_1"), cluster("b", "86601", ["GPL SCAN nmap XMAS"], src="NET_2"),
          cluster("c", "86601", ["SURICATA TLS invalid record/traffic"], src="NET_3"),
          cluster("d", "31101", src=None)]
    assert sup.suspicious_ips(rs) == {"NET_1", "NET_2"}


@pytest.mark.parametrize("text, msg", [
    ("rules: {}\n", "rules"),
    ("foo: 1\n", "rules"),
    ('rules:\n  - id: a\n    rule_ids: ["86601"]\n', "không suppress toàn bộ Suricata"),
    ('rules:\n  - id: a\n    rule_ids: ["1"]\n    all_signature_in: ["x"]\n', "khoá lạ"),
    ('rules:\n  - id: a\n    rule_ids: []\n', "rule_ids"),
    ('rules:\n  - id: a\n    rule_ids: [80730]\n', "rule_ids"),
    ('rules:\n  - rule_ids: ["1"]\n', "thiếu id"),
    ('rules:\n  - id: a\n    rule_ids: ["1"]\n  - id: a\n    rule_ids: ["2"]\n', "bị trùng"),
    ('rules:\n  - id: a\n    rule_ids: ["86601"]\n    all_signatures_regex: ["("]\n', "regex"),
    # Review #152: regex 86601 không neo, khoá điều kiện để trống.
    ('rules:\n  - id: a\n    rule_ids: ["86601"]\n    all_signatures_regex: ["TLS"]\n', "phải bắt đầu bằng"),
    ('rules:\n  - id: a\n    rule_ids: ["86601"]\n    all_signatures_regex: ["(?i)tls"]\n', "phải bắt đầu bằng"),
    ('rules:\n  - id: a\n    rule_ids: ["80730"]\n    all_signatures_in:\n', "all_signatures_in phải là danh sách"),
    ('rules:\n  - id: a\n    rule_ids: ["86601"]\n    all_signatures_regex:\n', "all_signatures_regex phải là danh"),
])
def test_bad_config_is_rejected(tmp_path, text, msg):
    with pytest.raises(sup.SuppressionConfigError, match=msg):
        sup.load_rules(cfg(tmp_path, text))


def test_anchored_regex_with_flag_is_accepted(tmp_path):
    rules = sup.load_rules(cfg(tmp_path, 'rules:\n  - id: a\n    rule_ids: ["86601"]\n    all_signatures_regex: ["(?i)^suricata tls"]\n'))
    assert apply_suppression([cluster("c1", "86601", TLS)], rules)[0] == {"a": 1}


def test_guard_matches_web_scan_policy():
    """Review #152: GUARD_RULE_IDS / GUARD_SIGNATURE_REGEX là bản chép selector của policies/web_scan.yaml."""
    import yaml

    selectors = yaml.safe_load((ROOT / "policies" / "web_scan.yaml").read_text(encoding="utf-8"))["selectors"]
    assert set(selectors["rule_ids"]) == sup.GUARD_RULE_IDS
    assert selectors["suricata_signatures"] == [sup.GUARD_SIGNATURE_REGEX.pattern]


# --- Rào chắn theo máy (review #152 Khoa, phương án B) ---------------------------------------------------------------


def test_guard_blocks_local_alert_without_ip_on_scanned_host_during_attack(tmp_path):
    """Ca Khoa nêu: alert SELinux cục bộ trên máy bị quét, cả hai IP rỗng, trong cửa sổ quét: không suppress."""
    rules = sup.load_rules(cfg(tmp_path, SELINUX))
    scan = cluster("s1", "31101", src="NET_ATK", host="HOST_WEB", first="2022-01-24T02:00:00Z", last="2022-01-24T02:30:00Z")
    local = cluster("c1", "80730", host="HOST_WEB", first="2022-01-24T03:00:00Z")
    assert apply_suppression([scan, local], rules, {"c1-a": set()}) == ({}, {"selinux": 1})
    assert local["suppression"] is None


def test_host_guard_window_is_first_scan_to_last_scan_plus_24h(tmp_path):
    """Trước lần quét đầu hoặc sau lần quét cuối + 24 giờ thì máy không còn nghi vấn; máy khác không bị ảnh hưởng."""
    rules = sup.load_rules(cfg(tmp_path, SELINUX))
    scan = cluster("s1", "31101", src="NET_ATK", host="HOST_WEB", first="2022-01-24T02:00:00Z", last="2022-01-24T02:30:00Z")
    before = cluster("c1", "80730", host="HOST_WEB", first="2022-01-23T20:00:00Z")
    edge = cluster("c2", "80730", host="HOST_WEB", first="2022-01-25T02:30:00Z")
    after = cluster("c3", "80730", host="HOST_WEB", first="2022-01-25T02:31:00Z")
    other = cluster("c4", "80730", host="HOST_MAIL", first="2022-01-24T02:10:00Z")
    apply_suppression([scan, before, edge, after, other], rules)
    assert [c["suppression"] for c in (before, edge, after, other)] == [sup.AUTO_BENIGN, None, sup.AUTO_BENIGN, sup.AUTO_BENIGN]


def test_suricata_sensor_host_is_not_a_suspicious_host(tmp_path):
    """Host của 86601 là cảm biến: cụm Nmap trên cảm biến không biến cảm biến thành máy nghi vấn."""
    rules = sup.load_rules(cfg(tmp_path, SELINUX))
    nmap = cluster("s1", "86601", ["ET SCAN Possible Nmap User-Agent Observed"], src="NET_ATK", host="HOST_SENSOR")
    local = cluster("c1", "80730", host="HOST_SENSOR")
    assert apply_suppression([nmap, local], rules) == ({"selinux": 1}, {})
