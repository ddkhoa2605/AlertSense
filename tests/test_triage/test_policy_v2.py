"""Policy v2 pha 1 (từ 23/11) và v3 (2.2c, 26/11) của policies/web_scan.yaml, policies/privilege_escalation.yaml. Kiểm phạm vi, duyệt theo
ô (R25), chọn cụm Suricata (R24), test case, bất biến an toàn, và (khi máy có dữ liệu dev) kết quả của pipeline thật.
Báo cáo: docs/policy_v2_phase1.md (v2), docs/policy_v3_phase2.md (v3)."""

from __future__ import annotations

import collections
import csv
import itertools
import json
import re
from pathlib import Path
from typing import Any

import pytest

from src.agents.triage.entailment import UNRESOLVED, applicable_slots, evaluate
from src.agents.triage.policy import load_policies, policy_rules, select_family

ROOT = Path(__file__).resolve().parents[2]
FAMILIES = ("web_scan", "privilege_escalation")
WEB_RULES = {"31101", "31151", "31104", "31122", "31516", "30305", "30306"}
PRIV_RULES = {"5304", "5402", "5403", "5501", "5502"}
# Rule được phép có dòng gợi ý đóng: chỉ 31101 (32 cụm benign). privilege_escalation KHÔNG có dòng đóng nào (D4b, 23/11) và v3 (2.2c) giữ nguyên: q4
# (đăng nhập thất bại trước phiên) chỉ xét [first_ts - 60m, first_ts) nên bỏ sót thất bại giữa hai phiên của cùng cụm, và alert thiếu rule.groups bị
# coi là "không có thất bại" (Codex review 26/11). Dòng đóng 5501 quay lại khi template được sửa (docs/policy_v3_phase2.md mục 5).
CLOSABLE: dict[str, set[str]] = {"web_scan": {"31101"}, "privilege_escalation": set()}
NMAP = "ET SCAN Possible Nmap User-Agent Observed"
# Chữ ký đi kèm (R24): chuỗi chính xác, mỗi mục có căn cứ trong tài liệu (xem chú thích trong policies/web_scan.yaml). Hai chữ ký HTTP đã CẮT.
COMPANIONS = {
    "SURICATA TLS invalid SSLv2 header", "SURICATA TLS invalid record type", "SURICATA SMTP no server welcome message",
    "SURICATA HTTP invalid response chunk len",           # do Nmap gây ra (families.md, families.yaml)
    "SURICATA TLS invalid record/traffic", "SURICATA TLS invalid handshake message",   # nhiễu TLS đồng xuất hiện trong cụm Nmap (ca 4)
    "SURICATA SMTP invalid reply",                         # đồng xuất hiện với Nmap UA (label_definitions ca 10)
}
CUT_COMPANIONS = {"SURICATA HTTP unable to match response to request", "SURICATA HTTP gzip decompression failed"}


@pytest.fixture(scope="module")
def policies() -> dict[str, dict[str, Any]]:
    return load_policies()  # nạp CÓ kiểm duyệt: approved_by và approved_for_rules (R25)


def _cases(policy: dict[str, Any]) -> list[tuple[Path, dict[str, Any]]]:
    paths = sorted(p for pattern in policy["tests"] for p in ROOT.glob(pattern))
    return [(p, json.loads(p.read_text(encoding="utf-8"))) for p in paths]


def _suricata(*signatures: str) -> dict[str, Any]:
    return {"cluster_id": "cl-shaw-1", "key": {"rule_id": "86601", "host": "HOST_1", "src_ip": "NET_1"},
            "suricata_signatures": list(signatures)}


# --- Phạm vi và duyệt -----------------------------------------------------------------------------------


def test_v2_is_active_and_every_question_is_approved_for_every_rule_it_asks(policies) -> None:
    """R25: phạm vi hỏi của mỗi câu nằm trong approved_for_rules (loader đã kiểm; nêu lại để lỗi rõ ràng nếu ai đó thu hồi một ô)."""
    assert {f: policies[f]["version"] for f in FAMILIES} == {"web_scan": 6, "privilege_escalation": 4}
    for family, policy in policies.items():
        for q in policy["questions"]:
            scope = set(q.get("applies_to_rule_ids") or policy_rules(policy))
            assert q["approved_by"] == "khoa" and scope <= set(q["approved_for_rules"]), (family, q["id"])


def test_policies_cover_the_thirteen_rules_and_the_nmap_signature(policies) -> None:
    assert set(policies["web_scan"]["selectors"]["rule_ids"]) == WEB_RULES
    assert set(policies["privilege_escalation"]["selectors"]["rule_ids"]) == PRIV_RULES
    assert policies["web_scan"]["selectors"]["suricata_signatures"] == ["(?i)nmap"]
    assert "86601" not in policies["web_scan"]["selectors"]["rule_ids"]  # liệt kê sẽ kéo mọi cụm Suricata vào family


# --- Chọn cụm Suricata (R24) ------------------------------------------------------------------------------


@pytest.mark.parametrize("signatures, family", [
    ((NMAP,), "web_scan"),
    ((NMAP, "SURICATA TLS invalid record/traffic"), "web_scan"),                        # chữ ký đi kèm: nhiễu TLS
    ((NMAP, "SURICATA SMTP invalid reply", "SURICATA TLS invalid SSLv2 header"), "web_scan"),  # hệ quả của chính Nmap (ca 4)
    ((NMAP, "ET MALWARE Win32/Trojan CnC Checkin"), None),                              # không để Nmap che chữ ký nguy hiểm hơn
    ((NMAP, "ET EXPLOIT Apache Struts RCE"), None),
    ((NMAP, "ET INFO Observed DNS Query to .cloud TLD"), None),
    ((NMAP, "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"), None),
    ((NMAP, "SURICATA STREAM reassembly overlap"), None),                               # decoder lạ
    ((NMAP, "SURICATA HTTP gzip decompression failed"), None),                          # đã CẮT: không có căn cứ Nmap
    ((NMAP, "SURICATA HTTP unable to match response to request"), None),                # đã CẮT
    # Hai chữ ký TLS invalid ĐỨNG MỘT MÌNH (không có Nmap) giờ thuộc family tls_noise (2b, 27/11), không phải web_scan và
    # cũng không còn là "không family". Trước đó chúng rơi xuống NEEDS_EVIDENCE: đó là khối 3.715 cụm dev lớn nhất.
    (("SURICATA TLS invalid record/traffic", "SURICATA TLS invalid handshake message"), "tls_noise"),
    (("SURICATA TLS invalid handshake message",), "tls_noise"),
    # Nhiễu TLS lẫn một chữ ký khác KHÔNG thuộc tls_noise (R24: mọi chữ ký phải là kích hoạt): đi template / NEEDS_EVIDENCE.
    # R42: chữ ký bất thường giao thức / DNS TLD nằm TRONG cụm thuộc family suricata_mixed (trước đó ngoài family, mã NO_TEMPLATE).
    (("SURICATA TLS invalid record/traffic", "SURICATA SMTP invalid reply"), "suricata_mixed"),
    (("ET INFO Observed DNS Query to .cloud TLD", "SURICATA TLS invalid record/traffic"), "suricata_mixed"),
    (("SURICATA SMTP invalid reply",), "suricata_mixed"),
    ((), None),
])
def test_only_nmap_clusters_with_explained_signatures_join_web_scan(policies, signatures, family) -> None:
    chosen = select_family(_suricata(*signatures), policies)
    assert (chosen["family"] if chosen else None) == family


def test_companion_signatures_are_exact_literals_so_the_scope_cannot_grow(policies) -> None:
    """Chữ ký đi kèm là chuỗi chính xác neo ^...$, không metacharacter; đúng 7 mục có căn cứ; 2 chữ ký HTTP đã cắt không quay lại."""
    companions = policies["web_scan"]["selectors"]["suricata_companion_signatures"]
    inners = {c[1:-1] for c in companions}
    assert all(c.startswith("^") and c.endswith("$") for c in companions)
    assert inners == COMPANIONS and len(companions) == len(COMPANIONS) and not (inners & CUT_COMPANIONS)
    assert not any(ch in inner for inner in inners for ch in ".*+?()[]{}|\\"), "có metacharacter: phạm vi có thể nở ra"


@pytest.mark.parametrize("unseen", ["SURICATA STREAM reassembly overlap", "SURICATA TLS invalid record/traffic v2",
                                    "SURICATA SMTP invalid reply 2", "ET MALWARE Win32/Trojan CnC Checkin"])
def test_an_unseen_signature_never_widens_the_family(policies, unseen) -> None:
    """Chữ ký phát sinh mới ở validation / production: cụm rơi xuống template / NEEDS_EVIDENCE. Hành vi mong muốn, không phải lỗi cần nới."""
    assert select_family(_suricata(NMAP, unseen), policies) is None


def test_a_cluster_with_nmap_and_dns_goes_to_the_dns_template_not_to_the_family(policies) -> None:
    """Chồng chéo family / template: Nmap lẫn DNS không thuộc web_scan (R24) nên rơi xuống template, và template DNS nhận nó."""
    from src.agents.triage.templates import select_template

    dns = json.loads((ROOT / "templates" / "drafts" / "dns-suricata.json").read_text(encoding="utf-8"))
    cluster = _suricata(NMAP, "ET INFO Observed DNS Query to .cloud TLD")
    assert select_family(cluster, policies) is None
    assert select_template(cluster, {"dns-suricata": dns})["template_id"] == "dns-suricata"
    backward = dict(reversed(list(policies.items())))
    assert select_family(_suricata(NMAP), backward)["family"] == select_family(_suricata(NMAP), policies)["family"] == "web_scan"


def test_rule_86601_has_its_own_rows_and_is_never_asked_for_a_scanner_signature(policies) -> None:
    """q1 trên cụm 86601 là tautology (alert chữ ký Nmap trùng 100% alert UA Nmap), nên 86601 không có slot đó và có dòng riêng. Từ v3 hỏi thêm q5
    (nguồn chạm nhiều host) và có hai dòng TP LOW: hoạt động quét khác từ cùng nguồn (v2) HOẶC nguồn chạm >= 3 host (v3)."""
    policy = policies["web_scan"]
    assert applicable_slots(policy, "86601") == ["scan_activity_same_source", "source_host_breadth"]
    q1 = next(q for q in policy["questions"] if q["id"] == "q1")
    assert "86601" not in q1["applies_to_rule_ids"]
    rows = [r for r in policy["entailment"] if r.get("when", {}).get("rule_id") == "86601"]
    assert len(rows) == 2 and {(r["verdict"], r["priority"], r.get("close_suggestion", False)) for r in rows} == {("TP", "LOW", False)}
    assert evaluate(policy, "86601", {"scan_activity_same_source": "FOUND", "source_host_breadth": "NARROW"}).priority == "LOW"
    assert evaluate(policy, "86601", {"scan_activity_same_source": "NONE", "source_host_breadth": "BROAD"}).priority == "LOW"
    for activity, breadth in itertools.product(("NONE", UNRESOLVED), ("NARROW", UNRESOLVED)):  # không có gì độc lập: không khẳng định, không đóng
        d = evaluate(policy, "86601", {"scan_activity_same_source": activity, "source_host_breadth": breadth})
        assert (d.label, d.close_suggestion_allowed) == ("NEEDS_EVIDENCE", False)


# --- Test case -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("family", FAMILIES)
def test_every_v2_case_declares_its_origin(policies, family) -> None:
    """Ca lấy từ cụm dev thật ghi cụm; ca tổng hợp có tiền tố synthetic_ (dev không có cụm benign cho phần lớn rule); ca v1 ghi v1."""
    for path, case in _cases(policies[family]):
        source = case.get("source")
        if source is None:  # ca v1 chuyển sang bộ v2 mang source = v1; ca cũ hơn không có trường này
            continue
        assert source in ("dev", "synthetic", "v1"), path.name
        if source != "v1":
            assert (source == "synthetic") == path.stem.startswith("synthetic_"), path.name
        assert bool(case.get("dev_clusters")) == (source == "dev"), path.name
        assert all(c.startswith(("cl-russellmitchell-", "cl-shaw-")) for c in case.get("dev_clusters", [])), (
            f"{path.name}: chỉ dùng cụm dev, không dùng validation / test")


def test_every_rule_has_at_least_one_tp_case_taken_from_real_dev_clusters(policies) -> None:
    seen: set[str] = set()
    for family in FAMILIES:
        for _, case in _cases(policies[family]):
            if case["expect"]["label"] == "TP" and case.get("source") == "dev":
                seen.add(case["rule_id"])
    assert seen >= (WEB_RULES | {"86601"} | PRIV_RULES) - {"31101", "5501", "5402"}  # 3 rule này có từ v1


# --- Bất biến an toàn: kiểm vét cạn mọi tổ hợp slot ------------------------------------------------------


def _combos(policy: dict[str, Any], rule: str):
    names = applicable_slots(policy, rule)
    spaces = [[*policy["fact_slots"][n]["values"], UNRESOLVED] for n in names]
    for values in itertools.product(*spaces):
        yield dict(zip(names, values, strict=True))


def _row_slots(policy: dict[str, Any], rule: str) -> set[str]:
    """Slot mà một dòng BTP của rule này nêu trong `when` (chỉ những slot đó phải có giá trị thật để đóng)."""
    out: set[str] = set()
    for row in policy["entailment"]:
        cond = row.get("when", {})
        rules = cond.get("rule_id")
        if row.get("verdict") == "BTP" and (rules is None or rule in (rules if isinstance(rules, list) else [rules])):
            out |= set(cond) - {"rule_id"}
    return out


@pytest.mark.parametrize("family", FAMILIES)
def test_only_dev_supported_rules_can_ever_suggest_closing(policies, family) -> None:
    for rule in sorted(policy_rules(policies[family])):
        for slots in _combos(policies[family], rule):
            d = evaluate(policies[family], rule, slots)
            if d.close_suggestion_allowed:
                assert rule in CLOSABLE[family], (rule, slots)
                # slot mà dòng đóng nêu trong `when` phải có giá trị thật (actor_class chỉ để người đọc, không nằm trong `when`)
                assert d.label == "BTP" and all(slots[k] != UNRESOLVED for k in _row_slots(policies[family], rule)), (rule, slots)


def test_an_attack_indicator_never_leads_to_a_benign_label(policies) -> None:
    for rule in sorted(policy_rules(policies["web_scan"])):
        for slots in _combos(policies["web_scan"], rule):
            if slots["scan_activity_same_source"] == "FOUND":  # TP hoặc chuyển cho người, không bao giờ BTP / FP
                assert evaluate(policies["web_scan"], rule, slots).label in ("TP", "NEEDS_EVIDENCE"), (rule, slots)
    for rule in sorted(PRIV_RULES):
        for slots in _combos(policies["privilege_escalation"], rule):
            d = evaluate(policies["privilege_escalation"], rule, slots)
            if slots["host_recently_attacked"] == "FOUND":
                assert (d.label, d.priority) == ("TP", "CRITICAL"), (rule, slots)


def test_privilege_escalation_has_no_closing_row_at_all(policies) -> None:
    """D4b giữ nguyên ở v3: q4 chỉ để analyst đọc. Thêm lại dòng đóng 5501 phải kèm template phủ cả cụm và coi thiếu metadata là UNRESOLVED,
    và sửa test này có chủ ý (kèm test xuyên log -> slot -> verdict cho chuỗi dò SSH giữa hai phiên của cùng cụm)."""
    policy = policies["privilege_escalation"]
    assert not any(r.get("verdict") == "BTP" or r.get("close_suggestion") for r in policy["entailment"])
    assert "auth_failures_before_session" not in policy["decisive_slots"]
    used = {k for r in policy["entailment"] for k in r.get("when", {})}
    assert "auth_failures_before_session" not in used  # q4 là thông tin, không quyết định verdict nào


def test_a_broad_or_unknown_source_never_lets_web_scan_close(policies) -> None:
    """v3: dòng đóng của 31101 đòi source_host_breadth NARROW. BROAD (quét ngang nhiều máy) và UNRESOLVED (không biết) đều không được đóng,
    kể cả khi q1 / q2 / q4 trông sạch. Slot BROAD chỉ nâng TP, không bao giờ đóng."""
    policy = policies["web_scan"]
    for slots in _combos(policy, "31101"):
        if slots["source_host_breadth"] != "NARROW":
            assert not evaluate(policy, "31101", slots).close_suggestion_allowed, slots


def test_a_broad_source_with_a_tool_signature_is_tp_and_without_one_is_not_enough(policies) -> None:
    """Dev: cl-russellmitchell-1330 / 1349 / 1350 (Nmap, q2 NONE, 6 host) ra TP LOW; WPScan BROAD ra HIGH. BROAD một mình (không dấu vết công cụ)
    không đủ cho 31104 / 30305 / 30306 (dev chỉ có 1-3 cụm tấn công mỗi rule)."""
    policy = policies["web_scan"]
    base = {"scan_activity_same_source": "NONE", "scan_breadth": "NARROW", "source_host_breadth": "BROAD"}
    nmap = evaluate(policy, "31101", {**base, "scanner_signature": "NMAP"})
    assert (nmap.label, nmap.priority, nmap.close_suggestion_allowed) == ("TP", "LOW", False)
    wps = evaluate(policy, "31151", {**base, "scanner_signature": "WPSCAN"})
    assert (wps.label, wps.priority) == ("TP", "HIGH")
    assert evaluate(policy, "31104", {**base, "scanner_signature": "NONE"}).label == "NEEDS_EVIDENCE"
    assert evaluate(policy, "30305", {"scan_activity_same_source": "NONE", "source_host_breadth": "BROAD"}).label == "NEEDS_EVIDENCE"


# --- Pipeline thật trên dev (chỉ khi máy có data/normalized) ---------------------------------------------

NORMALIZED = ROOT / "data" / "normalized"
HAS_DEV_DATA = (NORMALIZED / "shaw.jsonl.gz").exists() and (NORMALIZED / "russellmitchell.jsonl.gz").exists()


@pytest.mark.skipif(not HAS_DEV_DATA, reason="cần data/normalized của dev (python -m src.ingest.load_ait --split dev --no-opensearch)")
def test_real_pipeline_on_dev_has_no_miss_no_false_alarm_and_never_downgrades_critical(policies) -> None:
    """Số liệu đo trên 89 cụm dev (config D). v3 (26/11): 39 tấn công → 39 TP, 0 NEEDS_EVIDENCE, 0 BTP / FP; 50 benign → 32 BTP
    (chỉ 31101) + 18 NEEDS_EVIDENCE, 0 TP; NEEDS_EVIDENCE trong family 18 / 89 (20,2%; v2: 23 / 89 = 26%). Verifier pass cả 89;
    9 / 9 CRITICAL giữ CRITICAL. v2 (23/11): 34 TP + 5 NEEDS_EVIDENCE; 32 BTP + 18 NEEDS_EVIDENCE.
    Thiết kế sau khi nhìn chính dữ liệu dev: 0 FN / 0 báo động thừa ở đây KHÔNG phải bằng chứng tổng quát hoá (đo validation ở 4.3)."""
    from src.agents.triage.environment import default_environment
    from src.agents.triage.pipeline import run_clusters

    labels = {r["cluster_id"]: r for r in csv.DictReader((ROOT / "labels" / "dev" / "l1.csv").open(encoding="utf-8"))}
    clusters = [json.loads(line) for line in (ROOT / "clusters" / "dev.jsonl").read_text(encoding="utf-8").splitlines()]
    # Chỉ hai family có bảng entailment nhiều dòng; tls_noise đo riêng ở test dưới (3.715 cụm, số liệu khác hẳn).
    two = {f: policies[f] for f in ("web_scan", "privilege_escalation")}
    picked = [c for c in clusters if select_family(c, two)]
    assert len(picked) == 89
    try:
        env = default_environment()
        run_clusters([picked[0]["cluster_id"]], env, config="D")
    except (RuntimeError, ValueError, KeyError) as exc:  # khoá giả danh khác lúc nạp dữ liệu, thiếu .env...
        pytest.skip(f"môi trường dev không dùng được với clusters/dev.jsonl: {exc}")
    outcome: collections.Counter[tuple[str, str]] = collections.Counter()
    critical = 0
    for c in picked:
        v = run_clusters([c["cluster_id"]], env, config="D").verdicts[0]
        truth = labels[c["cluster_id"]]["primary_label"]
        outcome[(truth, v["label"])] += 1
        assert v["verifier"] == "pass", (c["cluster_id"], v["verifier"], v["label"])
        steps = labels[c["cluster_id"]]["attack_steps"] or ""
        if truth == "MALICIOUS" and ("attacker_change_user" in steps or "escalated_sudo_command" in steps):
            assert (v["label"], v["priority"]) == ("TP", "CRITICAL"), c["cluster_id"]
            critical += 1
    # web_scan v4 (4.4c, 30/11): 32 -> 31 BTP. cl-shaw-2479 bị q8 chặn (cùng nguồn SSH vào được ngay sau cụm; IP user = IP kẻ tấn công quét).
    assert dict(outcome) == {("MALICIOUS", "TP"): 39, ("BENIGN", "BTP"): 31, ("BENIGN", "NEEDS_EVIDENCE"): 19}, dict(outcome)
    assert critical == 9
    assert re.fullmatch(r"run-.*", v["run_id"])  # run hợp lệ


@pytest.mark.skipif(not HAS_DEV_DATA, reason="cần data/normalized của dev (python -m src.ingest.load_ait --split dev --no-opensearch)")
def test_real_pipeline_on_dev_tls_noise_closes_only_sources_with_nothing_else(policies) -> None:
    """Family tls_noise v3 (2b, 27/11) trên pipeline thật, 3.715 cụm TLS-only của dev: 47 BTP có gợi ý đóng + 3.668
    NEEDS_EVIDENCE, 0 TP, Verifier pass toàn bộ.

    47 là con số RẤT NHỎ và đó là kết quả đúng: sau hai vòng review, mọi alert không phải hai chữ ký TLS đều tính là đáng
    ngờ, kể cả cập nhật gói APT và truy vấn DNS (User-Agent giả được; DNS có thể là kênh rút dữ liệu). Trên dev gần như mọi
    IP đều có một trong hai thứ đó trong ±6 giờ. Muốn mở lại khối này cần tool tra allowlist miền / mirror, chưa có. Xem
    mục "VÌ SAO CHỈ CÒN 47 CỤM" ở đầu policies/tls_noise.yaml.

    GIỚI HẠN: cả 3.715 cụm TLS-only của dev đều BENIGN, nên "0 cụm tấn công bị đóng" ở đây là HIỂN NHIÊN, không phải bằng
    chứng an toàn. Phần an toàn do các ca tổng hợp trong tests/tls_noise/ khoá (BROAD, UNRESOLVED không bao giờ đóng)."""
    import collections

    from src.agents.triage.environment import default_environment
    from src.agents.triage.pipeline import run_clusters

    labels = {r["cluster_id"]: r["primary_label"]
              for r in csv.DictReader((ROOT / "labels" / "dev" / "l1.csv").open(encoding="utf-8"))}
    clusters = [json.loads(line) for line in (ROOT / "clusters" / "dev.jsonl").read_text(encoding="utf-8").splitlines()]
    only = {"tls_noise": policies["tls_noise"]}
    picked = [c for c in clusters if select_family(c, only)]
    assert len(picked) == 3715
    assert {labels[c["cluster_id"]] for c in picked} == {"BENIGN"}  # dev không có ca âm: xem GIỚI HẠN ở docstring
    try:
        env = default_environment()
        run_clusters([picked[0]["cluster_id"]], env, config="D")
    except (RuntimeError, ValueError, KeyError) as exc:
        pytest.skip(f"môi trường dev không dùng được với clusters/dev.jsonl: {exc}")
    outcome: collections.Counter[str] = collections.Counter()
    for c in picked:
        v = run_clusters([c["cluster_id"]], env, config="D").verdicts[0]
        outcome[v["label"]] += 1
        assert v["verifier"] == "pass", (c["cluster_id"], v["verifier"])
        # Đóng được thì phải đúng hai điều kiện sạch, và không bao giờ đóng cụm tấn công.
        if v["close_suggestion_allowed"]:
            assert v["label"] == "BTP" and labels[c["cluster_id"]] == "BENIGN", c["cluster_id"]
            slots = {k: f["value"] for k, f in v["fact_slots"].items()}
            assert slots["related_ip_activity"] == slots["cluster_unexplained_alerts"] == "NONE", c["cluster_id"]
            assert slots["cluster_signatures"] == "TLS_INVALID_ONLY", c["cluster_id"]  # v4 (4.4d): q4 đọc lại từng alert
            assert slots["source_host_breadth"] != "BROAD", c["cluster_id"]  # 28/11: không đếm cảm biến, BROAD chặn đóng
    # R30 (28/11): allowlist mirror Canonical cho alert APT nâng 47 -> 425 cụm đóng; không cụm MALICIOUS nào (kiểm ở trên).
    # 29/11 (Codex review vòng 2): bỏ *.launchpad.net (PPA là kho người dùng tự đăng gói), chỉ duyệt PPA OISF theo đường dẫn:
    # 425 -> 397. 28 cụm mất là cụm dựa vào PPA cá nhân /ondrej/php chưa duyệt.
    assert dict(outcome) == {"BTP": 397, "NEEDS_EVIDENCE": 3318}, dict(outcome)


@pytest.mark.skipif(not HAS_DEV_DATA, reason="cần data/normalized của dev (python -m src.ingest.load_ait --split dev --no-opensearch)")
def test_v3_fixtures_declare_the_slot_values_the_real_pipeline_gives_for_each_dev_cluster(policies) -> None:
    """Codex review 26/11: fixture dev khai báo slot viết tay nên có thể lệch cụm được viện dẫn (verdict vẫn đúng vì dòng không xét slot đó).
    Kiểm hai slot mới của v3 trên TỪNG cụm dev của mọi fixture: giá trị khai báo phải bằng giá trị pipeline thật cho cụm đó."""
    from src.agents.triage.environment import default_environment
    from src.agents.triage.pipeline import run_clusters

    # v4 (4.4a, 30/11): thêm bốn slot của privilege_escalation v4.
    new_slots = ("source_host_breadth", "auth_failures_before_session", "transition_from_service_account", "privileged_command",
                 "probe_paths", "request_explained", "web_followup",
                 "session_origin_scanned", "host_changes_after")
    try:
        env = default_environment()
        run_clusters(["cl-shaw-2339"], env, config="D")
    except (RuntimeError, ValueError, KeyError) as exc:
        pytest.skip(f"môi trường dev không dùng được với clusters/dev.jsonl: {exc}")
    checked = 0
    for family in FAMILIES:
        for path, case in _cases(policies[family]):
            if case.get("source") != "dev":
                continue
            for cid in case["dev_clusters"]:
                v = run_clusters([cid], env, config="D").verdicts[0]
                for slot in new_slots:
                    if slot in case["fact_slots"]:
                        actual = v["fact_slots"][slot]["value"]
                        assert case["fact_slots"][slot] == actual, (path.name, cid, slot, case["fact_slots"][slot], actual)
                        checked += 1
    assert checked >= 30  # có ca dev thật cho slot mới (đo 26/11: 34 cặp fixture-cụm)


def _run_family_on_dev(policies, family: str) -> tuple[list[tuple[dict[str, Any], dict[str, Any]]], dict[str, str]]:
    """Pipeline thật (config D) trên mọi cụm dev của một family; skip nếu môi trường dev không dùng được."""
    from src.agents.triage.environment import default_environment
    from src.agents.triage.pipeline import run_clusters

    labels = {r["cluster_id"]: r["primary_label"]
              for r in csv.DictReader((ROOT / "labels" / "dev" / "l1.csv").open(encoding="utf-8"))}
    clusters = [json.loads(line) for line in (ROOT / "clusters" / "dev.jsonl").read_text(encoding="utf-8").splitlines()]
    picked = [c for c in clusters if (p := select_family(c, policies)) and p["family"] == family]
    try:
        env = default_environment()
        run_clusters([picked[0]["cluster_id"]], env, config="D")
    except (RuntimeError, ValueError, KeyError) as exc:
        pytest.skip(f"môi trường dev không dùng được với clusters/dev.jsonl: {exc}")
    return [(c, run_clusters([c["cluster_id"]], env, config="D").verdicts[0]) for c in picked], labels


@pytest.mark.skipif(not HAS_DEV_DATA, reason="cần data/normalized của dev (python -m src.ingest.load_ait --split dev --no-opensearch)")
def test_tls_v4_fixtures_declare_the_slot_values_the_real_pipeline_gives(policies) -> None:
    """4.4d (Codex vòng 2): fixture dev của tls_noise khai báo q4 / q7 đúng bằng giá trị pipeline thật cho TỪNG cụm được viện dẫn."""
    from src.agents.triage.environment import default_environment
    from src.agents.triage.pipeline import run_clusters

    try:
        env = default_environment()
        run_clusters(["cl-shaw-2339"], env, config="D")
    except (RuntimeError, ValueError, KeyError) as exc:
        pytest.skip(f"môi trường dev không dùng được với clusters/dev.jsonl: {exc}")
    checked = 0
    for path in sorted((ROOT / "tests" / "tls_noise").glob("*.json")):
        case = json.loads(path.read_text(encoding="utf-8"))
        if case.get("source") != "dev":
            continue
        for cid in case["dev_clusters"]:
            slots = run_clusters([cid], env, config="D").verdicts[0]["fact_slots"]
            for slot in ("cluster_signatures", "pair_seen_before"):
                assert case["fact_slots"][slot] == slots[slot]["value"], (path.name, cid, slot)
                checked += 1
    assert checked >= 20


@pytest.mark.skipif(not HAS_DEV_DATA, reason="cần data/normalized của dev (python -m src.ingest.load_ait --split dev --no-opensearch)")
def test_real_pipeline_on_dev_infra_noise_closes_only_verified_mirror_clusters(policies) -> None:
    """Family infra_noise v1 (29/11): 85 cụm 86601 chỉ gồm APT (+ TLS invalid), cả 85 BENIGN -> 14 BTP có gợi ý đóng, 71 NE.
    16 cụm có alert APT tới PPA chưa duyệt (/ondrej/php) trong chính cụm, nên q4 FOUND (Codex review vòng 2).

    GIỚI HẠN như tls_noise: dev không có ca âm, nên an toàn do ca tổng hợp tests/infra_noise/ khoá (q4 mirror giả, UNRESOLVED)."""
    results, labels = _run_family_on_dev(policies, "infra_noise")
    assert len(results) == 85 and {labels[c["cluster_id"]] for c, _ in results} == {"BENIGN"}
    outcome: collections.Counter[str] = collections.Counter()
    for c, v in results:
        outcome[v["label"]] += 1
        assert v["verifier"] == "pass", c["cluster_id"]
        if v["close_suggestion_allowed"]:
            slots = {k: f["value"] for k, f in v["fact_slots"].items()}
            assert slots["related_ip_activity"] == slots["cluster_unexplained_alerts"] == slots["cluster_unverified_noise"] == "NONE"
    assert dict(outcome) == {"BTP": 14, "NEEDS_EVIDENCE": 71}, dict(outcome)


@pytest.mark.skipif(not HAS_DEV_DATA, reason="cần data/normalized của dev (python -m src.ingest.load_ait --split dev --no-opensearch)")
def test_real_pipeline_on_dev_recon_scan_is_tp_only(policies) -> None:
    """Family recon_scan v1 (29/11): 11 cụm 5706, cả 11 MALICIOUS -> 9 TP LOW, 2 NE, không đóng cụm nào. Đúng 9 / 11 như khi 5706 đi
    template generic: family làm lý do TP tường minh, không đổi kết quả."""
    results, labels = _run_family_on_dev(policies, "recon_scan")
    assert len(results) == 11 and {labels[c["cluster_id"]] for c, _ in results} == {"MALICIOUS"}
    outcome = collections.Counter((v["label"], v.get("priority")) for _, v in results)
    assert all(not v["close_suggestion_allowed"] and v["verifier"] == "pass" for _, v in results)
    assert dict(outcome) == {("TP", "LOW"): 9, ("NEEDS_EVIDENCE", None): 2}, dict(outcome)
