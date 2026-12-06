"""Test A1.5: docs/families.yaml đúng hợp đồng A1.1, khớp bảng chấm rule (A1.4) và dữ liệu dev (B1.4, B1.6)."""

from __future__ import annotations

import copy
import csv
import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from src.analysis.family_coverage import (
    attacker_guard,
    coverage,
    load_draft,
    match_family,
    match_suppression,
    validate_draft,
)

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def draft() -> dict[str, Any]:
    return load_draft(ROOT / "docs" / "families.yaml")


@pytest.fixture(scope="module")
def dev() -> tuple[list[dict[str, Any]], dict[str, dict[str, str]]]:
    with (ROOT / "clusters" / "dev.jsonl").open(encoding="utf-8") as f:
        clusters = [json.loads(line) for line in f if line.strip()]
    with (ROOT / "labels" / "dev" / "l1.csv").open(encoding="utf-8", newline="") as f:
        l1 = {r["cluster_id"]: r for r in csv.DictReader(f)}
    return clusters, l1


def _cluster(cid: str, rule: str, sigs: list[str] | None = None, scenario: str = "shaw") -> dict[str, Any]:
    return {"cluster_id": cid, "scenario": scenario, "split": "dev", "key": {"rule_id": rule, "host": "HOST_1", "src_ip": "NET_1"},
            "alert_count": 1, "doc_ids": [f"d-{cid}"], "suricata_signatures": sigs or []}  # fmt: skip


# --- Hợp đồng -------------------------------------------------------------------------


def test_draft_is_valid(draft) -> None:
    assert validate_draft(draft) == []


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        pytest.param(lambda d: d["families"]["web_scan"]["selectors"].update(rule_ids=["abc"]), "selectors", id="bad-rule-id"),
        pytest.param(lambda d: d["families"]["web_scan"]["selectors"].update(suricata_signatures=["(unclosed"]), "regex", id="bad-regex"),
        pytest.param(lambda d: d["families"]["web_scan"]["selectors"]["rule_ids"].append("5402"), "đã thuộc family", id="rule-in-two-families"),
        pytest.param(lambda d: d["families"]["web_scan"]["questions"][0].update(tool="shell"), "q1", id="unknown-tool"),
        pytest.param(lambda d: d["families"]["web_scan"]["questions"][1]["params"].update(ip="$alert.user_agent"), "q2", id="untrusted-placeholder"),
        pytest.param(lambda d: d["families"]["web_scan"]["questions"][0].update(slot="nope"), "không có trong slots", id="unknown-slot"),
        pytest.param(lambda d: d["families"]["web_scan"]["questions"].pop(2), "không có câu hỏi nào", id="slot-without-question"),
        pytest.param(lambda d: d["families"]["web_scan"]["slots"]["scan_breadth"].update(absence_values=["MISSING"]), "absence_values", id="absence-not-in-values"),
        pytest.param(lambda d: d["families"]["web_scan"]["slots"]["scan_breadth"].update(values=["UNRESOLVED", "X"]), "scan_breadth", id="unresolved-declared"),
        pytest.param(lambda d: d["families"]["web_scan"]["questions"][1]["value_map"].update(FOUND="MISSING"), "value_map", id="value-map-outside-values"),
        pytest.param(lambda d: d["families"]["web_scan"]["questions"][3].update(applies_to_rule_ids=["5402"]), "applies_to_rule_ids", id="question-rule-outside-selectors"),
        pytest.param(lambda d: d["families"]["web_scan"]["questions"].append({**copy.deepcopy(d["families"]["web_scan"]["questions"][0])}), "trùng", id="duplicate-question-id"),
        pytest.param(lambda d: d["suppression_candidates"][0]["rule_ids"].append("31101"), "đang thuộc family", id="suppression-overlaps-family"),
        pytest.param(lambda d: d["deferred_families"]["mail_auth"]["rule_ids"].append("5402"), "mail_auth hoãn", id="deferred-overlaps-family"),
    ],
)  # fmt: skip
def test_draft_rejected(draft, mutate, expected) -> None:
    mutate(draft)
    errors = validate_draft(draft)
    assert any(expected in e for e in errors), errors


# --- Khớp bảng chấm rule (A1.4) --------------------------------------------------------


def _scoring() -> list[dict[str, str]]:
    with (ROOT / "docs" / "rule_scoring.csv").open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def test_selectors_match_rule_scoring_selection(draft) -> None:
    """Rule được chọn ở A1.4 phải đúng là rule trong selector của family; đổi một bên thì phải đổi bên kia."""
    for name, fam in draft["families"].items():
        chosen = {
            r["rule_id"]
            for r in _scoring()
            if r["selected"] == "yes" and r["family"] == name and r["rule_id"] != "86601"
        }
        assert chosen == set(fam["selectors"]["rule_ids"]), name
    suri = [r for r in _scoring() if r["selected"] == "yes" and r["rule_id"] == "86601"]
    rxs = draft["families"]["web_scan"]["selectors"]["suricata_signatures"]
    assert suri and all(
        match_family(_cluster("x", "86601", [r["signature"]]), draft["families"]["web_scan"]) for r in suri
    ), rxs


# --- Số liệu dev -----------------------------------------------------------------------


def test_every_selected_rule_has_3_to_5_questions(draft) -> None:
    """Plan A1.5: mỗi rule ứng viên có 3-5 câu analyst hỏi."""
    for name, fam in draft["families"].items():
        rules = set(fam["selectors"]["rule_ids"]) | (
            {"86601"} if fam["selectors"].get("suricata_signatures") else set()
        )
        for rid in rules:
            n = sum(1 for q in fam["questions"] if rid in (q.get("applies_to_rule_ids") or rules))
            assert 3 <= n <= 5, (name, rid, n)


def test_every_family_rule_has_attack_and_data_in_dev(draft, dev) -> None:
    """A1.8 cần ít nhất 1 ca tấn công từ dev cho mỗi rule trong family."""
    clusters, l1 = dev
    for name, fam in draft["families"].items():
        for rid in fam["selectors"]["rule_ids"]:
            hit = [c for c in clusters if c["key"]["rule_id"] == rid]
            assert any(l1[c["cluster_id"]]["primary_label"] == "MALICIOUS" for c in hit), (name, rid)
        sig = [
            c
            for c in clusters
            if match_family(c, {"selectors": {"suricata_signatures": fam["selectors"].get("suricata_signatures", [])}})
        ]
        assert sig or not fam["selectors"].get("suricata_signatures")


def test_proposed_suppression_meets_d18_dev_conditions(draft, dev) -> None:
    """D1.8 điều kiện (1) và (2, phần dev): >= 99% benign và 0 cụm tấn công. Phần validation do Dương kiểm."""
    clusters, l1 = dev
    for cand in draft["suppression_candidates"]:
        hit = [c for c in clusters if match_suppression(c, cand)]
        assert hit, f"{cand['id']} không khớp cụm nào"
        mal = sum(l1[c["cluster_id"]]["primary_label"] == "MALICIOUS" for c in hit)
        assert mal == 0, f"{cand['id']}: {mal} cụm tấn công"
        assert 100 * (len(hit) - mal) / len(hit) >= 99


def test_tls_invalid_must_use_all_signatures_not_any(draft, dev) -> None:
    """Ca 4: điều kiện 'có chứa TLS invalid' nhầm cụm nmap; điều kiện 'mọi chữ ký' thì không."""
    clusters, l1 = dev
    cand = next(c for c in draft["suppression_candidates"] if c["id"] == "tls_invalid_only")
    contains = [
        c
        for c in clusters
        if c["key"]["rule_id"] == "86601"
        and any(s.startswith("SURICATA TLS invalid") for s in c["suricata_signatures"])
    ]
    assert sum(l1[c["cluster_id"]]["primary_label"] == "MALICIOUS" for c in contains) == 5
    assert not any(l1[c["cluster_id"]]["primary_label"] == "MALICIOUS" for c in contains if match_suppression(c, cand))


def test_dev_coverage_numbers(draft, dev) -> None:
    """Số cụm của B1.6b: đổi L1 hoặc cụm thì cập nhật docs/families.md cùng lúc."""
    clusters, l1 = dev
    base = coverage(draft, clusters, l1)
    assert base["overlaps"] == []
    assert (base["clusters"], base["malicious"], base["benign"]) == (5039, 56, 4983)
    assert base["covered_malicious_by_family"] == 39
    assert base["family_only_benign"] == 50
    # D1.8 (#149): chỉ ClamAV và SELinux được duyệt, nên độ phủ thật là 18,4%, dưới ngưỡng 60% của B1.6b (phải báo nhóm).
    assert base["covered_benign"] == 918 and base["covered_benign_pct"] == 18.4
    assert base["groups"]["unassigned"].get("malicious", 0) == 0, (
        "mọi cụm tấn công phải thuộc family hoặc ngoài family có lý do"
    )
    undecided = coverage(draft, clusters, l1, include_undecided=True)
    assert undecided["covered_benign"] == 918 + 92
    # Kịch bản giả định "toàn bộ đề xuất A1.5" (gồm TLS, APT chưa được duyệt): 94,3%. Chỉ để đối chiếu, không phải hiện trạng.
    everything = {
        **draft,
        "suppression_candidates": [
            {**c, "status": "proposed"} if c["status"] in ("rejected", "pending") else c
            for c in draft["suppression_candidates"]
        ],
    }
    assert coverage(everything, clusters, l1)["covered_benign"] == 4699


# --- Hàm khớp và rào chắn ---------------------------------------------------------------


def test_nmap_signature_selects_only_nmap_clusters(draft) -> None:
    fam = draft["families"]["web_scan"]
    nmap = _cluster("a", "86601", ["ET SCAN Possible Nmap User-Agent Observed"])
    mixed = _cluster(
        "b", "86601", ["SURICATA TLS invalid handshake message", "ET SCAN Possible Nmap User-Agent Observed"]
    )
    other = _cluster("c", "86601", ["ET SCAN Behavioral Unusual Port 445 traffic Potential Scan or Infection"])
    assert match_family(nmap, fam) and match_family(mixed, fam) and not match_family(other, fam)
    assert not match_family(_cluster("d", "31509"), fam)  # CMS login thuộc nhóm 'attack' nhưng không phải quét


def test_suppression_requires_every_signature(draft) -> None:
    tls = next(c for c in draft["suppression_candidates"] if c["id"] == "tls_invalid_only")
    ok = "SURICATA TLS invalid handshake message"
    assert match_suppression(_cluster("a", "86601", [ok]), tls)
    assert not match_suppression(_cluster("b", "86601", [ok, "ET SCAN Possible Nmap User-Agent Observed"]), tls)
    assert not match_suppression(_cluster("c", "86601", []), tls)  # không có chữ ký thì không suppress
    assert not match_suppression(_cluster("d", "31101", [ok]), tls)


def test_family_wins_over_suppression_without_double_counting(draft) -> None:
    clusters = [_cluster("cl-shaw-1", "31101")]
    d = copy.deepcopy(draft)
    d["suppression_candidates"].append({"id": "x", "rule_ids": ["31101"], "status": "proposed", "why": "test"})
    cov = coverage(d, clusters, {"cl-shaw-1": {"primary_label": "BENIGN"}})
    assert cov["groups"]["family:web_scan"]["clusters"] == 1 and cov["covered_benign"] == 1
    assert "suppression:x" not in cov["groups"]


def test_overlap_between_two_families_is_reported(draft) -> None:
    """Hai family cùng chọn một cụm là lỗi thiết kế: báo ra để người duyệt thấy, không đếm hai lần."""
    d = copy.deepcopy(draft)
    d["families"]["privilege_escalation"]["selectors"]["rule_ids"].append("31101")
    cov = coverage(d, [_cluster("cl-shaw-1", "31101")], {"cl-shaw-1": {"primary_label": "BENIGN"}})
    assert any("thuộc nhiều family" in o for o in cov["overlaps"])
    assert cov["covered_benign"] == 1


def test_overlap_between_two_suppressions_is_reported(draft) -> None:
    d = copy.deepcopy(draft)
    d["suppression_candidates"].append({"id": "dup", "rule_ids": ["52507"], "status": "proposed", "why": "test"})
    cov = coverage(d, [_cluster("cl-shaw-1", "52507")], {"cl-shaw-1": {"primary_label": "BENIGN"}})
    assert any("khớp nhiều suppression" in o for o in cov["overlaps"])


def test_blocked_clusters_are_not_suppressed(draft) -> None:
    clusters = [_cluster("cl-shaw-1", "52507"), _cluster("cl-shaw-2", "52507")]
    l1 = {c["cluster_id"]: {"primary_label": "BENIGN"} for c in clusters}
    assert coverage(draft, clusters, l1)["covered_benign"] == 2
    assert coverage(draft, clusters, l1, blocked={"cl-shaw-2"})["covered_benign"] == 1


def test_attacker_guard_uses_src_and_dst_in_same_scenario(draft, tmp_path) -> None:
    """Cụm chạm IP của kẻ tấn công (src của cụm web_scan tấn công) bị chặn; IP trùng ở kịch bản khác thì không."""
    web = _cluster("cl-shaw-1", "31101") | {
        "key": {"rule_id": "31101", "host": "H", "src_ip": "NET_ATT"},
        "doc_ids": ["w1"],
    }
    tls = _cluster("cl-shaw-2", "86601", ["SURICATA TLS invalid handshake message"]) | {"doc_ids": ["t1"]}
    quiet = _cluster("cl-shaw-3", "52507") | {"doc_ids": ["q1"]}
    other_scenario = _cluster(
        "cl-fox-4", "86601", ["SURICATA TLS invalid handshake message"], scenario="russellmitchell"
    ) | {"doc_ids": ["r1"]}
    l1 = {
        c["cluster_id"]: {"primary_label": "MALICIOUS" if c is web else "BENIGN"}
        for c in (web, tls, quiet, other_scenario)
    }
    alerts = {"shaw": [("w1", "NET_ATT", None), ("t1", "NET_OK", "NET_ATT"), ("q1", "NET_Z", None)],
              "russellmitchell": [("r1", "NET_ATT", None)]}  # fmt: skip
    for scenario, rows in alerts.items():
        with gzip.open(tmp_path / f"{scenario}.jsonl.gz", "wt", encoding="utf-8") as f:
            for doc_id, src, dst in rows:
                f.write(json.dumps({"doc_id": doc_id, "src_ip": src, "dst_ip": dst}) + "\n")
    blocked = attacker_guard(tmp_path, [web, tls, quiet, other_scenario], l1, draft)
    assert blocked == {"cl-shaw-1", "cl-shaw-2"}


# --- Đồng bộ với tài liệu ---------------------------------------------------------------


def test_markdown_mentions_every_slot_candidate_and_family(draft) -> None:
    md = (ROOT / "docs" / "families.md").read_text(encoding="utf-8")
    for name, fam in draft["families"].items():
        assert f"`{name}`" in md, name
        for slot in fam["slots"]:
            assert f"`{slot}`" in md, f"{name}.{slot} chưa có trong families.md"
    for cand in draft["suppression_candidates"]:
        assert f"`{cand['id']}`" in md, cand["id"]
    for rid in draft["deferred_families"]["mail_auth"]["rule_ids"]:
        assert rid in md, rid
