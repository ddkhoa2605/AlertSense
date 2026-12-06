"""2b.1: xếp hạng family trên dev."""

from __future__ import annotations

from src.analysis.family_candidates import (
    ENTITY_MIN,
    GROUPS,
    conclusion,
    group_of,
    load_clusters,
    load_l1,
    rank,
    score,
    uncovered,
)
from src.analysis.family_coverage import load_draft


def test_score_is_clusters_times_benign_ratio_times_tool_factor() -> None:
    assert score(85, 85, 0.5) == 42.5
    assert score(11, 0, 0.5) == 0.0
    assert score(0, 0, 1.0) == 0.0


def test_every_uncovered_dev_cluster_belongs_to_exactly_one_group() -> None:
    rest = uncovered(load_draft(), load_clusters())
    assert all(group_of(c) is not None for c in rest)
    ids = [g["id"] for g in GROUPS]
    assert len(ids) == len(set(ids))
    rules = [r for g in GROUPS for r in g["rules"]]
    assert len(rules) == len(set(rules))


def test_ranking_matches_dev_counts_and_entity_rule() -> None:
    rows = {r["id"]: r for r in rank(uncovered(load_draft(), load_clusters()), load_l1())}
    assert rows["mail_auth_fail"]["clusters"] == 85 and rows["mail_auth_fail"]["malicious"] == 0
    assert rows["mail_auth_fail"]["eligible"] and rows["mail_auth_fail"]["score"] == 42.5
    assert rows["ssh_scan"]["malicious"] == 11 and rows["ssh_scan"]["benign"] == 0
    assert rows["dovecot_login_success"]["clusters"] == 92 and not rows["dovecot_login_success"]["eligible"]
    assert rows["suricata_mixed"]["clusters"] == 3846 and not rows["suricata_mixed"]["eligible"]
    assert rows["syslog_auth_failure"]["entity"] == 0 and not rows["syslog_auth_failure"]["eligible"]
    assert all(r["entity"] / 100 >= ENTITY_MIN for r in rows.values() if r["eligible"])


def test_suppressed_and_family_clusters_are_not_ranked() -> None:
    rest = uncovered(load_draft(), load_clusters())
    rules = {c["key"]["rule_id"] for c in rest}
    assert not rules & {"52507", "80730", "31101", "31151", "5501", "5402"}


def test_unapproved_suppression_candidates_are_not_treated_as_suppressed() -> None:
    """D1.8 (#149): chỉ ClamAV và SELinux được duyệt; TLS invalid và APT vẫn là cụm chưa phủ."""
    draft = load_draft()
    status = {s["id"]: s["status"] for s in draft["suppression_candidates"]}
    assert status["clamav_update"] == status["selinux_permission_check"] == "approved"
    assert status["tls_invalid_only"] == "rejected" and status["apt_user_agent"] == "pending"
    rest = uncovered(draft, load_clusters())
    assert {c["key"]["rule_id"] for c in rest} >= {"86601"}
    # TLS invalid thuần và APT phải còn NẰM TRONG tập chưa phủ (nếu bị coi là suppressed thì tập này mất 3.715 + 66 cụm)
    from src.analysis.family_coverage import match_suppression

    cands = {s["id"]: s for s in draft["suppression_candidates"]}
    in_rest = {id_: sum(1 for c in rest if match_suppression(c, cands[id_])) for id_ in ("tls_invalid_only", "apt_user_agent")}
    assert in_rest == {"tls_invalid_only": 3715, "apt_user_agent": 66}
    assert not any(match_suppression(c, cands["clamav_update"]) or match_suppression(c, cands["selinux_permission_check"]) for c in rest)


def test_conclusion_numbers_follow_the_table() -> None:
    rows = rank(uncovered(load_draft(), load_clusters()), load_l1())
    by_id = {r["id"]: r for r in rows}
    text = " ".join(conclusion(rows))
    both = by_id["mail_auth_fail"]["clusters"] + by_id["dovecot_login_success"]["clusters"]
    assert f"({by_id['mail_auth_fail']['clusters']} cụm" in text
    assert f"lên {both} " in text
    assert f"{by_id['suricata_mixed']['clusters']:,} cụm" in text


def test_conclusion_changes_when_the_rows_change() -> None:
    """Số trong Kết luận tính từ bảng: đổi số cụm trong bảng thì Kết luận đổi, không phải snapshot cố định."""
    rows = rank(uncovered(load_draft(), load_clusters()), load_l1())
    changed = [{**r, "clusters": r["clusters"] + 1000} if r["id"] in ("mail_auth_fail", "dovecot_login_success", "suricata_mixed") else r for r in rows]
    base, other = " ".join(conclusion(rows)), " ".join(conclusion(changed))
    assert base != other
    assert "(1085 cụm" in other
    assert f"lên {85 + 92 + 2000} " in other
