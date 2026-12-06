"""Task 2b.3: family_coverage --by-path đếm cụm / alert theo 4 đường xử lý từ cấu hình thật."""

import json
from pathlib import Path

import pytest

from src.analysis import family_coverage as fc

ROOT = Path(__file__).resolve().parents[2]

POLICIES = {"web_scan": {"family": "web_scan", "selectors": {"rule_ids": ["31101"],
                                                             "suricata_signatures": ["(?i)nmap"]}}}  # fmt: skip
TEMPLATES = {
    "generic": {"template_id": "generic", "applies_to": {"generic": True}},
    "mail-auth": {"template_id": "mail-auth", "applies_to": {"rule_ids": ["9705"], "generic": False}},
}
RULES = [{"id": "clamav", "rule_ids": ["52507"]}, {"id": "selinux", "rule_ids": ["80730"]}]


def cl(cid, rule, n=1, sigs=(), suppression=None, split="dev"):
    return {"cluster_id": cid, "split": split, "key": {"rule_id": rule, "host": "HOST_1", "src_ip": None},
            "alert_count": n, "suricata_signatures": list(sigs), "suppression": suppression}  # fmt: skip


def test_each_cluster_takes_exactly_one_path_in_harness_order():
    clusters = [
        cl("c1", "52507", 2), cl("c2", "31101", 10), cl("c3", "86601", 5, ["ET SCAN Nmap"]),
        cl("c4", "9705", 3), cl("c5", "5503", 4),               # template riêng / generic
        cl("c6", "86601", 7, ["SURICATA TLS invalid record/traffic"]),  # 86601 không dùng generic
    ]  # fmt: skip
    r = fc.coverage_by_path(clusters, POLICIES, TEMPLATES, RULES)
    counts = {p: (s["clusters"], s["alerts"]) for p, s in r["paths"].items()}
    assert counts == {"suppression": (1, 2), "family": (2, 15), "template": (2, 7), "needs_evidence": (1, 7)}
    assert set(r["detail"]) == {"suppression:clamav", "family:web_scan", "template:generic", "template:mail-auth"}
    assert r["top_uncovered"][0][0] == "86601" and r["top_uncovered"][0][2][0][0].startswith("SURICATA TLS")
    assert not r["marked_file"]


def test_suppression_wins_over_family():
    """Cùng thứ tự harness --scope all: cụm vừa thuộc family vừa khớp suppression đi đường suppression."""
    r = fc.coverage_by_path([cl("c1", "31101")], POLICIES, {}, [{"id": "x", "rule_ids": ["31101"]}])
    assert r["paths"]["suppression"]["clusters"] == 1 and r["suppressed_in_family"] == 1


def test_guard_blocked_cluster_goes_to_its_next_path():
    """File cụm đã gom với 3.3: cụm khớp config mà không mang AUTO_BENIGN là bị rào chắn giữ lại."""
    clusters = [cl("c1", "52507", suppression=fc.AUTO_BENIGN), cl("c2", "52507"), cl("c3", "80730")]
    r = fc.coverage_by_path(clusters, POLICIES, {}, RULES)
    assert r["marked_file"] and r["guard_blocked"] == 2
    assert r["paths"]["suppression"]["clusters"] == 1 and r["paths"]["needs_evidence"]["clusters"] == 2


def test_mark_not_in_config_means_stale_cluster_file():
    with pytest.raises(ValueError, match="file cụm cũ hơn config"):
        fc.coverage_by_path([cl("c1", "5503", suppression=fc.AUTO_BENIGN)], POLICIES, {}, RULES)


def test_labels_are_counted_and_partial_sample_is_reported():
    clusters = [cl("c1", "31101"), cl("c2", "31101"), cl("c3", "5503")]
    r = fc.coverage_by_path(clusters, POLICIES, {}, RULES, {"c1": "MALICIOUS", "c3": "UNCERTAIN"})
    assert r["paths"]["family"] == {"clusters": 2, "alerts": 2, "MALICIOUS": 1, "unlabelled": 1}
    text = fc.render_by_path(r, "val", Path("clusters/val.jsonl"), Path("labels/val/final.csv"))
    assert "chỉ 2/3 cụm có nhãn" in text and "(+1 UNCERTAIN)" in text
    assert "Chưa áp rào chắn" in text and "Chưa có template nào" in text


def test_render_without_labels_has_no_label_columns():
    r = fc.coverage_by_path([cl("c1", "31101")], POLICIES, {}, RULES)
    assert "Tấn công" not in fc.render_by_path(r, "dev", Path("c.jsonl"), None)


@pytest.mark.parametrize("args, msg", [
    (["--split", "test"], "chỉ dev hoặc val"),
    (["--split", "dev", "--clusters", "clusters/test.jsonl"], "file của tập test"),
])  # fmt: skip
def test_test_split_is_never_read(args, msg, monkeypatch):
    monkeypatch.setattr(Path, "open", lambda *a, **k: pytest.fail("không được mở file"))
    with pytest.raises(SystemExit, match=msg):
        fc.main(["--by-path", *args])


def test_clusters_of_another_split_are_refused(tmp_path):
    path = tmp_path / "dev.jsonl"
    path.write_text(json.dumps(cl("c1", "5503", split="val")) + "\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="thuộc tập 'val', không phải 'dev'"):
        fc.main(["--by-path", "--clusters", str(path), "--out", str(tmp_path / "o.md")])


def test_by_path_reads_real_config_and_writes_report(tmp_path, monkeypatch):
    """Cấu hình thật của repo: ClamAV 52507 vào suppression, 31101 vào web_scan, nhãn tùy chọn."""
    monkeypatch.chdir(ROOT)
    path = tmp_path / "dev.jsonl"
    path.write_text("".join(json.dumps(c) + "\n" for c in (cl("c1", "52507"), cl("c2", "31101"))), encoding="utf-8")
    labels = tmp_path / "l1.csv"
    labels.write_text("cluster_id,primary_label\nc1,BENIGN\nc2,MALICIOUS\n", encoding="utf-8")
    out = tmp_path / "o.md"
    assert fc.main(["--by-path", "--clusters", str(path), "--labels", str(labels), "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "`suppression:clamav_update` | 1 | 1 | 0 | 1 | 0 |" in text
    assert "`family:web_scan` | 1 | 1 | 1 | 0 | 0 |" in text
    assert "docs/families.yaml" in text  # ghi rõ là KHÔNG đọc bản nháp


def test_val_labels_default_to_the_arbitrated_file(tmp_path, monkeypatch, capsys):
    """Nhãn val mặc định là bản đã phân xử, không phải phiếu của một người gán; không cần --labels."""
    path = tmp_path / "val.jsonl"
    path.write_text(json.dumps(cl("c1", "31101", split="val")) + "\n", encoding="utf-8")
    labels = tmp_path / "labels" / "val"
    labels.mkdir(parents=True)
    (labels / "final.csv").write_text("cluster_id,primary_label\nc1,MALICIOUS\n", encoding="utf-8")
    (labels / "sheet_D.csv").write_text("cluster_id,primary_label\nc1,BENIGN\n", encoding="utf-8")
    (tmp_path / "s.yaml").write_text("rules:\n  - {id: x, rule_ids: ['1']}\n", encoding="utf-8")
    monkeypatch.setattr("src.agents.triage.policy.load_policies", lambda: POLICIES)
    monkeypatch.setattr("src.agents.triage.templates.load_templates", lambda: {})
    monkeypatch.chdir(tmp_path)
    assert fc.main(["--by-path", "--split", "val", "--clusters", str(path), "--suppression", "s.yaml",
                    "--out", "o.md"]) == 0
    text = (tmp_path / "o.md").read_text(encoding="utf-8")
    assert "labels/val/final.csv" in text and "`family:web_scan` | 1 | 1 | 1 | 0 | 0 |" in text
    with pytest.raises(SystemExit):
        fc.main(["--help"])
    assert "labels/val/final.csv" in " ".join(capsys.readouterr().out.split())


def test_suppression_config_must_have_rules(tmp_path):
    bad = tmp_path / "s.yaml"
    bad.write_text("rules:\n  - rule_ids: ['1']\n", encoding="utf-8")
    with pytest.raises(ValueError, match="rules"):
        fc.load_suppression_rules(bad)
