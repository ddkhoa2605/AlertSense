"""Phiếu gán nhãn: quy tắc kiểm dòng, sinh phiếu, chọn mẫu, kappa (C1.3)."""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

import pytest

from src.labeling.cli import main
from src.labeling.data import AlertIndex, interim_clusters, load_alerts
from src.labeling.schema import COLUMNS, check_row, normalize_row
from src.labeling.sheet import (
    check_sheet,
    cohen_kappa,
    compare_sheets,
    draw_sample,
    make_sheet,
    parse_allocation,
    read_l1,
    read_sheet,
    select_sample,
)


def row(**kw) -> dict:
    base = {
        "cluster_id": "cl-x-1",
        "primary_label": "",
        "sub_label": "",
        "priority": "",
        "attack_steps": "",
        "mixed": "",
        "note": "",
    }
    base.update(kw)
    return base


def errors(**kw) -> list[str]:
    return check_row(normalize_row(row(**kw))).errors


def warnings(**kw) -> list[str]:
    return check_row(normalize_row(row(**kw))).warnings


# ---------- quy tắc một dòng (label_definitions mục 1, 2) ----------


@pytest.mark.parametrize(
    "kw",
    [
        {},  # chưa gán
        {"primary_label": "MALICIOUS", "priority": "LOW", "attack_steps": "service_scan"},
        {
            "primary_label": "malicious",
            "sub_label": "tp",
            "priority": "high",
            "attack_steps": "wpscan; dirb",
            "mixed": "Yes",
        },
        {"primary_label": "BENIGN", "sub_label": "BTP", "note": "host từng bị xâm nhập"},
        {"primary_label": "BENIGN", "sub_label": "FP", "mixed": "no"},
        {"primary_label": "UNCERTAIN", "note": "log thiếu payload"},
    ],
)
def test_valid_rows(kw):
    assert errors(**kw) == []


@pytest.mark.parametrize(
    ("kw", "msg"),
    [
        ({"note": "x"}, "thiếu primary_label"),
        ({"primary_label": "ATTACK"}, "không thuộc"),
        ({"primary_label": "MALICIOUS", "attack_steps": "dirb"}, "bắt buộc có priority"),
        ({"primary_label": "MALICIOUS", "priority": "HIGH"}, "bắt buộc có attack_steps"),
        (
            {"primary_label": "MALICIOUS", "sub_label": "FP", "priority": "LOW", "attack_steps": "dirb"},
            "sub_label là TP",
        ),
        ({"primary_label": "MALICIOUS", "priority": "MEDIUM", "attack_steps": "dirb"}, "priority 'MEDIUM'"),
        ({"primary_label": "BENIGN"}, "FP hoặc BTP"),
        ({"primary_label": "BENIGN", "sub_label": "BTP", "priority": "LOW"}, "để trống priority"),
        ({"primary_label": "BENIGN", "sub_label": "BTP", "attack_steps": "dirb"}, "để trống attack_steps"),
        ({"primary_label": "BENIGN", "sub_label": "BTP", "mixed": "yes"}, "phải là MALICIOUS"),
        ({"primary_label": "BENIGN", "sub_label": "BTP", "mixed": "maybe"}, "mixed 'maybe'"),
        ({"primary_label": "UNCERTAIN"}, "bắt buộc ghi note"),
        ({"primary_label": "UNCERTAIN", "note": "x", "priority": "LOW"}, "để trống sub_label và priority"),
    ],
)
def test_invalid_rows(kw, msg):
    errs = errors(**kw)
    assert any(msg in m for m in errs), errs


def test_priority_mismatch_with_steps_is_warning():
    # Ca 2: Nmap + dirb đến sau; nếu người gán ghi cả dirb thì mức đúng theo bước là HIGH
    assert any(
        "khác mức cao nhất" in m
        for m in warnings(primary_label="MALICIOUS", priority="LOW", attack_steps="service_scan,dirb")
    )
    ok = warnings(primary_label="MALICIOUS", priority="CRITICAL", attack_steps="attacker_change_user escalated_sudo")
    assert not any("khác mức cao nhất" in m for m in ok)


def test_unknown_step_is_warning_not_error():
    kw = {"primary_label": "MALICIOUS", "priority": "HIGH", "attack_steps": "online_bruteforce"}
    assert errors(**kw) == [] and any("chưa có trong danh sách" in m for m in warnings(**kw))


def test_product_label_mapping():
    assert normalize_row(row(primary_label="MALICIOUS")).product_label == "TP"
    assert normalize_row(row(primary_label="BENIGN", sub_label="btp")).product_label == "BTP"
    assert normalize_row(row(primary_label="UNCERTAIN")).product_label is None


# ---------- sinh phiếu ----------


@pytest.fixture
def clusters(norm_dir):
    alerts = load_alerts(norm_dir, "russellmitchell")
    return alerts, interim_clusters(alerts, "russellmitchell")


def _read(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def test_make_sheet_shuffles_per_labeler_and_hides_labels(clusters, tmp_path):
    alerts, cl = clusters
    ids = [c["cluster_id"] for c in cl]
    idx = {"russellmitchell": AlertIndex(alerts)}
    b = _read(make_sheet(cl, ids, "B", tmp_path / "B.csv", cards_dir="labeling/cards", index_of=idx))
    c = _read(make_sheet(cl, ids, "C", tmp_path / "C.csv", cards_dir="labeling/cards", index_of=idx))
    assert sorted(r["cluster_id"] for r in b) == sorted(r["cluster_id"] for r in c) == sorted(ids)
    assert [r["cluster_id"] for r in b] != [r["cluster_id"] for r in c]
    assert list(b[0].keys()) == COLUMNS
    assert all(r["primary_label"] == "" and r["labeler"] == "B" for r in b)
    first = next(r for r in b if r["cluster_id"] == "cl-russellmitchell-tmp2")
    assert first["card"] == "labeling/cards/cl-russellmitchell-tmp2.html"
    assert first["rule_description"] == "Rule 31101" and first["alert_count"] == "3"
    assert (tmp_path / "B.csv").read_bytes().startswith(b"\xef\xbb\xbf")  # BOM cho Excel


def test_make_sheet_refuses_overwrite(clusters, tmp_path):
    _, cl = clusters
    out = tmp_path / "B.csv"
    make_sheet(cl, [cl[0]["cluster_id"]], "B", out, cards_dir="cards")
    with pytest.raises(FileExistsError):
        make_sheet(cl, [cl[0]["cluster_id"]], "B", out, cards_dir="cards")
    make_sheet(cl, [cl[0]["cluster_id"]], "B", out, cards_dir="cards", force=True)


def test_make_sheet_rejects_unknown_or_duplicate_ids(clusters, tmp_path):
    _, cl = clusters
    with pytest.raises(ValueError, match="không tồn tại"):
        make_sheet(cl, ["cl-russellmitchell-tmp99"], "B", tmp_path / "x.csv", cards_dir="c")
    with pytest.raises(ValueError, match="trùng"):
        make_sheet(cl, [cl[0]["cluster_id"]] * 2, "B", tmp_path / "y.csv", cards_dir="c")


# ---------- kiểm phiếu và so sánh ----------


def write_sheet(path: Path, rows: list[dict]) -> Path:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in COLUMNS})
    return path


def test_check_sheet_reports_errors_duplicates_and_progress(tmp_path):
    path = write_sheet(
        tmp_path / "s.csv",
        [
            row(cluster_id="c1", primary_label="BENIGN", sub_label="BTP"),
            row(cluster_id="c2", primary_label="BENIGN"),
            row(cluster_id="c2"),
            row(cluster_id="c3"),
        ],
    )
    rep = check_sheet(path)
    assert rep.total == 4 and rep.labeled == 2 and not rep.ok
    assert any("c2: cluster_id xuất hiện nhiều lần" in m for m in rep.errors)
    assert any("c2: BENIGN bắt buộc" in m for m in rep.errors)
    assert not any("chưa gán" in m for m in rep.errors)
    assert any("c3: chưa gán" in m for m in check_sheet(path, require_complete=True).errors)


def test_check_sheet_flags_uncertain_over_cap(tmp_path):
    rows = [row(cluster_id=f"c{i}", primary_label="BENIGN", sub_label="BTP") for i in range(20)]
    rows.append(row(cluster_id="u", primary_label="UNCERTAIN", note="?"))
    assert "trần 3%" in check_sheet(write_sheet(tmp_path / "s.csv", rows)).render()


def test_cohen_kappa_known_values():
    assert cohen_kappa([]) is None
    assert cohen_kappa([("M", "M"), ("B", "B")]) == 1.0
    assert cohen_kappa([("M", "M")] * 3) is None  # cả hai chỉ dùng một nhãn: không xác định (C13)
    # po = 0.8, pe = 0.5*0.5 + 0.5*0.5 = 0.5 -> 0.6
    pairs = [("M", "M")] * 4 + [("B", "B")] * 4 + [("M", "B"), ("B", "M")]
    assert cohen_kappa(pairs) == pytest.approx(0.6)


def test_compare_sheets(tmp_path):
    a = write_sheet(
        tmp_path / "B.csv",
        [
            row(cluster_id="c1", primary_label="MALICIOUS", priority="LOW", attack_steps="service_scan"),
            row(cluster_id="c2", primary_label="BENIGN", sub_label="BTP"),
            row(cluster_id="c3", primary_label="BENIGN", sub_label="FP"),
            row(cluster_id="c4", primary_label="UNCERTAIN", note="?"),
            row(cluster_id="c5"),
            row(cluster_id="only-b"),
        ],
    )
    b = write_sheet(
        tmp_path / "C.csv",
        [
            row(cluster_id="c1", primary_label="MALICIOUS", priority="HIGH", attack_steps="dirb"),
            row(cluster_id="c2", primary_label="BENIGN", sub_label="BTP"),
            row(cluster_id="c3", primary_label="MALICIOUS", priority="LOW", attack_steps="service_scan"),
            row(cluster_id="c4", primary_label="BENIGN", sub_label="BTP"),
            row(cluster_id="c5", primary_label="BENIGN", sub_label="BTP"),
        ],
    )
    comp = compare_sheets(a, b, "B", "C")
    assert comp.common == 5 and comp.both_labeled == 4
    # C13: cặp có UNCERTAIN vẫn tính vào kappa chính 3 nhãn
    assert comp.primary_pairs == [
        ("MALICIOUS", "MALICIOUS"),
        ("BENIGN", "BENIGN"),
        ("BENIGN", "MALICIOUS"),
        ("UNCERTAIN", "BENIGN"),
    ]
    assert comp.binary_pairs == comp.primary_pairs[:3]
    assert comp.uncertain_rate_a == pytest.approx(1 / 4) and comp.uncertain_rate_b == 0
    assert [cid for cid, _, _ in comp.disagreements] == ["c1", "c3", "c4"]
    assert comp.priority_pairs == [("LOW", "HIGH")] and comp.sub_pairs == [("BTP", "BTP")]
    assert comp.only_a == ["only-b"]
    text = comp.render()
    assert "MALICIOUS / BENIGN / UNCERTAIN" in text and "Kappa 2 nhãn" in text and "Tỉ lệ UNCERTAIN" in text
    assert "| c3 | BENIGN / FP | MALICIOUS / LOW |" in text


def test_compare_excludes_invalid_rows(tmp_path):
    """Review #81 mục 4: 'MALICOUS' gõ sai không được làm kappa ra 0,50 thay vì 1,0."""
    rows_a = [row(cluster_id=f"c{i}", primary_label="BENIGN", sub_label="BTP") for i in range(4)]
    rows_a.append(row(cluster_id="m1", primary_label="MALICOUS", priority="LOW", attack_steps="dirb"))
    rows_a.append(row(cluster_id="m2", primary_label="MALICIOUS", priority="HIGH", attack_steps="dirb"))
    rows_b = [row(cluster_id=f"c{i}", primary_label="BENIGN", sub_label="BTP") for i in range(4)]
    rows_b += [
        row(cluster_id="m1", primary_label="MALICIOUS", priority="LOW", attack_steps="dirb"),
        row(cluster_id="m2", primary_label="MALICIOUS", priority="HIGH", attack_steps="dirb"),
    ]
    comp = compare_sheets(write_sheet(tmp_path / "a.csv", rows_a), write_sheet(tmp_path / "b.csv", rows_b))

    assert comp.kappa == pytest.approx(1.0) and comp.passed
    assert [cid for cid, _ in comp.invalid_a] == ["m1"] and comp.invalid_b == []
    assert "Dòng sai quy tắc" in comp.render()


def test_single_label_kappa_is_undefined_not_passed(tmp_path):
    rows = [row(cluster_id=f"c{i}", primary_label="BENIGN", sub_label="BTP") for i in range(5)]
    comp = compare_sheets(write_sheet(tmp_path / "a.csv", rows), write_sheet(tmp_path / "b.csv", rows))

    assert comp.kappa is None and not comp.passed
    assert "không xác định" in comp.render() and "CHƯA ĐẠT" in comp.render()


# ---------- cột KHDL 5.5, C10, trần UNCERTAIN, phiếu bản 1 ----------


@pytest.mark.parametrize(
    ("kw", "msg"),
    [
        ({"primary_label": "BENIGN", "sub_label": "BTP", "certainty": "sure"}, "certainty 'sure'"),
        ({"primary_label": "BENIGN", "sub_label": "BTP", "seconds_spent": "2m"}, "seconds_spent '2m'"),
        ({"primary_label": "BENIGN", "sub_label": "BTP", "tactic": "discovery"}, "để trống tactic"),
        ({"certainty": "high"}, "thiếu primary_label"),
    ],
)
def test_khdl_columns_are_checked(kw, msg):
    assert any(msg in m for m in errors(**kw)), errors(**kw)


def test_khdl_columns_warnings():
    w = warnings(primary_label="MALICIOUS", priority="LOW", attack_steps="service_scan", tactic="scanning")
    assert any("seconds_spent" in m for m in w)
    assert any("evidence" in m for m in w)
    assert any("tactic chưa có" in m for m in w)
    full = warnings(
        primary_label="MALICIOUS",
        priority="LOW",
        attack_steps="service_scan",
        tactic="discovery",
        certainty="high",
        evidence="1642996740.88211",
        seconds_spent="95",
    )
    assert full == []


def test_c10_suricata_protocol_anomaly_fp_is_warned():
    w = warnings(primary_label="BENIGN", sub_label="FP", rule_description="SURICATA TLS invalid record/traffic")
    assert any("C10" in m for m in w)
    assert not any("C10" in m for m in warnings(primary_label="BENIGN", sub_label="FP", rule_description="Rule 5503"))


def test_uncertain_cap_goes_into_warnings(tmp_path):
    rows = [row(cluster_id=f"c{i}", primary_label="BENIGN", sub_label="BTP", seconds_spent="10") for i in range(20)]
    rows.append(row(cluster_id="u", primary_label="UNCERTAIN", note="?", seconds_spent="10"))
    rep = check_sheet(write_sheet(tmp_path / "s.csv", rows))
    assert any("vượt trần 3%" in m for m in rep.warnings) and rep.ok


def test_version1_sheet_is_still_readable(tmp_path):
    path = tmp_path / "v1.csv"
    path.write_text(
        "cluster_id,primary_label,sub_label,priority,attack_steps,mixed,note\nc1,BENIGN,BTP,,,,\n",
        encoding="utf-8-sig",
    )
    assert check_sheet(path).ok


# ---------- chọn mẫu ----------


def fake_clusters(n: int, rules: int = 4) -> list[dict]:
    return [{"cluster_id": f"cl-s-{i}", "key": {"rule_id": str(i % rules)}, "doc_ids": []} for i in range(n)]


def test_sample_covers_rules_and_is_deterministic():
    cl = fake_clusters(40)
    got = select_sample(cl, n=8, seed=1)
    assert len(got) == len(set(got)) == 8
    assert {int(cid.split("-")[-1]) % 4 for cid in got} == {0, 1, 2, 3}
    assert got == select_sample(cl, n=8, seed=1)


def test_sample_include_and_fraction():
    cl = fake_clusters(10)
    got = select_sample(cl, fraction=0.2, include=["cl-s-7"], seed=0)
    assert len(got) == 2 and "cl-s-7" in got
    with pytest.raises(ValueError, match="không tồn tại"):
        select_sample(cl, n=2, include=["nope"])


def test_sample_stratified_by_l1():
    cl = fake_clusters(30)
    l1 = {c["cluster_id"]: i < 6 for i, c in enumerate(cl)}  # 6 cụm tấn công
    got = select_sample(cl, l1=l1, n_attack=4, n_benign=6, include=["cl-s-0", "cl-s-20"], seed=3)
    assert len(got) == 10
    assert sum(l1[i] for i in got) == 4
    with pytest.raises(ValueError, match="không đủ cụm"):
        select_sample(cl, l1=l1, n_attack=7, n_benign=1)


def test_sample_order_does_not_leak_l1():
    """Review #81 mục 1: thứ tự dòng trong file ID không được tương quan với L1 (KHDL 5.1, 6.1 bước 3)."""
    cl = fake_clusters(60)
    l1 = {c["cluster_id"]: i % 3 == 0 for i, c in enumerate(cl)}  # 20 cụm tấn công
    attack_in_first_half = []
    for seed in range(30):
        got = select_sample(cl, l1=l1, n_attack=8, n_benign=8, seed=seed)
        assert [l1[i] for i in got] != [True] * 8 + [False] * 8  # không còn xếp theo tầng
        attack_in_first_half.append(sum(l1[i] for i in got[:8]))
    # trung bình ~4/8 nếu thứ tự ngẫu nhiên; xếp theo tầng thì luôn 8/8
    assert 2.5 < sum(attack_in_first_half) / len(attack_in_first_half) < 5.5
    # ca biên trong --include không bị dồn lên đầu file
    firsts = {select_sample(cl, n=10, include=["cl-s-59"], seed=s)[0] for s in range(10)}
    assert firsts != {"cl-s-59"}


def test_fraction_with_l1_is_stratified():
    """Review #81 mục 7: gán đôi 20% chia theo L1, không ra gần như toàn benign."""
    cl = fake_clusters(100)
    l1 = {c["cluster_id"]: i < 10 for i, c in enumerate(cl)}  # 10 tấn công, 90 benign
    sample = draw_sample(cl, l1=l1, fraction=0.2, seed=2)

    by_stratum = Counter(r["stratum"] for r in sample.strata)
    assert by_stratum == {"attack": 2, "benign": 18}
    assert sum(l1[i] for i in sample.ids) == 2


def test_custom_strata_allocation_and_weights():
    """Review #81 mục 2: tầng ưu tiên KHDL 6.2 + trọng số cho D1.7."""
    cl = fake_clusters(30)
    strata = {
        c["cluster_id"]: ("attack" if i < 5 else "benign_attack_window" if i < 15 else "benign_other")
        for i, c in enumerate(cl)
    }
    sample = draw_sample(
        cl,
        strata=strata,
        allocation={"attack": 5, "benign_attack_window": 4, "benign_other": 3},
        include=["cl-s-29"],
        seed=4,
    )

    weights = {r["stratum"]: r["weight"] for r in sample.strata}
    assert weights == {"attack": 1.0, "benign_attack_window": 2.5, "benign_other": round(15 / 3, 4)}
    assert len(sample.ids) == 12 and "cl-s-29" in sample.ids
    assert next(r for r in sample.strata if r["cluster_id"] == "cl-s-29")["included"] is True
    with pytest.raises(ValueError, match="không có cụm nào"):
        draw_sample(cl, strata=strata, allocation={"dnsteal": 1})
    with pytest.raises(ValueError, match="cần thêm 6, có 5"):
        draw_sample(cl, strata=strata, allocation={"attack": 6})


def test_parse_allocation():
    assert parse_allocation("attack=10, benign_other=5") == {"attack": 10, "benign_other": 5}
    with pytest.raises(ValueError, match="tầng=số"):
        parse_allocation("attack:10")


def test_cli_sample_writes_strata_file_separately(norm_dir, tmp_path):
    cl_path, ids = tmp_path / "clusters.jsonl", tmp_path / "test_ids.txt"
    main(["cluster", "--scenario", "russellmitchell", "--norm-dir", str(norm_dir), "--out", str(cl_path)])
    l1 = tmp_path / "l1.csv"
    rows = [json.loads(line)["cluster_id"] for line in cl_path.read_text().splitlines()]
    l1.write_text(
        "cluster_id,l1_label\n"
        + "".join(f"{cid},{'MALICIOUS' if i % 2 else 'BENIGN'}\n" for i, cid in enumerate(rows)),
        encoding="utf-8",
    )
    main(
        ["sample", "--clusters", str(cl_path), "--l1", str(l1), "--n-attack", "2", "--n-benign", "2", "--out", str(ids)]
    )

    strata = list(csv.DictReader((tmp_path / "test_ids.strata.csv").open(encoding="utf-8")))
    assert {r["stratum"] for r in strata} == {"attack", "benign"}
    assert "attack" not in ids.read_text() and len(ids.read_text().split()) == 4


def test_read_l1_detects_primary_label_column_of_b16(tmp_path):
    """labels/<split>/l1.csv của B1.6 dùng cột primary_label; trước 19/11 lệnh sample mặc định đòi l1_label."""
    path = tmp_path / "l1.csv"
    path.write_text("cluster_id,split,rule_id,primary_label\ncl-a-1,dev,1,MALICIOUS\ncl-a-2,dev,1,BENIGN\n", encoding="utf-8")
    other = tmp_path / "old.csv"
    other.write_text("cluster_id,l1_label\ncl-a-1,TP\n", encoding="utf-8")
    bad = tmp_path / "bad.csv"
    bad.write_text("cluster_id,label\ncl-a-1,TP\n", encoding="utf-8")

    assert read_l1(path) == {"cl-a-1": True, "cl-a-2": False}
    assert read_l1(other) == {"cl-a-1": True}
    with pytest.raises(ValueError, match="primary_label"):
        read_l1(bad)


# ---------- dòng lệnh từ đầu đến cuối ----------


def test_cli_end_to_end(norm_dir, tmp_path, capsys):
    cl_path, ids, cards = tmp_path / "clusters.jsonl", tmp_path / "ids.txt", tmp_path / "cards"
    main(["cluster", "--scenario", "russellmitchell", "--norm-dir", str(norm_dir), "--out", str(cl_path)])
    main(["sample", "--clusters", str(cl_path), "--n", "4", "--out", str(ids)])
    main(["cards", "--clusters", str(cl_path), "--ids", str(ids), "--norm-dir", str(norm_dir), "--out", str(cards)])
    main(
        [
            "sheet",
            "--clusters",
            str(cl_path),
            "--ids",
            str(ids),
            "--labeler",
            "C",
            "--norm-dir",
            str(norm_dir),
            "--cards-dir",
            str(cards),
            "--out",
            str(tmp_path / "C.csv"),
        ]
    )
    assert len(list(cards.glob("cl-*.html"))) == 4 and (cards / "index.html").exists()
    sheet = read_sheet(tmp_path / "C.csv")
    assert len(sheet) == 4
    with pytest.raises(SystemExit) as exit_info:
        main(["check", str(tmp_path / "C.csv")])
    assert exit_info.value.code == 0
    assert "đã gán 0/4" in capsys.readouterr().out
