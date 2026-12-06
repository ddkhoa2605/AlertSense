"""Eval harness v0 (B1.8): metric theo MVP 10.2 / 10.3 trên dự đoán tự dựng."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.evaluation import harness
from src.evaluation.__main__ import main
from src.evaluation.harness import Prediction, Truth, percentile, predict_rule_majority, render, run, score


def truth_(cid: str, label: str, steps: tuple[str, ...] = (), rule: str = "31101") -> Truth:
    return Truth(cid, rule, label, steps)


def pred(cid: str, label: str, *, priority=None, close=False, rule="31101") -> Prediction:
    return Prediction(cid, rule, label, priority=priority, close_suggestion=close)


TRUTH = {
    "a1": truth_("a1", "MALICIOUS", ("escalated_sudo_command",)),
    "a2": truth_("a2", "MALICIOUS", ("wpscan", "service_scan")),
    "a3": truth_("a3", "MALICIOUS", ("service_scan",)),
    "a4": truth_("a4", "MALICIOUS", ("dirb",)),
    "b1": truth_("b1", "BENIGN"),
    "b2": truth_("b2", "BENIGN"),
    "b3": truth_("b3", "BENIGN"),
    "u1": truth_("u1", "UNCERTAIN"),
}


def test_priority_is_highest_step():
    assert TRUTH["a1"].priority == "CRITICAL"
    assert TRUTH["a2"].priority == "HIGH"  # wpscan (HIGH) thắng service_scan (LOW)
    assert TRUTH["b1"].priority is None


def test_metrics_count_needs_evidence_separately_and_list_fn():
    predictions = [
        pred("a1", "TP", priority="LOW"),  # CRITICAL bị hạ xuống LOW
        pred("a2", "TP", priority="HIGH"),
        pred("a3", "NEEDS_EVIDENCE"),  # chuyển cho người, không phải FN
        pred("a4", "BTP", close=True),  # FN nguy hiểm: tấn công được gợi ý đóng
        pred("b1", "BTP", close=True),
        pred("b2", "NEEDS_EVIDENCE"),
        pred("b3", "TP", priority="LOW"),
        pred("u1", "BTP", close=True),  # UNCERTAIN không tính
    ]

    s = score(predictions, TRUTH)

    assert (s["malicious"], s["benign"], s["uncertain_or_unlabelled"]) == (4, 3, 1)
    assert s["recall_tp"] == (2, 4) and s["not_missed"] == (3, 4)
    assert [p.cluster_id for p, _ in s["fn"]] == ["a4"]
    assert s["fp_reduction"] == (1, 3)
    assert s["close_precision"] == (1, 2)  # a4 bị đóng nhầm
    assert s["uncertain_closes"] == 1  # u1: không vào độ chính xác lẫn FN, nhưng báo riêng
    assert s["needs_evidence"] == (2, 7) and s["false_alarm"] == (1, 3)
    assert s["priority_match"] == (1, 2) and s["critical_to_low"] == 1
    assert s["confusion"]["MALICIOUS"] == {"TP": 2, "NEEDS_EVIDENCE": 1, "BTP": 1}

    text = render("D", "dev", "abc1234", "test", s, 0.1)
    assert "| a4 | 31101 | dirb | BTP |" in text and "**CRITICAL bị hạ xuống LOW** | **1**" in text
    assert "Gợi ý đóng trên cụm UNCERTAIN (không tính ở hai dòng trên) | 1 |" in text
    assert "trong mẫu" not in text and "trong mẫu" in render("R", "dev", "abc1234", "test", s, 0.1, note="R chấm trong mẫu")


SCENARIO = [
    pred("a1", "TP", priority="LOW"),
    pred("a2", "TP", priority="HIGH"),
    pred("a3", "NEEDS_EVIDENCE"),
    pred("a4", "BTP", close=True),
    pred("b1", "BTP", close=True),
    pred("b2", "NEEDS_EVIDENCE"),
    pred("b3", "TP", priority="LOW"),
    pred("u1", "BTP", close=True),
]


def test_class_metrics_two_classes_needs_evidence_outside_precision():
    classes = score(SCENARIO, TRUTH)["classes"]

    mal, ben = classes["MALICIOUS"], classes["BENIGN"]
    # MALICIOUS: dự đoán TP = a1, a2, b3; đúng a1, a2; có 4 cụm tấn công (a3 NEEDS_EVIDENCE vẫn làm giảm recall)
    assert (mal["hit"], mal["predicted"], mal["true"]) == (2, 3, 4)
    assert mal["f1"] == pytest.approx(4 / 7)  # P 2/3, R 1/2
    # BENIGN: dự đoán FP / BTP = a4, b1; đúng b1; có 3 cụm benign. u1 (UNCERTAIN) không tính
    assert (ben["hit"], ben["predicted"], ben["true"]) == (1, 2, 3)
    assert ben["f1"] == pytest.approx(0.4)  # P 1/2, R 1/3

    text = render("D", "dev", "abc1234", "test", score(SCENARIO, TRUTH), 0.1)
    assert "| MALICIOUS | 2/3 (66.7%) | 2/4 (50.0%) | 57.1% |" in text


def test_by_rule_table_and_mixed_rule_summary():
    truth = {
        "m1": truth_("m1", "MALICIOUS", ("dirb",), rule="31101"),
        "m2": truth_("m2", "MALICIOUS", ("dirb",), rule="31101"),
        "n1": truth_("n1", "BENIGN", rule="31101"),
        "n2": truth_("n2", "BENIGN", rule="5503"),
        "n3": truth_("n3", "BENIGN", rule="5503"),
        "n4": truth_("n4", "BENIGN", rule="5503"),
    }
    predictions = [
        pred("m1", "TP", priority="HIGH"),
        pred("m2", "BTP", close=True),  # FN
        pred("n1", "NEEDS_EVIDENCE"),
        pred("n2", "BTP", close=True, rule="5503"),
        pred("n3", "BTP", close=True, rule="5503"),
        pred("n4", "TP", priority="LOW", rule="5503"),  # báo động nhầm
    ]

    s = score(predictions, truth)
    rows = {r.rule_id: r for r in s["rules"]}

    assert [r.rule_id for r in s["rules"]] == ["31101", "5503"]  # 3 cụm mỗi rule, hòa thì theo rule_id
    assert rows["31101"].mixed and not rows["5503"].mixed
    assert (rows["31101"].tp, rows["31101"].fn, rows["31101"].needs_evidence) == (1, 1, 1)
    assert (rows["5503"].closes, rows["5503"].false_alarm) == (2, 1)

    text = render("D", "dev", "abc1234", "test", s, 0.1)
    assert "2 rule; 1 rule có nhãn lẫn" in text
    assert "recall TP 1/2 (50.0%), FN 1, FP reduction 0/1 (0.0%)" in text  # chỉ tính rule 31101
    assert "| 31101 | 3 | 2 | 1 | có | 1/2 | 1 | 1 | 0/1 | 0 |" in text
    assert "| 5503 | 3 | 0 | 3 |  | — | 0 | 0 | 2/3 | 1 |" in text


def test_verifier_fail_rate_and_downgrades():
    predictions = [
        Prediction("a1", "31101", "TP", priority="HIGH", verifier="pass"),
        Prediction("a2", "31101", "NEEDS_EVIDENCE", verifier="fail", downgraded_from="TP"),
        Prediction("b1", "31101", "NEEDS_EVIDENCE", verifier="fail", downgraded_from="BTP"),
        Prediction("b2", "31101", "BTP", verifier="pass"),
        Prediction("b3", "31101", "BTP", verifier="skipped"),  # không chạy Verifier: không vào mẫu số
    ]

    s = score(predictions, TRUTH)

    assert s["verifier_fail"] == (2, 4)
    assert s["downgraded"] == {"TP": 1, "BTP": 1}
    text = render("D", "dev", "abc1234", "test", s, 0.1)
    assert "| 2/4 (50.0%) | ≤ 2% |" in text
    assert "(chỉ D) | 2 (BTP 1, TP 1) |" in text
    assert "kiểm tay 50 verdict" in text


def test_rule_baseline_has_no_verifier_rows():
    s = score(predict_rule_majority(TRUTH), TRUTH)
    assert s["verifier_fail"] == (0, 0) and s["downgraded"] == {}
    assert "| 0/0 (—) | ≤ 2% |" in render("R", "dev", "abc1234", "test", s, 0.1)


def test_dnsteal_stratum_lists_every_cluster():
    truth = {
        "d1": truth_("d1", "MALICIOUS", ("dnsteal",), rule="86601"),
        "d2": truth_("d2", "MALICIOUS", ("dnsteal", "dns_scan"), rule="86601"),
        "d3": truth_("d3", "MALICIOUS", ("dnsteal",), rule="86601"),
        "x1": truth_("x1", "MALICIOUS", ("dns_scan",), rule="86601"),  # không phải dnsteal
    }
    predictions = [
        pred("d1", "TP", priority="CRITICAL", rule="86601"),
        pred("d2", "NEEDS_EVIDENCE", rule="86601"),
        pred("d3", "BTP", close=True, rule="86601"),  # xâm nhập kéo dài bị coi là nền: lỗi MVP cảnh báo
        pred("x1", "TP", priority="LOW", rule="86601"),
    ]

    s = score(predictions, truth)

    assert [p.cluster_id for p, _ in s["dnsteal"]] == ["d1", "d2", "d3"]
    text = render("D", "val", "abc1234", "test", s, 0.1)
    assert "3 cụm dnsteal: TP 1, NEEDS_EVIDENCE 1, **bị đóng / bỏ sót (FP / BTP) 1**." in text
    assert "| d3 | 86601 | BTP | — | có |" in text and "| x1 |" not in text.split("## Tầng dnsteal")[1].split("##")[0]


def test_dnsteal_stratum_says_when_split_has_none():
    text = render("D", "dev", "abc1234", "test", score(SCENARIO, TRUTH), 0.1)
    assert "Không có cụm dnsteal trong tập này" in text


def test_dnsteal_outside_scope_is_not_reported_as_absent():
    """Cụm dnsteal (86601) nằm ngoài family: C, D không có verdict. Không được in 'không có dnsteal'."""
    truth = {
        "d1": truth_("d1", "MALICIOUS", ("dnsteal",), rule="86601"),
        "d2": truth_("d2", "MALICIOUS", ("dnsteal",), rule="86601"),
        "w1": truth_("w1", "MALICIOUS", ("dirb",), rule="31101"),
    }
    s = score([pred("d2", "TP", priority="CRITICAL", rule="86601"), pred("w1", "TP", priority="HIGH")], truth)

    assert [t.cluster_id for t in s["dnsteal_untriaged"]] == ["d1"]
    section = render("D", "val", "abc1234", "test", s, 0.1).split("## Tầng dnsteal")[1].split("\n## ")[0]
    assert "Không có cụm dnsteal" not in section
    assert "1 cụm dnsteal: TP 1" in section
    assert "**1 cụm dnsteal chưa được triage**" in section and "| d1 | 86601 |" in section


def test_untriaged_attack_clusters_are_reported():
    """Recall / FN chỉ tính cụm có verdict; cụm tấn công ngoài phạm vi phải hiện số riêng (review PR #136, điểm 1)."""
    truth = {
        "w1": truth_("w1", "MALICIOUS", ("dirb",), rule="31101"),
        "s1": truth_("s1", "MALICIOUS", ("service_scan",), rule="86601"),
        "s2": truth_("s2", "MALICIOUS", ("service_scan",), rule="5706"),
        "b1": truth_("b1", "BENIGN", (), rule="31101"),
    }
    s = score([pred("w1", "TP", priority="HIGH"), pred("b1", "BTP", close=True)], truth)

    assert s["untriaged_malicious"] == (2, 3) and s["fn"] == []
    assert "| Cụm tấn công của tập chưa được triage (ngoài phạm vi này, không tính vào ba dòng trên) | 2/3 (66.7%) |" in (
        render("D", "dev", "abc1234", "test", s, 0.1)
    )


def test_rule_majority_baseline_closes_minority_attacks():
    truth = {
        "x1": truth_("x1", "MALICIOUS", ("dirb",), rule="31101"),
        "x2": truth_("x2", "BENIGN", rule="31101"),
        "x3": truth_("x3", "BENIGN", rule="31101"),
        "y1": truth_("y1", "MALICIOUS", ("escalated_sudo_command",), rule="5402"),
    }

    by_id = {p.cluster_id: p for p in predict_rule_majority(truth)}

    assert (by_id["x1"].label, by_id["x1"].close_suggestion) == ("BTP", True)  # đa số benign → đóng nhầm tấn công
    assert by_id["y1"].label == "TP"


def test_percentile_is_nearest_rank():
    values = list(range(1, 21))  # 1..20
    assert percentile(values, 0.95) == 19  # hạng ceil(0,95·20) = 19, không phải 20
    assert percentile(values, 0.50) == 10
    assert percentile([7], 0.95) == 7
    assert percentile([], 0.95) is None
    assert percentile([30, 10, 20], 0.50) == 20  # tự sắp xếp


def test_operations_latency_and_cost_per_1k_alerts():
    predictions = [
        Prediction("a1", "31101", "TP", latency_ms=100, cost_usd=0.002, alert_count=300),
        Prediction("b1", "31101", "BTP", latency_ms=31500, cost_usd=0.001, alert_count=600),  # vượt mục tiêu 30 s
        Prediction("u1", "31101", "BTP", latency_ms=200, cost_usd=0.0, alert_count=100),  # UNCERTAIN vẫn tính chi phí
    ]

    ops = score(predictions, TRUTH)["operations"]

    assert ops["measured"] == 3
    assert (ops["latency_p50_ms"], ops["latency_p95_ms"]) == (200, 31500)
    assert ops["alerts"] == 1000
    assert ops["cost_usd"] == pytest.approx(0.003)
    assert ops["usd_per_1k_alerts"] == pytest.approx(0.003)  # 0,003 USD cho đúng 1.000 alert

    text = render("D", "dev", "abc1234", "test", score(predictions, TRUTH), 0.1)
    assert "| 200 ms / 31.50 s | p95 ≤ 30 s |" in text
    assert "(1000 alert) | $0.0030 / $0.0030 |" in text


def test_class_metrics_f1_is_zero_not_blank_when_nothing_hits():
    """Review PR #136: precision = recall = 0 thì F1 = 0%, không phải "—" ("—" chỉ khi thiếu mẫu số)."""
    truth = {f"a{i}": truth_(f"a{i}", "MALICIOUS", ("dirb",)) for i in range(2)}
    truth |= {f"b{i}": truth_(f"b{i}", "BENIGN", ()) for i in range(2)}
    predictions = [pred("a0", "BTP", close=True), pred("a1", "BTP", close=True),
                   pred("b0", "TP", priority="HIGH"), pred("b1", "TP", priority="HIGH")]  # fmt: skip

    classes = score(predictions, truth)["classes"]

    assert classes["MALICIOUS"]["f1"] == 0.0 and classes["BENIGN"]["f1"] == 0.0
    assert "| MALICIOUS | 0/2 (0.0%) | 0/2 (0.0%) | 0.0% |" in render("D", "dev", "abc1234", "test",
                                                                        score(predictions, truth), 0.1)


def test_operations_zero_cost_says_no_llm_call():
    """D với bộ trích tất định ghi cost_usd = 0: hiện "không gọi LLM" thay vì "$0.0000"."""
    predictions = [Prediction("a1", "31101", "TP", priority="HIGH", latency_ms=5, cost_usd=0.0, alert_count=10)]
    text = render("D", "dev", "abc1234", "test", score(predictions, TRUTH), 0.1)
    assert "(10 alert) | $0 (không gọi LLM) | |" in text and "$0.0000" not in text


def test_operations_unmeasured_for_rule_baseline():
    """R không chạy pipeline: không có latency / cost, hiện "—" thay vì 0 (0 sẽ trông như miễn phí)."""
    s = score(predict_rule_majority(TRUTH), TRUTH)
    assert s["operations"]["measured"] == 0 and s["operations"]["cost_usd"] is None
    assert "| — / — | p95 ≤ 30 s |" in render("R", "dev", "abc1234", "test", s, 0.1)


def _write_jsonl(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


@pytest.fixture
def a_world(tmp_path, monkeypatch):
    """3 cụm: 2 thuộc family web_scan (31101), 1 ngoài family (52507); nhãn và verdict A tự dựng, không gọi LLM."""
    labels = tmp_path / "l1.csv"
    labels.write_text(
        "cluster_id,rule_id,primary_label,attack_steps\n"
        "cl-x-1,31101,MALICIOUS,dirb\ncl-x-2,31101,BENIGN,\ncl-x-3,52507,BENIGN,\n",
        encoding="utf-8",
    )
    monkeypatch.setitem(harness.LABELS_PATH, "dev", labels)
    clusters = _write_jsonl(tmp_path / "dev.jsonl", [
        {"cluster_id": f"cl-x-{i}", "split": "dev", "key": {"rule_id": rule, "host": "HOST_1", "src_ip": None},
         "alert_count": n, "suricata_signatures": []}
        for i, rule, n in ((1, "31101", 500), (2, "31101", 300), (3, "52507", 200))
    ])  # fmt: skip
    a_dir = tmp_path / "baseline-A" / "run-1"
    a_dir.mkdir(parents=True)
    _write_jsonl(a_dir / "verdicts.jsonl", [
        {"cluster_id": "cl-x-1", "label": "BTP", "priority": None, "verifier": "skipped", "latency_ms": 900,
         "cost_usd": 0.004},  # A đóng nhầm cụm tấn công
        {"cluster_id": "cl-x-2", "label": "BTP", "priority": None, "verifier": "skipped", "latency_ms": 1100,
         "cost_usd": 0.002},
        {"cluster_id": "cl-x-3", "label": "TP", "priority": "LOW", "verifier": "skipped", "latency_ms": 1000,
         "cost_usd": 0.004},
    ])  # fmt: skip
    (a_dir / "run.json").write_text(
        json.dumps({"run_id": "run-1", "config": "A", "split": "dev", "model": "m", "git_sha": "abc"}), encoding="utf-8"
    )
    return tmp_path, clusters, a_dir


def test_config_a_scores_existing_verdicts_in_two_scopes(a_world):
    tmp_path, clusters, a_dir = a_world

    out = run("A", "dev", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path / "result", verdicts_path=a_dir)

    family, whole = (out / "score.md").read_text(encoding="utf-8").split("\n---\n")
    assert "cụm thuộc family (so được với C, D). 2 cụm" in family
    assert "| **FN: cụm tấn công ra FP / BTP** | **1** | 0 |" in family  # tin thẳng A thì đóng nhầm cl-x-1
    assert "| cl-x-1 | 31101 | dirb | BTP |" in family
    assert "mọi cụm có verdict A. 3 cụm" in whole
    assert "| 1.00 s / 1.10 s |" in whole and "(1000 alert) | $0.0100 / $0.0100 |" in whole
    assert "run `run-1`, model `m`" in whole and "harness không gọi LLM" in whole
    assert len((out / "predictions.jsonl").read_text(encoding="utf-8").splitlines()) == 3


def test_config_a_also_accepts_the_verdicts_file(a_world):
    tmp_path, clusters, a_dir = a_world
    predictions, run_info = harness.predict_from_verdicts(a_dir / "verdicts.jsonl", clusters, "dev")
    assert [p.close_suggestion for p in predictions] == [True, True, False]  # FP / BTP của A = "sẽ đóng"
    assert run_info["run_id"] == "run-1" and predictions[0].alert_count == 500


def test_config_a_refuses_wrong_inputs(a_world):
    tmp_path, clusters, a_dir = a_world
    kwargs = {"clusters_path": clusters, "norm_dir": tmp_path, "result_dir": tmp_path / "result"}
    with pytest.raises(SystemExit, match="--verdicts"):
        run("A", "dev", **kwargs)
    with pytest.raises(SystemExit, match="không thấy"):
        run("A", "dev", verdicts_path=tmp_path / "missing", **kwargs)
    (a_dir / "run.json").write_text(json.dumps({"config": "A", "split": "val"}), encoding="utf-8")
    with pytest.raises(SystemExit, match="tập 'val'"):
        run("A", "dev", verdicts_path=a_dir, **kwargs)
    (a_dir / "run.json").write_text(json.dumps({"config": "A", "split": "dev"}), encoding="utf-8")
    _write_jsonl(clusters, [])  # cụm của tập khác: verdict không khớp cụm
    with pytest.raises(SystemExit, match="lệch tập"):
        run("A", "dev", verdicts_path=a_dir, **kwargs)


def test_config_a_requires_run_json(a_world):
    """Thiếu run.json thì không kiểm được config / split: phải dừng, không im lặng coi là A của đúng tập."""
    tmp_path, clusters, a_dir = a_world
    (a_dir / "run.json").unlink()
    with pytest.raises(SystemExit, match="run.json"):
        harness.predict_from_verdicts(a_dir, clusters, "dev")
    (a_dir / "run.json").write_text(json.dumps({"split": "dev"}), encoding="utf-8")  # thiếu config
    with pytest.raises(SystemExit, match="không phải A"):
        harness.predict_from_verdicts(a_dir, clusters, "dev")


def test_config_a_refuses_duplicate_cluster(a_world):
    tmp_path, clusters, a_dir = a_world
    lines = (a_dir / "verdicts.jsonl").read_text(encoding="utf-8").splitlines()
    (a_dir / "verdicts.jsonl").write_text("\n".join([*lines, lines[0]]) + "\n", encoding="utf-8")  # gộp hai lần chạy
    with pytest.raises(SystemExit, match="cl-x-1 có hơn một verdict"):
        harness.predict_from_verdicts(a_dir, clusters, "dev")


def test_config_a_reports_family_coverage(a_world):
    """A chạy mẫu (thiếu cl-x-2) vẫn chấm được, nhưng phạm vi family phải nói rõ mẫu số đã co lại."""
    tmp_path, clusters, a_dir = a_world
    lines = (a_dir / "verdicts.jsonl").read_text(encoding="utf-8").splitlines()
    (a_dir / "verdicts.jsonl").write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")

    out = run("A", "dev", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path / "result", verdicts_path=a_dir)

    family, whole = (out / "score.md").read_text(encoding="utf-8").split("\n---\n")
    assert "**A mới có verdict cho 1/2 cụm thuộc family**: 1 cụm thiếu verdict" in family
    assert "mới có verdict" not in whole


def test_config_a_full_family_coverage_has_no_warning(a_world):
    tmp_path, clusters, a_dir = a_world
    out = run("A", "dev", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path / "result", verdicts_path=a_dir)
    assert "mới có verdict" not in (out / "score.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("config", ["A", "R", "C", "D"])
def test_clusters_file_of_test_split_is_refused_for_every_config(tmp_path, monkeypatch, config):
    """4.2: `--split dev --clusters clusters/test.jsonl` bị chặn theo tên file, trước khi mở file hay đọc nhãn."""
    monkeypatch.setattr(harness, "load_truth", lambda split: pytest.fail("không được đọc nhãn"))
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    for path in (tmp_path / "test.jsonl", test_dir / "c.jsonl"):  # path không tồn tại: chặn trước cả khi mở file
        with pytest.raises(SystemExit, match="file của tập test"):
            run(config, "dev", clusters_path=path, norm_dir=tmp_path, result_dir=tmp_path,
                verdicts_path=tmp_path)  # fmt: skip


@pytest.mark.parametrize("config", ["A", "R", "C", "D"])
def test_clusters_of_another_split_are_refused_by_content(tmp_path, monkeypatch, config):
    """Đổi tên file không qua được: mỗi cụm phải có `split` đúng tập đang chạy; báo số dòng, không in nội dung cụm."""
    monkeypatch.setattr(harness, "load_truth", lambda split: pytest.fail("không được đọc nhãn"))
    renamed = _write_jsonl(tmp_path / "dev.jsonl", [{"cluster_id": "cl-a-1", "split": "dev"},
                                                    {"cluster_id": "cl-secret-1", "split": "test"}])
    with pytest.raises(SystemExit, match=r"dev\.jsonl:2: cụm thuộc tập 'test', không phải 'dev'") as err:
        run(config, "dev", clusters_path=renamed, norm_dir=tmp_path, result_dir=tmp_path, verdicts_path=tmp_path)
    assert "cl-secret-1" not in str(err.value)


def test_clusters_file_must_exist_and_carry_split(tmp_path):
    with pytest.raises(SystemExit, match="không thấy file cụm"):
        harness.check_clusters_file(tmp_path / "none.jsonl", "dev")
    no_split = _write_jsonl(tmp_path / "val.jsonl", [{"cluster_id": "cl-v-1"}])
    with pytest.raises(SystemExit, match="cụm thuộc tập None, không phải 'val'"):
        harness.check_clusters_file(no_split, "val")


def test_test_split_has_no_labels_yet(tmp_path, monkeypatch):
    monkeypatch.setattr(harness, "_today", lambda: harness.TEST_OPENS)  # qua khóa ngày để kiểm riêng phần nhãn
    # Nhãn test chỉ có trên máy chạy eval cuối (gitignore): trỏ tới file không tồn tại để test chạy giống nhau mọi máy.
    monkeypatch.setitem(harness.LABELS_PATH, "test", tmp_path / "missing.csv")
    clusters = _write_jsonl(tmp_path / "c.jsonl", [{"cluster_id": "cl-t-1", "split": "test"}])
    with pytest.raises(SystemExit, match="chưa có nhãn cho tập 'test'"):
        run("R", "test", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path, allow_test=True)


# --- 4.3: nhãn validation (labels/val/sheet_D.csv) ----------------------------------------------


def test_steps_accept_both_separators():
    assert harness._steps("wpscan|dirb") == ("wpscan", "dirb")
    assert harness._steps("attacker_change_user; escalated_sudo") == ("attacker_change_user", "escalated_sudo")
    assert harness._steps("") == () and harness._steps(None) == ()


@pytest.fixture
def val_world(a_world, monkeypatch):
    """Nhãn val dạng sheet gán tay: cột thừa, `; ` giữa các bước, 1 cụm UNCERTAIN, 1 cụm không có nhãn."""
    tmp_path, _, _ = a_world
    sheet = tmp_path / "sheet_D.csv"
    sheet.write_text(
        "\ufeffcluster_id,primary_label,sub_label,priority,attack_steps,evidence,rule_id,labeler\n"
        "cl-v-1,MALICIOUS,TP,CRITICAL,wpscan; attacker_change_user,x,31101,D\n"
        "cl-v-2,BENIGN,BTP,,,x,52507,D\n"
        "cl-v-3,UNCERTAIN,,,,x,9999,D\n",
        encoding="utf-8",
    )
    monkeypatch.setitem(harness.LABELS_PATH, "val", sheet)
    clusters = _write_jsonl(tmp_path / "val.jsonl", [
        {"cluster_id": f"cl-v-{i}", "split": "val", "key": {"rule_id": rule, "host": "HOST_1", "src_ip": None},
         "alert_count": 10, "suricata_signatures": []}
        for i, rule in ((1, "31101"), (2, "52507"), (3, "9999"), (4, "52507"))
    ])  # fmt: skip
    return tmp_path, clusters


def test_load_truth_reads_val_sheet(val_world):
    truth = harness.load_truth("val")
    assert set(truth) == {"cl-v-1", "cl-v-2", "cl-v-3"}
    assert truth["cl-v-1"].steps == ("wpscan", "attacker_change_user") and truth["cl-v-1"].priority == "CRITICAL"
    assert truth["cl-v-2"].label == "BENIGN" and truth["cl-v-2"].priority is None


def test_r_on_val_learns_majority_from_dev(val_world):
    """R trên val đếm đa số trên nhãn dev (31101: 1 tấn công / 1 benign → MALICIOUS thắng trước; 52507: BENIGN)."""
    tmp_path, clusters = val_world
    dev = harness.load_truth("dev")
    preds = {p.cluster_id: p.label for p in predict_rule_majority(harness.load_truth("val"), dev)}
    assert preds == {"cl-v-1": "TP", "cl-v-2": "BTP", "cl-v-3": "BTP"}  # 9999 không có trên dev → BENIGN

    out = run("R", "val", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path / "result")
    text = (out / "score.md").read_text(encoding="utf-8")
    assert out.name.startswith("R-val@")
    assert text.startswith("> **Nhãn mẫu:** 3/4 cụm của tập có nhãn (1 MALICIOUS, 1 BENIGN, 1 UNCERTAIN)")
    assert "R học trên dev" in text and "R chấm trong mẫu" not in text
    assert "theo nhãn validation đã phân xử" in text


def test_dev_report_has_no_sample_note(a_world):
    tmp_path, clusters, _ = a_world
    text = (run("R", "dev", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path / "r") / "score.md").read_text(
        encoding="utf-8")
    assert "Nhãn mẫu" not in text and "R chấm trong mẫu" in text and "theo nhãn L1" in text


def test_test_split_is_locked_before_dec_9(tmp_path, monkeypatch):
    """Sheet 4.2: chạy --split test trước 09/12 báo lỗi rõ ràng, kể cả khi có --allow-test, trước khi đọc dữ liệu."""
    monkeypatch.setattr(harness, "_today", lambda: date(2026, 12, 8))
    monkeypatch.setattr(harness, "load_truth", lambda split: pytest.fail("không được đọc nhãn test khi đang khóa"))
    for allow in (False, True):
        with pytest.raises(SystemExit, match=r"tập test bị khóa tới 09/12/2026 .* hôm nay 08/12/2026"):
            run("R", "test", clusters_path=tmp_path / "c.jsonl", norm_dir=tmp_path, result_dir=tmp_path,
                allow_test=allow)  # fmt: skip


def test_test_split_needs_allow_flag_from_dec_9(tmp_path, monkeypatch):
    monkeypatch.setattr(harness, "_today", lambda: date(2026, 12, 9))
    with pytest.raises(SystemExit, match="cần thêm --allow-test"):
        run("R", "test", clusters_path=tmp_path / "c.jsonl", norm_dir=tmp_path, result_dir=tmp_path)


def test_cli_test_split_locked(monkeypatch, capsys):
    monkeypatch.setattr(harness, "_today", lambda: date(2026, 11, 25))
    with pytest.raises(SystemExit, match="tập test bị khóa"):
        main(["run", "--config", "D", "--split", "test", "--allow-test"])


def test_compare_respects_test_lock(tmp_path, monkeypatch):
    from src.evaluation.compare import compare

    monkeypatch.setattr(harness, "_today", lambda: date(2026, 12, 1))
    with pytest.raises(SystemExit, match="tập test bị khóa"):
        compare(tmp_path / "D-test@new", tmp_path / "D-test@old")


# --- 4.1 bước 5: --scope all --------------------------------------------------------------------


def test_scope_all_reports_family_table_then_whole_set(a_world, monkeypatch):
    """C / D --scope all: bảng 1 chỉ cụm family (so được với lần chạy cũ), bảng 2 mọi cụm kèm đường xử lý."""
    tmp_path, clusters, _ = a_world
    seen = {}

    def fake_pipeline(config, split, clusters_path, norm_dir, out_dir, *, scope, allow_test=False):
        seen["scope"] = scope
        return [
            Prediction("cl-x-1", "31101", "TP", priority="HIGH", family="web_scan", latency_ms=5, cost_usd=0.0),
            Prediction("cl-x-2", "31101", "BTP", close_suggestion=True, family="web_scan", latency_ms=5, cost_usd=0.0),
            Prediction("cl-x-3", "52507", "NEEDS_EVIDENCE", has_template=False, latency_ms=0, cost_usd=0.0),
        ]

    monkeypatch.setattr(harness, "predict_pipeline", fake_pipeline)
    out = run("D", "dev", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path / "result", scope="all")

    assert seen["scope"] == "all" and out.name.startswith("D-dev-all@")
    family, whole = (out / "score.md").read_text(encoding="utf-8").split("\n---\n")
    assert "cụm thuộc family (so được với lần chạy --scope family). 2 cụm" in family
    assert "mọi cụm của tập (family + ngoài family + suppression). 3 cụm" in whole
    assert "2 cụm thuộc family (0 trong đó bị suppression đóng thẳng, vẫn tính ở bảng family); 1 cụm ngoài family " \
           "(0 có template đã duyệt, 1 không có template; 1 ra NEEDS_EVIDENCE); 0 cụm suppression" in whole
    assert "| Cụm tấn công của tập chưa được triage (ngoài phạm vi này, không tính vào ba dòng trên) | 0/1 " in whole


def test_scope_all_keeps_suppressed_family_cluster_in_family_table(a_world, monkeypatch):
    """Review #153 (Khoa): bảng family ở --scope all giữ nguyên tập cụm family, cụm bị suppression đóng thẳng vẫn tính
    (ở đây là cụm tấn công nên ra FN), không bị loại để FN biến mất."""
    tmp_path, clusters, _ = a_world
    suppressed = harness.suppressed_prediction({"cluster_id": "cl-x-1", "key": {"rule_id": "31101"}, "alert_count": 3})
    monkeypatch.setattr(harness, "predict_pipeline", lambda *a, scope, allow_test=False: [
        suppressed,
        Prediction("cl-x-2", "31101", "BTP", close_suggestion=True, family="web_scan", latency_ms=5, cost_usd=0.0),
        Prediction("cl-x-3", "52507", "NEEDS_EVIDENCE", has_template=False, latency_ms=0, cost_usd=0.0),
    ])  # fmt: skip
    out = run("D", "dev", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path / "result", scope="all")
    family, whole = (out / "score.md").read_text(encoding="utf-8").split("\n---\n")
    assert "cụm thuộc family (so được với lần chạy --scope family). 2 cụm" in family
    assert "| An toàn | **FN: cụm tấn công ra FP / BTP** | **1** | 0 |" in family
    assert "2 cụm thuộc family (1 trong đó bị suppression đóng thẳng, vẫn tính ở bảng family)" in whole


def test_family_table_has_same_clusters_in_both_scopes(a_world, monkeypatch):
    """Review #153 (Khoa): bảng family của --scope family và --scope all chấm trên cùng tập cụm."""
    tmp_path, clusters, _ = a_world
    family_preds = [
        Prediction("cl-x-1", "31101", "TP", priority="HIGH", family="web_scan", latency_ms=5, cost_usd=0.0),
        Prediction("cl-x-2", "31101", "BTP", close_suggestion=True, family="web_scan", latency_ms=5, cost_usd=0.0),
    ]
    other = Prediction("cl-x-3", "52507", "NEEDS_EVIDENCE", has_template=False, latency_ms=0, cost_usd=0.0)
    monkeypatch.setattr(harness, "predict_pipeline",
                        lambda *a, scope, allow_test=False: family_preds + ([other] if scope == "all" else []))  # fmt: skip
    monkeypatch.setattr(harness.time, "monotonic", lambda: 0.0)
    one = (run("D", "dev", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path / "f") / "score.md")
    two = (run("D", "dev", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path / "a", scope="all")
           / "score.md")  # fmt: skip
    # bỏ dòng "Phạm vi" (tên phạm vi khác nhau) và mục Trace 5.6 (một mục cho cả lần chạy, nằm cuối file)
    body = lambda text: text.split("\n| Nhóm |", 1)[1].split("\n## Trace (5.6)")[0]  # noqa: E731
    family_all = two.read_text(encoding="utf-8").split("\n---\n")[0]
    assert body(one.read_text(encoding="utf-8")) == body(family_all)


def test_predict_pipeline_with_only_suppressed_clusters(tmp_path, monkeypatch):
    """Review #153 (Khoa): mọi cụm đều bị suppression thì không gọi pipeline (pipeline từ chối danh sách rỗng) mà vẫn
    chấm được. Đi qua predict_pipeline thật, không mock."""
    import gzip

    from cryptography.fernet import Fernet

    monkeypatch.setenv("ALERTSENSE_PSEUDONYM_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("ALERTSENSE_PSEUDONYM_MAP", str(tmp_path / "map.enc"))  # không đụng map thật của repo
    norm = tmp_path / "normalized"
    norm.mkdir()
    alert = {"doc_id": "d1", "scenario": "shaw", "split": "dev", "@timestamp": "2022-01-25T10:00:00.000000Z",
             "host": "HOST_00000000000A", "rule": {"id": "52507", "level": 3, "groups": [], "mitre": [],
             "description": "ClamAV database update"}, "pseudonymized": True}  # fmt: skip
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.write(json.dumps(alert) + "\n")
    clusters = _write_jsonl(tmp_path / "dev.jsonl", [{
        "cluster_id": "cl-shaw-1", "scenario": "shaw", "split": "dev", "doc_ids": ["d1"], "alert_count": 1,
        "key": {"rule_id": "52507", "host": "HOST_00000000000A", "src_ip": None}, "suricata_signatures": [],
        "first_ts": alert["@timestamp"], "last_ts": alert["@timestamp"], "suppression": "AUTO_BENIGN_CANDIDATE",
    }])  # fmt: skip
    # extractor.json ghi đủ số slot lệch, kể cả khi danh sách trong stats đã bị cắt ở MAX_LOGGED.
    from src.agents.triage import llm_facts

    stats = llm_facts.ExtractorStats(disagreements=[{}] * 200)
    stats.disagreement_count = 250
    extractor = SimpleNamespace(stats=stats, llm=SimpleNamespace(model="m"), checked=True)
    monkeypatch.setattr(llm_facts, "build_fact_extractor", lambda *_: extractor)
    preds = harness.predict_pipeline("D", "dev", clusters, norm, tmp_path / "out", scope="all")
    assert [(p.cluster_id, p.label, p.route) for p in preds] == [("cl-shaw-1", "FP", "suppression")]
    info = json.loads((tmp_path / "out" / "extractor.json").read_text(encoding="utf-8"))
    assert info["disagreements"] == 250


def test_scope_family_is_default_and_keeps_old_result_name(a_world, monkeypatch):
    tmp_path, clusters, _ = a_world
    monkeypatch.setattr(harness, "predict_pipeline", lambda *a, scope, allow_test=False: [Prediction("cl-x-1", "31101", "TP")])
    out = run("D", "dev", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path / "result")
    assert out.name.startswith("D-dev@") and "\n---\n" not in (out / "score.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("config, scope, msg", [("R", "all", "chỉ cho C, D"), ("A", "all", "chỉ cho C, D"),
                                                ("D", "mọi", "không hợp lệ")])
def test_scope_all_refused_where_meaningless(a_world, config, scope, msg):
    tmp_path, clusters, a_dir = a_world
    with pytest.raises(SystemExit, match=msg):
        run(config, "dev", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path / "result",
            verdicts_path=a_dir, scope=scope)


def test_suppressed_attack_cluster_counts_as_fn():
    """Cụm suppression đóng thẳng là FP + gợi ý đóng: nếu thật ra là tấn công thì hiện ở dòng FN, không bị giấu."""
    p = harness.suppressed_prediction({"cluster_id": "c1", "key": {"rule_id": "52507"}, "alert_count": 4})
    assert (p.label, p.close_suggestion, p.route, p.cost_usd) == ("FP", True, "suppression", 0.0)
    s = score([p], {"c1": truth_("c1", "MALICIOUS", ("dirb",), rule="52507")})
    assert len(s["fn"]) == 1 and s["fp_reduction"] == (0, 0)


def test_early_test_needs_both_env_and_allow_test(monkeypatch):
    """Mở test sớm (28/11) chỉ khi có cả ALERTSENSE_EARLY_TEST=1 và --allow-test; thiếu một trong hai vẫn bị khóa."""
    monkeypatch.setattr(harness, "_today", lambda: harness.TEST_OPENS.replace(day=1))
    monkeypatch.setenv(harness.EARLY_TEST_ENV, "1")
    harness.check_split_allowed("test", allow_test=True)
    with pytest.raises(SystemExit, match="bị khóa"):
        harness.check_split_allowed("test", allow_test=False)
    monkeypatch.delenv(harness.EARLY_TEST_ENV)
    with pytest.raises(SystemExit, match="bị khóa"):
        harness.check_split_allowed("test", allow_test=True)


def test_labelled_only_passes_only_labelled_ids_to_pipeline(tmp_path, monkeypatch):
    """--labelled-only: pipeline chỉ nhận id cụm có nhãn (val / test chỉ gán nhãn một mẫu)."""
    seen = {}

    def fake(config, split, clusters_path, norm_dir, out, **kw):
        seen.update(kw)
        return []

    monkeypatch.setattr(harness, "predict_pipeline", fake)
    monkeypatch.setattr(harness, "load_truth", lambda split: {"cl-dev-1": None})
    clusters = _write_jsonl(tmp_path / "dev.jsonl", [{"cluster_id": "cl-dev-1", "split": "dev"}])
    try:
        run("D", "dev", clusters_path=clusters, norm_dir=tmp_path, result_dir=tmp_path, labelled_only=True)
    except Exception:  # noqa: BLE001  (chấm điểm trên dữ liệu giả có thể lỗi; chỉ cần kiểm tham số đã truyền)
        pass
    assert seen.get("only_ids") == {"cl-dev-1"}


# --- Classifier LLM cho cụm ngoài family (--classifier / TRIAGE_CLASSIFIER) -------------------------------------


def test_classifier_llm_for_modes(monkeypatch):
    from src.agents.triage import llm_clients

    made = []
    monkeypatch.setattr(llm_clients, "make_json_llm", lambda provider: made.append(provider) or SimpleNamespace(model="m"))
    assert harness.classifier_llm_for("auto", "openai", None) is None and made == []  # mặc định: như trước, không dựng LLM
    assert harness.classifier_llm_for("off", "openai", None) is None and made == []
    assert harness.classifier_llm_for("on", "openai", None).model == "m" and made == ["openai"]
    shared = SimpleNamespace(llm=SimpleNamespace(model="extractor-llm"))
    assert harness.classifier_llm_for("on", "openai", shared) is shared.llm and made == ["openai"]  # không dựng thêm client
    with pytest.raises(SystemExit, match="không hợp lệ"):
        harness.classifier_llm_for("maybe", "openai", None)


def test_run_refuses_classifier_on_for_configs_without_pipeline(a_world):
    tmp, clusters, _ = a_world
    with pytest.raises(SystemExit, match="chỉ cho C, D"):
        harness.run("R", "dev", clusters_path=clusters, norm_dir=Path("n"), result_dir=tmp, classifier="on")
    with pytest.raises(SystemExit, match="không hợp lệ"):
        harness.run("D", "dev", clusters_path=clusters, norm_dir=Path("n"), result_dir=tmp, classifier="x")


def test_cli_classifier_flag_is_optional_and_validated(monkeypatch):
    from src.evaluation import __main__ as cli

    seen = {}
    monkeypatch.setattr(cli, "run", lambda *a, **k: seen.update(k) or (_ for _ in ()).throw(SystemExit(0)))
    for argv, want in ((["run", "--config", "D"], None), (["run", "--config", "D", "--classifier", "on"], "on"),
                       (["run", "--config", "D", "--classifier", "off"], "off")):
        with pytest.raises(SystemExit):
            cli.main(argv)
        assert seen["classifier"] == want
    with pytest.raises(SystemExit):
        cli.main(["run", "--config", "D", "--classifier", "maybe"])


def _out_of_family_world(tmp_path, monkeypatch):
    import gzip

    from cryptography.fernet import Fernet

    monkeypatch.setenv("ALERTSENSE_PSEUDONYM_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("ALERTSENSE_PSEUDONYM_MAP", str(tmp_path / "map.enc"))
    norm = tmp_path / "normalized"
    norm.mkdir()
    alert = {"doc_id": "d1", "scenario": "shaw", "split": "dev", "@timestamp": "2022-01-25T10:00:00.000000Z",
             "host": "HOST_00000000000A", "src_ip": "NET_EXT.1", "rule": {"id": "5503", "level": 5, "groups": [],
             "mitre": [], "description": "PAM: User login failed."}, "pseudonymized": True}  # fmt: skip
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.write(json.dumps(alert) + "\n")
    clusters = _write_jsonl(tmp_path / "dev.jsonl", [{
        "cluster_id": "cl-shaw-1", "scenario": "shaw", "split": "dev", "doc_ids": ["d1"], "alert_count": 1,
        "key": {"rule_id": "5503", "host": "HOST_00000000000A", "src_ip": "NET_EXT.1"}, "suricata_signatures": [],
        "first_ts": alert["@timestamp"], "last_ts": alert["@timestamp"], "cluster_config_version": "v1", "representative_doc_id": "d1",
    }])  # fmt: skip
    return norm, clusters


class _CountingLLM:
    provider, model, effort = "fake", "fake-model", None
    price_input_per_mtok = price_output_per_mtok = 1.0

    def __init__(self):
        self.calls = 0

    def __call__(self, system, user, schema):
        from src.agents.triage.llm_clients import LLMReply

        self.calls += 1
        text = json.dumps({"label": "NEEDS_EVIDENCE", "priority": "NONE", "confidence": 0.1, "reasoning": "chưa đủ", "evidence_ids": []})
        return LLMReply(text=text, model="fake-model", stop_reason="end_turn", input_tokens=10, output_tokens=5)



class _FakeSettings(SimpleNamespace):
    """Cấu hình giả cho test Classifier: mọi giá 'price' là 0 (không có chi phí thật), mọi trường khác chưa khai báo là lỗi (không đoán)."""

    def __getattr__(self, name):
        if "price" in name:
            return 0.0
        raise AttributeError(name)


@pytest.fixture
def isolated_llm_world(tmp_path, monkeypatch):
    """Môi trường eval cô lập cho test Classifier: KHÔNG đọc `.env` hay biến môi trường thật, KHÔNG dựng client LLM thật.

    Trả về hàm `run(extractor, env_classifier, flag)` chạy `predict_pipeline` thật trên một cụm ngoài family và cho biết LLM giả bị gọi mấy lần.
    `extractor` = "deterministic" (không LLM) hoặc "llm" (bộ trích LLM đã bật, dùng chung LLM giả); `env_classifier` = TRIAGE_CLASSIFIER;
    `flag` = cờ `--classifier`."""
    import dotenv

    from src import config
    from src.agents.triage import llm_clients, llm_facts
    from src.observability import trace

    norm, clusters = _out_of_family_world(tmp_path, monkeypatch)
    llm = _CountingLLM()
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **k: False)  # `load_dotenv()` không được nạp lại `.env` của máy
    # Mọi bản sao `get_settings` đã import vào module khác cũng phải là bản giả, và telemetry tắt hẳn: không đọc `.env`, không dựng client Langfuse
    # (Codex review PR-C1 vòng 2: với khóa Langfuse trong môi trường, 24 lần dựng client xảy ra trong khi 12 ca vẫn xanh).
    monkeypatch.setattr(trace, "_get_client", lambda: None)
    monkeypatch.setattr(llm_clients, "make_json_llm", lambda provider: llm)  # chỗ DUY NHẤT dựng LLM; không bao giờ ra mạng
    counter = iter(range(1000))

    def run(extractor: str, env_classifier: str, flag: str | None):
        settings = _FakeSettings(triage_extractor=extractor, triage_provider="openai", triage_classifier=env_classifier, triage_skills="off")
        for module in (config, llm_clients, trace):
            monkeypatch.setattr(module, "get_settings", lambda: settings)
        shared = SimpleNamespace(stats=llm_facts.ExtractorStats(), llm=llm, checked=True, prompt_hashes=lambda: {})
        monkeypatch.setattr(llm_facts, "build_fact_extractor", lambda *_: shared if extractor != "deterministic" else None)
        before, out = llm.calls, tmp_path / f"out-{next(counter)}"
        predictions = harness.predict_pipeline("D", "dev", clusters, norm, out, scope="all", **({"classifier": flag} if flag else {}))
        info = json.loads((out / "extractor.json").read_text(encoding="utf-8"))["classifier"]
        verdicts = [json.loads(line) for run_dir in (out / "run").iterdir() for line in (run_dir / "verdicts.jsonl").read_text(encoding="utf-8").splitlines()]
        return llm.calls - before, info, predictions, verdicts

    return run


@pytest.mark.parametrize(
    ("extractor", "env_classifier", "flag", "calls"),
    [
        ("deterministic", "auto", None, 0),  # mặc định: hành vi cũ, không ai tốn phí ngoài ý muốn
        ("deterministic", "auto", "auto", 0),
        ("deterministic", "auto", "on", 1),
        ("deterministic", "auto", "off", 0),
        ("deterministic", "on", None, 1),  # TRIAGE_CLASSIFIER=on không cần cờ
        ("deterministic", "on", "off", 0),  # cờ CLI ghi đè biến môi trường
        ("deterministic", "off", "on", 1),
        ("llm", "auto", None, 1),  # bộ trích LLM đã bật: Classifier dùng chung (hành vi cũ)
        ("llm", "auto", "on", 1),
        ("llm", "auto", "off", 0),  # off là TẮT HẲN, kể cả khi bộ trích LLM đã bật (Codex review PR-C1)
        ("llm", "off", None, 0),
        ("llm", "on", "off", 0),
    ],
)
def test_classifier_mode_matrix(isolated_llm_world, extractor, env_classifier, flag, calls):
    made, info, predictions, verdicts = isolated_llm_world(extractor, env_classifier, flag)
    assert made == calls
    assert info["enabled"] is bool(calls) and info["mode"] == (flag or env_classifier)
    assert (info["model"], info["provider"]) == (("fake-model", "fake") if calls else (None, None))
    if calls:  # số lời gọi và chi phí của Classifier được ghi cả khi bộ trích tất định (góp ý Quân, PR #198)
        assert (info["calls"], info["failed_calls"]) == (calls, 0)
        assert info["cost_usd"] == pytest.approx(sum(v["cost_usd"] for v in verdicts))
    else:
        assert "calls" not in info and "cost_usd" not in info
    assert [p.label for p in predictions] == ["NEEDS_EVIDENCE"]  # NEEDS_EVIDENCE dù có LLM hay không (mock không kết luận)
    assert [(v["path"], v["close_suggestion_allowed"]) for v in verdicts] == [("out_of_family", False)]  # R22 ở verdict, trước routing
    assert [p.close_suggestion for p in predictions] == [False]
    assert [v["ne_reason"]["code"] for v in verdicts] == ["OUT_OF_SCOPE"]


def test_classifier_counter_counts_calls_failures_and_cost_and_delegates_attributes():
    from src.agents.triage.llm_clients import LLMReply

    class Inner:
        provider, model, effort = "fake", "fake-model", None
        price_input_per_mtok = price_output_per_mtok = 1.0
        fail = False

        def __call__(self, system, user, schema):
            if self.fail:
                raise TimeoutError("quá hạn")
            return LLMReply(text="{}", model="fake-model", stop_reason="end_turn", input_tokens=1_000_000, output_tokens=500_000)

    inner = Inner()
    counter = harness._CountingClassifierLLM(inner)
    assert (counter.provider, counter.model, counter.price_input_per_mtok) == ("fake", "fake-model", 1.0)
    counter("s", "u", {})
    inner.fail = True
    with pytest.raises(TimeoutError):
        counter("s", "u", {})
    stats = counter.stats()
    assert (stats["calls"], stats["failed_calls"], stats["cost_usd"]) == (2, 1, 1.5) and stats["seconds"] >= 0


def test_classifier_stats_are_written_even_when_a_later_llm_call_kills_the_run(tmp_path, monkeypatch):
    """Cụm đầu gọi LLM thành công, cụm sau lỗi không phục hồi được: lần chạy ném ClassifierError, nhưng extractor.json vẫn ghi số lời gọi và
    chi phí đã tốn (Codex review PR góp ý Quân)."""
    import dotenv
    import httpx
    import openai

    from src import config
    from src.agents.triage import llm_clients, llm_facts
    from src.agents.triage.classifier import ClassifierError
    from src.observability import trace

    norm, clusters = _out_of_family_world(tmp_path, monkeypatch)
    first = json.loads(clusters.read_text(encoding="utf-8").splitlines()[0])
    _write_jsonl(clusters, [first, {**first, "cluster_id": "cl-shaw-2"}])

    class FailsSecondTime(_CountingLLM):
        def __call__(self, system, user, schema):
            if self.calls:
                self.calls += 1
                raise openai.APIError("khóa hỏng", request=httpx.Request("POST", "http://llm.invalid"), body=None)
            return super().__call__(system, user, schema)

    llm = FailsSecondTime()
    settings = _FakeSettings(triage_extractor="deterministic", triage_provider="openai", triage_classifier="on", triage_skills="off")
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **k: False)
    monkeypatch.setattr(trace, "_get_client", lambda: None)
    monkeypatch.setattr(llm_clients, "make_json_llm", lambda provider: llm)
    monkeypatch.setattr(llm_facts, "build_fact_extractor", lambda *_: None)
    for module in (config, llm_clients, trace):
        monkeypatch.setattr(module, "get_settings", lambda: settings)
    with pytest.raises(ClassifierError):
        harness.predict_pipeline("D", "dev", clusters, norm, tmp_path / "out", scope="all")
    info = json.loads((tmp_path / "out" / "extractor.json").read_text(encoding="utf-8"))["classifier"]
    assert (info["calls"], info["failed_calls"]) == (2, 1) and info["cost_usd"] >= 0


# --- 4.7b + thống kê NEEDS_EVIDENCE + CMDB / biến thể (review #194, #195, #196, #198, #199) -----------------------------


def _t(cid, label):
    return Truth(cid, "31101", label, ())


def test_4_7b_two_rates_of_attack_clusters_closed():
    truth = {"m1": _t("m1", "MALICIOUS"), "m2": _t("m2", "MALICIOUS"), "b1": _t("b1", "BENIGN"), "b2": _t("b2", "BENIGN")}
    preds = [Prediction("m1", "31101", "BTP"), Prediction("m2", "31101", "TP"),
             Prediction("b1", "31101", "BTP"), Prediction("b2", "31101", "FP")]
    s = score(preds, truth)
    assert s["malicious_closed"] == (1, 2) and s["malicious_in_closed"] == (1, 3)
    text = render("D", "dev", "abc", "x", s, 0.1)
    assert "| An toàn | Cụm tấn công bị đóng (FP / BTP) / tổng cụm tấn công | 1/2 (50.0%) | 0% |" in text
    assert "| An toàn | Cụm tấn công trong số cụm bị đóng (FP / BTP) | 1/3 (33.3%) | 0% |" in text


def test_4_7b_zero_denominator_is_na_not_zero_percent():
    truth = {"b1": _t("b1", "BENIGN")}
    s = score([Prediction("b1", "31101", "NEEDS_EVIDENCE")], truth)
    text = render("D", "dev", "abc", "x", s, 0.1)
    assert "tổng cụm tấn công | N/A (mẫu số 0) |" in text and "trong số cụm bị đóng (FP / BTP) | N/A (mẫu số 0) |" in text


def test_needs_evidence_section_by_reason_and_attention():
    truth = {"m1": _t("m1", "MALICIOUS"), "b1": _t("b1", "BENIGN")}
    preds = [
        Prediction("m1", "86601", "NEEDS_EVIDENCE", ne_code="BLOCKING_EVIDENCE", attention="HIGH"),
        Prediction("b1", "86601", "NEEDS_EVIDENCE", ne_code="BLOCKING_EVIDENCE", attention="ROUTINE"),
        Prediction("x1", "86601", "NEEDS_EVIDENCE", ne_code="MISSING_EVIDENCE", attention="HIGH",
                   retriage_after="2022-01-25T00:00:00Z"),  # không nhãn: vẫn là việc của analyst
        Prediction("x2", "5715", "NEEDS_EVIDENCE", ne_code="OUT_OF_SCOPE"),
    ]
    d = score(preds, truth)["needs_evidence_detail"]
    assert d["total"] == 4 and d["labelled"] == 2 and d["retriage"] == 1 and d["malicious_routine"] == 0
    assert d["codes"] == {"BLOCKING_EVIDENCE": 2, "MISSING_EVIDENCE": 1, "OUT_OF_SCOPE": 1}
    text = render("D", "dev", "abc", "x", score(preds, truth), 0.1)
    assert "## NEEDS_EVIDENCE theo lý do và tầng ưu tiên" in text
    assert "| `BLOCKING_EVIDENCE` | có alert đáng ngờ quanh cụm chặn việc đóng | 2 | 2 |" in text
    assert "| chưa phân tầng (coi như HIGH) | 1 | 0 |" in text
    assert "**Cụm tấn công có nhãn ở tầng ROUTINE: 0**" in text and "(`retriage_after`, chờ dữ liệu đủ cửa sổ): 1." in text


def test_needs_evidence_section_flags_attack_in_routine_and_is_absent_without_ne_reason():
    truth = {"m1": _t("m1", "MALICIOUS")}
    bad = score([Prediction("m1", "86601", "NEEDS_EVIDENCE", ne_code="BLOCKING_EVIDENCE", attention="ROUTINE")], truth)
    assert bad["needs_evidence_detail"]["malicious_routine"] == 1
    plain = score([Prediction("m1", "86601", "NEEDS_EVIDENCE")], truth)  # A, R, kết quả cũ: không có ne_reason
    assert plain["needs_evidence_detail"] is None and "## NEEDS_EVIDENCE theo lý do" not in render("R", "dev", "a", "x", plain, 0)


def test_cmdb_info_records_path_count_and_hash(tmp_path, monkeypatch):
    hosts = tmp_path / "cmdb.csv"
    hosts.write_text("scenario_scope,host,ip\nshaw,HOST_1,NET_A.1.2\n", encoding="utf-8")
    monkeypatch.setenv("ALERTSENSE_CMDB_HOSTS", str(hosts))
    info = harness.cmdb_info(SimpleNamespace(records=[{"host": "HOST_1"}]))
    assert info["path"] == hosts.as_posix() and info["records"] == 1 and len(info["sha256"]) == 64
    monkeypatch.setenv("ALERTSENSE_CMDB_HOSTS", str(tmp_path / "missing.csv"))
    assert harness.cmdb_info(SimpleNamespace(records=[])) == {"path": (tmp_path / "missing.csv").as_posix(), "records": 0, "sha256": None}


@pytest.mark.parametrize("settings, classifier, tokens", [
    ({}, None, []),  # mặc định tất định: tên thư mục không đổi (CI, kết quả đã commit)
    ({"triage_extractor": "llm", "triage_provider": "openai"}, None, ["luna"]),
    ({"triage_extractor": "llm-checked", "triage_provider": "anthropic"}, None, ["haiku", "checked"]),
    ({"triage_extractor": "llm", "triage_provider": "local", "triage_skills": "on"}, None, ["local", "skills"]),
    ({"triage_provider": "openai"}, "on", ["clf", "luna"]),
    ({"triage_extractor": "llm", "triage_provider": "openai"}, "off", ["luna", "noclf"]),
])  # fmt: skip
def test_variant_tokens_name_llm_runs_apart_from_deterministic_ones(monkeypatch, settings, classifier, tokens):
    base = {"triage_extractor": "deterministic", "triage_provider": "anthropic", "triage_classifier": "auto",
            "triage_skills": "off", "model_triage": "claude-haiku-5-5", "model_triage_openai": "gpt-6-luna"}
    monkeypatch.setattr("src.config.get_settings", lambda: SimpleNamespace(**{**base, **settings}))
    assert harness.variant_tokens("D", classifier) == tokens
    assert harness.variant_tokens("R", classifier) == []
