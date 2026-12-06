"""demo.py: đối chiếu nhãn L1, bảng demo và --sweep (dùng lại môi trường giả của test_pipeline)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from src.agents.triage import demo
from src.agents.triage.demo import FALSE_ALARM, MISSED, OK, OPEN, judge, load_l1, render_table
from tests.test_triage.test_pipeline import CLUSTERS, OTHER, PE_BTP, PE_TP, WS_BENIGN, WS_CLUSTER, cmdb_env, make_env  # noqa: F401

L1_COLUMNS = ["cluster_id", "primary_label", "mixed"]
L1 = {WS_CLUSTER: "MALICIOUS", WS_BENIGN: "BENIGN", PE_TP: "MALICIOUS", PE_BTP: "BENIGN"}
DEMO = [("ws tp", WS_CLUSTER), ("ws btp", WS_BENIGN), ("pe tp", PE_TP), ("pe btp", PE_BTP), ("chưa chọn", None)]


def _l1(overrides: dict[str, str] | None = None) -> dict[str, dict[str, str]]:
    labels = {**L1, **(overrides or {})}
    return {cid: {"cluster_id": cid, "primary_label": lab, "mixed": "no"} for cid, lab in labels.items()}


@pytest.mark.parametrize(
    ("label", "l1", "expected"),
    [
        ("TP", "MALICIOUS", OK), ("NEEDS_EVIDENCE", "MALICIOUS", OPEN),
        ("BTP", "MALICIOUS", MISSED), ("FP", "MALICIOUS", MISSED),
        ("BTP", "BENIGN", OK), ("NEEDS_EVIDENCE", "BENIGN", OK), ("TP", "BENIGN", FALSE_ALARM),
    ],
)
def test_judge_directions(label, l1, expected) -> None:
    assert judge({"label": label}, {"primary_label": l1}) == expected


def test_judge_without_l1_label_does_not_guess() -> None:
    assert judge({"label": "TP"}, None) == "không có nhãn L1"


def test_load_l1_reads_by_cluster_id(tmp_path) -> None:
    path = tmp_path / "l1.csv"
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, L1_COLUMNS)
        writer.writeheader()
        writer.writerow({"cluster_id": "cl-shaw-1", "primary_label": "BENIGN", "mixed": "no"})
    assert load_l1(path)["cl-shaw-1"]["primary_label"] == "BENIGN"


def test_render_table_aligns_columns() -> None:
    text = render_table([["a", "bbb"], ["cccc", "d"]], ["H1", "H2"])
    assert text.splitlines() == ["H1    H2", "----  ---", "a     bbb", "cccc  d"]


def test_demo_table_lists_every_chosen_case_and_reports_the_unchosen(cmdb_env) -> None:  # noqa: F811
    table, output, unchosen = demo.run_demo(make_env(cmdb_env), _l1(), demo=DEMO)
    assert unchosen == ["chưa chọn"] and output is not None and len(output.verdicts) == 4
    rows = [line.split() for line in table.splitlines()[2:]]
    assert [r[-1] for r in rows] == [OK] * 4  # TP, BTP, TP, BTP đều khớp L1
    assert "TP" in table and "BTP" in table and "CRITICAL" in table and "HIGH" in table


def test_demo_with_no_chosen_cluster_is_not_an_error(cmdb_env) -> None:  # noqa: F811
    table, output, unchosen = demo.run_demo(make_env(cmdb_env), _l1(), demo=[("a", None)])
    assert output is None and unchosen == ["a"] and "chưa chọn" in table


def test_sweep_covers_only_clusters_in_a_family(cmdb_env) -> None:  # noqa: F811
    report, dangerous = demo.run_sweep(make_env(cmdb_env), list(CLUSTERS.values()), _l1())
    assert not dangerous and OTHER not in report  # 5503 ngoài family nên không chạy
    assert "4 cụm thuộc family" in report and "không có cụm sai chiều nguy hiểm" in report


def test_sweep_flags_a_malicious_cluster_that_would_be_closed(cmdb_env) -> None:  # noqa: F811
    """L1 nói WS_BENIGN là tấn công mà pipeline ra BTP (gợi ý đóng): đây là sai chiều nguy hiểm nhất."""
    report, dangerous = demo.run_sweep(make_env(cmdb_env), list(CLUSTERS.values()), _l1({WS_BENIGN: "MALICIOUS"}))
    assert dangerous and "SAI CHIỀU NGUY HIỂM" in report and MISSED in report and WS_BENIGN in report


def test_sweep_flags_a_false_alarm(cmdb_env) -> None:  # noqa: F811
    report, dangerous = demo.run_sweep(make_env(cmdb_env), list(CLUSTERS.values()), _l1({WS_CLUSTER: "BENIGN"}))
    assert dangerous and FALSE_ALARM in report


def _files(tmp_path: Path) -> list[str]:
    clusters = tmp_path / "clusters.jsonl"
    clusters.write_text("\n".join(json.dumps(c) for c in CLUSTERS.values()) + "\n", encoding="utf-8")
    l1 = tmp_path / "l1.csv"
    with l1.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, L1_COLUMNS)
        writer.writeheader()
        writer.writerows({k: row[k] for k in L1_COLUMNS} for row in _l1().values())
    return ["--clusters", str(clusters), "--l1", str(l1), "--no-write"]


def test_main_prints_compression_table_and_unchosen(cmdb_env, tmp_path, capsys, monkeypatch) -> None:  # noqa: F811
    monkeypatch.setattr(demo, "DEMO_CLUSTERS", DEMO)
    code = demo.main(_files(tmp_path), env_factory=lambda a: make_env(cmdb_env))
    out = capsys.readouterr().out
    assert code == 0 and "alert → 5 cụm" in out and "Chưa chọn cụm cho: chưa chọn" in out and OK in out


def test_main_strict_fails_while_a_case_is_unchosen(cmdb_env, tmp_path, monkeypatch) -> None:  # noqa: F811
    monkeypatch.setattr(demo, "DEMO_CLUSTERS", DEMO)
    assert demo.main([*_files(tmp_path), "--strict"], env_factory=lambda a: make_env(cmdb_env)) == 1


def test_main_sweep_exit_code_follows_danger(cmdb_env, tmp_path, capsys) -> None:  # noqa: F811
    assert demo.main([*_files(tmp_path), "--sweep"], env_factory=lambda a: make_env(cmdb_env)) == 0
    assert "không có cụm sai chiều nguy hiểm" in capsys.readouterr().out


def test_main_reports_missing_files_as_an_error(cmdb_env, tmp_path, capsys) -> None:  # noqa: F811
    code = demo.main(["--l1", str(tmp_path / "khong_co.csv"), "--no-write"], env_factory=lambda a: make_env(cmdb_env))
    assert code == 1 and "Lỗi" in capsys.readouterr().err
