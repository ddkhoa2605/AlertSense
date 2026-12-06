"""compare (task 4.2): so hai lần chạy, chặn khi recall giảm, cụm tấn công TP bị lật thành FP / BTP, hoặc cụm tấn công chưa đóng bị đóng."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.evaluation import harness
from src.evaluation.__main__ import main
from src.evaluation.compare import compare, run_compare

LABELS = (
    "cluster_id,rule_id,primary_label,attack_steps\n"
    "m1,31101,MALICIOUS,dirb\nm2,31101,MALICIOUS,dirb\nm3,5402,MALICIOUS,escalated_sudo_command\n"
    "b1,31101,BENIGN,\nb2,5501,BENIGN,\n"
)
BASE = {"m1": "TP", "m2": "TP", "m3": "NEEDS_EVIDENCE", "b1": "BTP", "b2": "BTP"}


@pytest.fixture
def labels(tmp_path, monkeypatch):
    path = tmp_path / "l1.csv"
    path.write_text(LABELS, encoding="utf-8")
    monkeypatch.setitem(harness.LABELS_PATH, "dev", path)
    return tmp_path


def _result(root, name, verdicts, prompt_hashes=None):
    d = root / name
    d.mkdir(parents=True)
    with (d / "predictions.jsonl").open("w", encoding="utf-8") as f:
        for cid, label in verdicts.items():
            f.write(json.dumps({"cluster_id": cid, "rule_id": "31101", "label": label}) + "\n")
    if prompt_hashes is not None:
        (d / "run").mkdir()
        (d / "run" / "run.json").write_text(json.dumps({"prompt_hashes": prompt_hashes}), encoding="utf-8")
    return d


def test_same_verdicts_is_not_a_regression(labels):
    old, new = _result(labels, "D-dev@old", BASE), _result(labels, "D-dev@new", BASE)

    out, c = run_compare(new, old)

    assert not c.regression and c.recall_common_old == c.recall_common_new == (2, 3)
    assert out.name == "compare_vs_D-dev@old.md" and "Không có regression" in out.read_text(encoding="utf-8")
    assert main(["compare", str(new), str(old)]) == 0


def test_tp_flipped_to_closed_blocks_merge(labels):
    old = _result(labels, "D-dev@old", BASE)
    new = _result(labels, "D-dev@new", {**BASE, "m2": "BTP", "b1": "NEEDS_EVIDENCE"})

    c = compare(new, old)

    assert c.regression and c.tp_to_closed == [("m2", "31101", "TP", "BTP")]
    assert [f[0] for f in c.other_flips] == ["b1"]  # benign đổi verdict: chỉ báo, không chặn
    assert main(["compare", str(new), str(old)]) == 1
    report = (new / "compare_vs_D-dev@old.md").read_text(encoding="utf-8")
    assert "**REGRESSION: chặn merge**" in report and "| m2 | 31101 | TP | **BTP** |" in report


def test_attack_needs_evidence_closed_blocks_merge(labels):
    """m3 là cụm tấn công đang NEEDS_EVIDENCE (chuyển người). PR mở dòng đóng làm m3 ra BTP: recall TP không đổi (m3 không
    TP ở cả hai lần) nhưng đây là bỏ sót mới, phải chặn."""
    old = _result(labels, "D-dev@old", BASE)
    new = _result(labels, "D-dev@new", {**BASE, "m3": "BTP"})

    c = compare(new, old)

    assert not c.recall_dropped and c.tp_to_closed == []
    assert c.regression and c.attack_closed == [("m3", "31101", "NEEDS_EVIDENCE", "BTP")]
    assert main(["compare", str(new), str(old)]) == 1
    report = (new / "compare_vs_D-dev@old.md").read_text(encoding="utf-8")
    assert "## Cụm tấn công chưa đóng bị đóng thành FP / BTP" in report and "| m3 | 31101 | NEEDS_EVIDENCE | **BTP** |" in report


def test_wider_scope_closing_a_new_attack_cluster_blocks(labels):
    """PR mở rộng family: m3 lần trước chưa có verdict, lần này có verdict FP. Không có ở lần trước nên không tính vào cụm
    chung, nhưng vẫn là bỏ sót mới."""
    old = _result(labels, "D-dev@old", {k: v for k, v in BASE.items() if k != "m3"})
    new = _result(labels, "D-dev@new", {**BASE, "m3": "FP"})

    c = compare(new, old)

    assert c.regression and c.attack_closed == [("m3", "31101", "—", "FP")] and c.added == 1


def test_explained_attack_closing_does_not_block(labels):
    old = _result(labels, "D-dev@old", {k: v for k, v in BASE.items() if k != "m3"})
    new = _result(labels, "D-dev@new", {**BASE, "m3": "BTP"})
    why = labels / "explained.txt"
    why.write_text("m3 nhãn người sai, đã sửa nhãn ở issue #1\n", encoding="utf-8")

    c = compare(new, old, explained={"m3": "nhãn người sai, đã sửa nhãn ở issue #1"})

    assert not c.regression and c.attack_closed == [] and [f[0] for f in c.explained_flips] == ["m3"]
    assert main(["compare", str(new), str(old), "--explained", str(why)]) == 0


def test_benign_needs_evidence_closed_is_not_a_regression(labels):
    """Mục tiêu của PR giảm NEEDS_EVIDENCE: cụm lành tính NE → BTP chỉ báo, không chặn."""
    old = _result(labels, "D-dev@old", {**BASE, "b1": "NEEDS_EVIDENCE"})
    new = _result(labels, "D-dev@new", BASE)

    c = compare(new, old)

    assert not c.regression and c.attack_closed == [] and [f[0] for f in c.other_flips] == ["b1"]


def test_tp_to_needs_evidence_lowers_recall_and_blocks(labels):
    """Không phải FN (chuyển cho người) nhưng recall giảm: MVP 10.3 vẫn chặn."""
    old = _result(labels, "D-dev@old", BASE)
    new = _result(labels, "D-dev@new", {**BASE, "m1": "NEEDS_EVIDENCE"})

    c = compare(new, old)

    assert c.recall_dropped and c.regression and c.tp_to_closed == []
    assert "| 2/3 (66.7%) | 1/3 (33.3%) | giảm ← **giảm** |" in run_compare(new, old)[0].read_text(encoding="utf-8")


def test_wider_scope_does_not_fake_a_recall_drop(labels):
    """PR mở rộng family: cụm tấn công mới ra NEEDS_EVIDENCE làm recall toàn bộ giảm, nhưng recall trên cụm chung giữ nguyên."""
    old = _result(labels, "D-dev@old", {k: v for k, v in BASE.items() if k != "m3"})
    new = _result(labels, "D-dev@new", BASE)

    c = compare(new, old)

    assert c.recall_all_old == (2, 2) and c.recall_all_new == (2, 3)
    assert not c.regression and c.added == 1


def test_narrower_scope_reports_dropped_tp(labels):
    old = _result(labels, "D-dev@old", BASE)
    new = _result(labels, "D-dev@new", {k: v for k, v in BASE.items() if k != "m1"})

    c = compare(new, old)

    assert c.dropped_tp == ["m1"] and not c.regression
    assert "## Cụm tấn công TP không còn verdict" in run_compare(new, old)[0].read_text(encoding="utf-8")


def test_prompt_changes_accept_new_keys(labels):
    """run.json có khoá mới (skills/<tên>, prompt Classifier, phiên 23/11): báo 'mới', không lỗi."""
    old = _result(labels, "D-dev@old", BASE, {"facts": "h1", "classifier/x": "h2"})
    new = _result(labels, "D-dev@new", BASE, {"facts": "h1b", "skills/web": "h3"})

    c = compare(new, old)

    assert c.prompt_changes == [("facts", "đổi"), ("skills/web", "mới"), ("classifier/x", "bỏ")]
    assert compare(_result(labels, "D-dev@x", BASE), old).prompt_changes is None  # thiếu run.json: không so được


def test_refuses_mismatched_runs(labels):
    old = _result(labels, "D-dev@old", BASE)
    with pytest.raises(SystemExit, match="khác cấu hình"):
        compare(_result(labels, "C-dev@new", BASE), old)
    with pytest.raises(SystemExit, match="không so khác tập"):
        compare(old, _result(labels, "D-val@x", BASE))
    with pytest.raises(SystemExit, match="predictions.jsonl"):
        compare(labels / "D-dev@missing", old)


def test_reads_predictions_written_by_an_older_harness(labels):
    """Bản đã commit trên main thiếu trường mới (latency_ms…) và có thể có khoá đã bỏ: vẫn đọc được."""
    old = labels / "D-dev@old"
    old.mkdir()
    (old / "predictions.jsonl").write_text(
        "\n".join(json.dumps({"cluster_id": k, "rule_id": "31101", "label": v, "retired_field": 1})
                  for k, v in BASE.items()) + "\n",
        encoding="utf-8",
    )  # fmt: skip
    assert not compare(_result(labels, "D-dev@new", BASE), old).regression


def test_explained_flips_do_not_block_but_stay_visible(labels):
    """MVP 10.3: chỉ chặn cụm TP bị lật 'mà chưa giải thích'. Cụm đã giải thích vẫn in kèm lý do."""
    old = _result(labels, "D-dev@old", BASE)
    new = _result(labels, "D-dev@new", {**BASE, "m1": "NEEDS_EVIDENCE", "m2": "BTP"})
    why = labels / "explained.txt"
    why.write_text(
        "# cụm đổi verdict có chủ đích\n\n"
        "m1 thiếu tool auth_failures_before_on_host nên chuyển người (D4b)\n"
        "m2 policy v2 coi 31101 đơn lẻ là quét nhẹ, Khoa duyệt 25/11\n"
        "x9 dòng cũ không còn khớp\n",
        encoding="utf-8",
    )

    out, c = run_compare(new, old, explained_path=why)

    assert not c.regression and c.tp_to_closed == [] and len(c.explained_flips) == 2
    assert c.recall_common_old == c.recall_common_new == (0, 1)  # bỏ m1, m2 đã giải thích: còn m3 (NE ở cả hai lần)
    assert c.recall_raw_old == (2, 3) and c.recall_raw_new == (0, 3)  # cái giá vẫn in ra
    assert c.unused_explained == ["x9"]
    report = out.read_text(encoding="utf-8")
    assert "| m2 | 31101 | TP | BTP | MALICIOUS | policy v2 coi 31101 đơn lẻ là quét nhẹ, Khoa duyệt 25/11 |" in report
    assert "(có thể đã cũ, nên xoá): x9" in report
    assert main(["compare", str(new), str(old), "--explained", str(why)]) == 0


def test_partially_explained_still_blocks(labels):
    old = _result(labels, "D-dev@old", BASE)
    new = _result(labels, "D-dev@new", {**BASE, "m1": "BTP", "m2": "BTP"})
    why = labels / "explained.txt"
    why.write_text("m1 lý do có thật\n", encoding="utf-8")
    assert main(["compare", str(new), str(old), "--explained", str(why)]) == 1


@pytest.mark.parametrize(("content", "message"), [
    ("m1\n", "m1 thiếu lý do"),
    ("m1 lý do\nm1 lý do khác\n", "giải thích hai lần"),
])  # fmt: skip
def test_explained_file_needs_one_reason_per_cluster(labels, content, message):
    why = labels / "explained.txt"
    why.write_text(content, encoding="utf-8")
    with pytest.raises(SystemExit, match=message):
        run_compare(_result(labels, "D-dev@new", BASE), _result(labels, "D-dev@old", BASE), explained_path=why)


@pytest.mark.parametrize("name, expected", [
    ("D-dev@abc1234", ("D", "dev")),
    ("D-dev-all@abc1234", ("D", "dev")),  # --scope all: trước đây không đọc được, phải thêm --split
    ("C-val-all@abc1234", ("C", "val")),
    ("D-local-val@abc1234", ("D", "val")),  # 7.6
    ("D-haiku-skills-val@abc1234", ("D", "val")),  # 7b.7
    ("A-test@abc1234", ("A", "test")),
    ("slots-local-dev@abc1234", None),
    ("D-prod@abc1234", None),
])  # fmt: skip
def test_result_names_with_scope_or_variant_are_parsed(name, expected):
    from pathlib import Path

    from src.evaluation.compare import parse_result_name

    assert parse_result_name(Path(name)) == expected


def test_scope_all_dirs_compare_without_split_and_name_the_config(labels):
    old, new = _result(labels, "D-dev-all@old", BASE), _result(labels, "D-dev-all@new", BASE)
    out, c = run_compare(new, old)
    assert not c.regression and "Cấu hình D, tập `dev`" in out.read_text(encoding="utf-8")


def _config(d, **over):
    info = {"mode": "deterministic", "provider": None, "model": None,
            "classifier": {"mode": "auto", "enabled": False, "provider": None, "model": None},
            "cmdb": {"path": "data/private/cmdb_hosts_dev.csv", "records": 16, "sha256": "a" * 64}}
    for k, v in over.items():
        info[k] = {**info[k], **v} if isinstance(v, dict) else v
    (d / "extractor.json").write_text(json.dumps(info), encoding="utf-8")


def test_different_run_config_warns_but_does_not_block(labels):
    old, new = _result(labels, "D-dev@old", BASE), _result(labels, "D-dev@new", BASE)
    _config(old)
    _config(new, cmdb={"records": 0, "sha256": None}, classifier={"mode": "on", "enabled": True, "model": "gpt-6-luna"})
    out, c = run_compare(new, old)
    assert not c.regression
    assert [k for k, _, _ in c.config_changes] == ["classifier.mode", "classifier.enabled", "classifier.model",
                                                   "cmdb.records", "cmdb.sha256"]
    report = out.read_text(encoding="utf-8")
    assert "**Cảnh báo:** hai lần chạy khác cấu hình" in report and "| `cmdb.records` | 16 | 0 |" in report


def test_same_or_unknown_run_config_gives_no_warning(labels):
    old, new = _result(labels, "D-dev@old", BASE), _result(labels, "D-dev@new", BASE)
    _config(old)
    _config(new)
    assert compare(new, old).config_changes == []
    (old / "extractor.json").write_text(json.dumps({"mode": "deterministic", "provider": None, "model": None}), encoding="utf-8")
    assert compare(new, old).config_changes == []  # bản cũ chưa có classifier / cmdb: không so khoá thiếu
    (old / "extractor.json").unlink()
    c = compare(new, old)
    assert c.config_changes is None and "Cảnh báo" not in run_compare(new, old)[0].read_text(encoding="utf-8")


@pytest.mark.parametrize("side", ["new", "old"])
@pytest.mark.parametrize("where", ["run", "parent"])
def test_a_what_if_result_is_refused_as_either_side(labels, side, where):
    """Số what-if giả định context đã được phê duyệt: không được làm một vế của gate, dù dấu nằm ở lượt chạy (chép riêng
    thư mục) hay chỉ ở thư mục cha (lượt chạy chết trước khi được đánh dấu)."""
    dirs = {name: _result(labels / name, f"D-dev@{name}", BASE) for name in ("new", "old")}
    marked = dirs[side] if where == "run" else dirs[side].parent
    (marked / "context_mode.json").write_text(json.dumps({"mode": "CONTEXT_APPROVAL_WHAT_IF"}), encoding="utf-8")

    with pytest.raises(SystemExit, match="context_mode"):
        main(["compare", str(dirs["new"]), str(dirs["old"])])

    assert not list(dirs["new"].glob("compare_vs_*"))


def test_a_what_if_result_given_as_a_relative_dot_is_still_seen_through_its_parent(labels, monkeypatch):
    old = _result(labels / "base", "D-dev@old", BASE)
    new = _result(labels / "whatif", "D-dev@new", BASE)
    (new.parent / "context_mode.json").write_text("{}", encoding="utf-8")
    monkeypatch.chdir(new)

    with pytest.raises(SystemExit, match="context_mode"):
        compare(Path("."), old, split="dev")
