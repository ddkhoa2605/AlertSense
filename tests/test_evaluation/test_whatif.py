"""Chế độ CONTEXT_APPROVAL_WHAT_IF: đo giả định hai mirror được duyệt mà KHÔNG đổi cấu hình mặc định."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import src.tools.allowlist as allowlist
from src.evaluation import whatif
from tests.test_tools.fakes import make_alert

APT = "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"
CANONICAL = make_alert("a", "2022-01-24T02:00:00Z", "86601", signature=APT, http_hostname="archive.ubuntu.com", dst_ip="91.189.88.10")


def test_what_if_approves_only_inside_its_scope_and_never_edits_the_committed_config() -> None:
    before = allowlist.ALLOWLIST_PATH.read_bytes()
    assert allowlist.allowlisted_mirror(CANONICAL) is None
    with whatif.what_if_allowlist() as path:
        assert allowlist.allowlisted_mirror(CANONICAL) == "canonical_ubuntu"
        assert allowlist.approved_dns_domains() == ()  # what-if chỉ giả định hai mirror, không đụng miền DNS
        assert "WHAT-IF" in path.read_text(encoding="utf-8")
    assert allowlist.allowlisted_mirror(CANONICAL) is None
    assert allowlist.ALLOWLIST_PATH.read_bytes() == before


def test_default_config_is_restored_when_the_run_fails() -> None:
    original = allowlist.ALLOWLIST_PATH
    with pytest.raises(RuntimeError), whatif.what_if_allowlist():
        raise RuntimeError("hỏng giữa chừng")
    assert allowlist.ALLOWLIST_PATH == original


@pytest.mark.parametrize("body", [
    "mode: CONTEXT_APPROVAL_WHAT_IF\nassume_authorized_mirrors: [khong_co]\n",
    "mode: AIT_ADS_ONLY\nassume_authorized_mirrors: [canonical_ubuntu]\n",
    "mode: CONTEXT_APPROVAL_WHAT_IF\nassume_authorized_mirrors: []\n",
    "mode: CONTEXT_APPROVAL_WHAT_IF\nassume_authorized_mirrors: [canonical_ubuntu]\nassume_authorized_dns_domains: [yahoo_oath]\n",
])
def test_bad_what_if_files_are_rejected(tmp_path: Path, body: str) -> None:
    overlay = tmp_path / "overlay.yaml"
    overlay.write_text(body, encoding="utf-8")
    with pytest.raises(ValueError), whatif.what_if_allowlist(overlay):
        pass


def test_run_writes_the_mode_next_to_the_results(tmp_path: Path, monkeypatch) -> None:
    seen: dict = {}

    def fake(argv):
        seen["argv"] = argv
        seen["approved"] = allowlist.allowlisted_mirror(CANONICAL)
        return 0

    monkeypatch.setattr(whatif, "evaluation_main", fake)
    assert whatif.main(["run", "--config", "D", "--split", "dev", "--result-dir", str(tmp_path)]) == 0
    assert seen["approved"] == "canonical_ubuntu"
    marker = json.loads((tmp_path / "context_mode.json").read_text(encoding="utf-8"))
    assert marker["mode"] == "CONTEXT_APPROVAL_WHAT_IF" and marker["is_authorization"] is False
    assert marker["assume_authorized_mirrors"] == ["canonical_ubuntu", "oisf_suricata_ppa"]


def test_result_dir_defaults_to_a_separate_folder(monkeypatch, tmp_path: Path) -> None:
    seen: dict = {}
    monkeypatch.setattr(whatif, "evaluation_main", lambda argv: seen.setdefault("argv", argv) and 0)
    monkeypatch.setattr(whatif, "DEFAULT_RESULT_DIR", tmp_path / "wi")
    whatif.main(["run", "--config", "D", "--split", "dev"])
    assert seen["argv"][-2:] == ["--result-dir", str(tmp_path / "wi")]


@pytest.mark.parametrize("argv", [
    ["compare", "a", "b"],
    ["run", "--config", "D", "--split", "test"],
    ["run", "--config", "D", "--split=test"],
    ["run", "--config", "D", "--split", "dev", "--allow-test"],
    ["run", "--config", "D", "--split", "dev", "--result-dir", "result"],
    ["run", "--config", "D", "--split", "dev", "--split", "test"],  # argparse lấy cờ cuối
    ["run", "--config", "D", "--split", "dev", "--spl", "test"],  # argparse nhận cờ viết tắt
    ["run", "--config", "D", "--split", "dev", "--clusters", "clusters/test.jsonl"],
])
def test_what_if_never_touches_test_data_or_the_default_result_folder(argv, monkeypatch) -> None:
    monkeypatch.setattr(whatif, "evaluation_main", lambda _argv: pytest.fail("không được chạy"))
    with pytest.raises(SystemExit):
        whatif.main(argv)


def _fake_harness(argv):
    """Như harness thật: ghi <result-dir>/<run>/score.md + predictions.jsonl."""
    run = Path(argv[argv.index("--result-dir") + 1]) / "D-dev@abc1234"
    run.mkdir(parents=True, exist_ok=True)
    (run / "score.md").write_text("# D trên dev\n", encoding="utf-8")
    (run / "predictions.jsonl").write_text("{}\n", encoding="utf-8")
    return 0


def test_each_run_folder_says_it_is_what_if_even_when_copied_alone(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(whatif, "evaluation_main", _fake_harness)
    argv = ["run", "--config", "D", "--split", "dev", "--result-dir", str(tmp_path)]
    for _ in range(2):  # chạy lại không chèn banner hai lần
        assert whatif.main(argv) == 0
    run = tmp_path / "D-dev@abc1234"
    score = (run / "score.md").read_text(encoding="utf-8")
    assert score.startswith("> **CONTEXT_APPROVAL_WHAT_IF**") and score.count("CONTEXT_APPROVAL_WHAT_IF") == 1
    assert json.loads((run / "context_mode.json").read_text(encoding="utf-8"))["is_authorization"] is False


def test_a_folder_holding_a_default_run_is_refused_and_left_untouched(tmp_path: Path, monkeypatch) -> None:
    _fake_harness(["--result-dir", str(tmp_path)])  # lượt mặc định: không có context_mode.json
    monkeypatch.setattr(whatif, "evaluation_main", lambda _argv: pytest.fail("không được chạy"))
    with pytest.raises(SystemExit, match="context_mode"):
        whatif.main(["run", "--config", "D", "--split", "dev", "--result-dir", str(tmp_path)])
    assert (tmp_path / "D-dev@abc1234" / "score.md").read_text(encoding="utf-8") == "# D trên dev\n"


def test_a_run_that_fails_halfway_is_still_marked(tmp_path: Path, monkeypatch) -> None:
    def fail(argv):
        _fake_harness(argv)
        raise RuntimeError("hỏng giữa chừng")

    monkeypatch.setattr(whatif, "evaluation_main", fail)
    with pytest.raises(RuntimeError):
        whatif.main(["run", "--config", "D", "--split", "dev", "--result-dir", str(tmp_path)])
    assert (tmp_path / "D-dev@abc1234" / "context_mode.json").exists()


def test_a_run_that_dies_before_writing_predictions_is_still_marked(tmp_path: Path, monkeypatch) -> None:
    def die_early(argv):
        run = Path(argv[argv.index("--result-dir") + 1]) / "D-dev@abc1234"
        run.mkdir(parents=True)
        (run / "extractor.json").write_text("{}", encoding="utf-8")  # harness ghi file này trước pipeline
        raise RuntimeError("pipeline hỏng")

    monkeypatch.setattr(whatif, "evaluation_main", die_early)
    with pytest.raises(RuntimeError):
        whatif.main(["run", "--config", "D", "--split", "dev", "--result-dir", str(tmp_path)])
    assert (tmp_path / "D-dev@abc1234" / "context_mode.json").exists()


def test_a_default_folder_that_died_early_is_also_refused(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "D-dev@abc1234").mkdir()
    (tmp_path / "D-dev@abc1234" / "extractor.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(whatif, "evaluation_main", lambda _argv: pytest.fail("không được chạy"))
    with pytest.raises(SystemExit, match="context_mode"):
        whatif.main(["run", "--config", "D", "--split", "dev", "--result-dir", str(tmp_path)])


def test_one_result_dir_holds_one_configuration(tmp_path: Path, monkeypatch) -> None:
    """Chạy lại vào thư mục của cấu hình khác rồi hỏng giữa chừng sẽ để số cũ mang dấu cấu hình mới: từ chối từ đầu."""
    argv = ["run", "--config", "D", "--split", "dev", "--result-dir", str(tmp_path)]
    monkeypatch.setattr(whatif, "evaluation_main", _fake_harness)
    assert whatif.main(argv) == 0 and whatif.main(argv) == 0  # cùng cấu hình thì dùng lại được
    marker = tmp_path / "D-dev@abc1234" / "context_mode.json"
    old = json.dumps({**json.loads(marker.read_text(encoding="utf-8")), "allowlist_sha256": "cau-hinh-cu"})
    marker.write_text(old, encoding="utf-8")
    monkeypatch.setattr(whatif, "evaluation_main", lambda _argv: pytest.fail("không được chạy"))
    with pytest.raises(SystemExit, match="allowlist"):
        whatif.main(argv)
    assert marker.read_text(encoding="utf-8") == old
