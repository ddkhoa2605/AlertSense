"""Test A1.4 rule_scoring: ngưỡng chấm, gom theo chữ ký 86601, giữ điểm người chấm, đồng bộ với dữ liệu dev."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import pytest

from src.analysis.rule_scoring import (
    AUTO,
    COLUMNS,
    auto_rows,
    group_key,
    merge,
    read_csv,
    score_mix,
    score_volume,
)

ROOT = Path(__file__).resolve().parents[2]


def _cluster(cid: str, rule: str, sigs: list[str] | None = None, n: int = 1, split: str = "dev") -> dict[str, Any]:
    scenario = cid.split("-")[1]
    return {"cluster_id": cid, "scenario": scenario, "split": split, "key": {"rule_id": rule},
            "alert_count": n, "suricata_signatures": sigs or []}  # fmt: skip


def _label(primary: str, mixed: str = "no", fixed_by: str = "", ev: str = "no") -> dict[str, str]:
    return {"primary_label": primary, "mixed": mixed, "fixed_by": fixed_by, "event_label_attack": ev}


@pytest.mark.parametrize(("n", "score"), [(1, 1), (4, 1), (5, 2), (29, 2), (30, 3), (3701, 3)])
def test_score_volume(n, score) -> None:
    assert score_volume(n) == score


@pytest.mark.parametrize(("mal", "n", "score"), [(0, 10, 1), (10, 10, 2), (8, 40, 3), (1, 2, 3)])
def test_score_mix_prefers_mixed_rules(mal, n, score) -> None:
    """MVP 8: ưu tiên rule có nhãn lẫn; chỉ BENIGN là thấp nhất (thuộc suppression hơn là family)."""
    assert score_mix(mal, n) == score


def test_suricata_grouped_by_first_signature_other_rules_not() -> None:
    assert group_key(_cluster("cl-shaw-1", "86601", ["A", "B"])) == ("86601", "A")
    assert group_key(_cluster("cl-shaw-2", "31101", ["ignored"])) == ("31101", "")
    assert group_key(_cluster("cl-shaw-3", "86601", [])) == ("86601", "")


def test_auto_rows_count_by_cluster_not_alert() -> None:
    """31101 kiểu dev: alert đa số là tấn công nhưng tính theo cụm thì nhãn lẫn."""
    clusters = [_cluster("cl-russellmitchell-1", "31101", n=1000), _cluster("cl-shaw-2", "31101", n=2),
                _cluster("cl-shaw-3", "31101", n=3)]  # fmt: skip
    l1 = {"cl-russellmitchell-1": _label("MALICIOUS", "yes"), "cl-shaw-2": _label("BENIGN"),
          "cl-shaw-3": _label("MALICIOUS", fixed_by="R1_nmap")}  # fmt: skip
    (row,) = auto_rows(clusters, l1)
    assert (row["clusters"], row["alerts"], row["malicious_clusters"]) == (3, 1005, 2)
    assert (row["malicious_russellmitchell"], row["malicious_shaw"], row["mixed_clusters"]) == (1, 1, 1)
    assert row["malicious_only_by_fix"] == 1
    assert row["pct_of_dev_benign"] == 100.0
    assert (row["s_volume"], row["s_mix"]) == (1, 3)


def test_auto_rows_rejects_label_cluster_mismatch() -> None:
    with pytest.raises(ValueError, match="lệch"):
        auto_rows([_cluster("cl-shaw-1", "1")], {"cl-shaw-9": _label("BENIGN")})


def test_auto_rows_rejects_non_dev() -> None:
    """Plan A1.4: chỉ dùng số liệu dev."""
    with pytest.raises(ValueError, match="chỉ chấm trên dev"):
        auto_rows([_cluster("cl-santos-1", "1", split="val")], {"cl-santos-1": _label("BENIGN")})


def test_merge_keeps_human_scores_and_recomputes_total() -> None:
    auto = auto_rows([_cluster("cl-shaw-1", "5402")], {"cl-shaw-1": _label("MALICIOUS")})
    old = [{"rule_id": "5402", "signature": "", "A_question": "3", "A_tool": "2", "family": "privilege_escalation",
            "note": "giữ", "A_total": "99"}]  # fmt: skip
    (row,), lost = merge(auto, old)
    assert (row["A_question"], row["family"], row["note"]) == ("3", "privilege_escalation", "giữ")
    assert row["A_total"] == str(1 + 2 + 3 + 2)  # tính lại, không giữ 99
    assert row["D_total"] == "" and lost == []


def test_merge_reports_scored_rows_that_disappeared() -> None:
    _, lost = merge([], [{"rule_id": "9999", "signature": "", "A_question": "2"}])
    assert lost and "9999" in lost[0]


def test_merge_rejects_out_of_range_score() -> None:
    auto = auto_rows([_cluster("cl-shaw-1", "5402")], {"cl-shaw-1": _label("MALICIOUS")})
    with pytest.raises(ValueError, match="1, 2 hoặc 3"):
        merge(auto, [{"rule_id": "5402", "signature": "", "A_question": "4", "A_tool": "2"}])


# --- File thật trong repo ------------------------------------------------------------


def _committed(name: str) -> list[dict[str, str]]:
    return read_csv(ROOT / "docs" / name)


def test_committed_sheet_in_sync_with_dev_data() -> None:
    """L1 (B1.6) hoặc cụm (B1.4) đổi mà chưa chạy lại `python -m src.analysis.rule_scoring` thì test này đỏ."""
    with (ROOT / "clusters" / "dev.jsonl").open(encoding="utf-8") as f:
        clusters = [json.loads(line) for line in f if line.strip()]
    with (ROOT / "labels" / "dev" / "l1.csv").open(encoding="utf-8", newline="") as f:
        l1 = {r["cluster_id"]: r for r in csv.DictReader(f)}
    expected = [{k: str(v) for k, v in r.items()} for r in auto_rows(clusters, l1)]
    actual = [{k: r[k] for k in AUTO} for r in _committed("rule_scoring.csv")]
    assert actual == expected


@pytest.mark.parametrize("name", ["rule_scoring.csv", "rule_scoring_D.csv"])
def test_committed_sheets_have_contract_columns(name) -> None:
    rows = _committed(name)
    assert rows and list(rows[0]) == COLUMNS
    assert 30 <= len(rows) <= 40  # plan A1.4: lọc 30–40 rule


def test_sheet_for_d_has_no_scores_of_a() -> None:
    """Dương chấm độc lập (D1.5): bản của D chỉ có điểm D_* và ghi chú của D, không chứa điểm / chốt của A."""
    owned_by_d = {"D_question", "D_tool", "D_total", "note"}
    for r in _committed("rule_scoring_D.csv"):
        assert all(r[c] == "" for c in COLUMNS if c not in AUTO and c not in owned_by_d), r["rule_id"]
        assert all(r[c] in {"", "1", "2", "3"} for c in ("D_question", "D_tool")), r["rule_id"]


def test_selection_respects_plan() -> None:
    rows = _committed("rule_scoring.csv")
    selected = [r for r in rows if r["selected"] == "yes"]
    assert 10 <= len(selected) <= 15  # plan A1.4: chốt 10–15 rule
    families = {r["family"] for r in selected}
    assert {"web_scan", "privilege_escalation"} <= families  # plan A1.5: hai family bắt buộc
    assert all(r["family"] not in ("", "suppression") for r in selected)
    # A1.8: mỗi rule trong family cần ít nhất 1 ca TP từ dev (mail_auth bị hoãn vì 0 ca dương)
    assert all(int(r["malicious_clusters"]) > 0 for r in selected), [r["rule_id"] for r in selected]
    for r in rows:
        if r["A_question"]:
            assert r["A_total"] == str(int(r["s_volume"]) + int(r["s_mix"]) + int(r["A_question"]) + int(r["A_tool"]))
