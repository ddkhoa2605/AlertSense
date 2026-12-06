"""Trang điền phiếu HTML (lệnh form): dữ liệu nhúng, không lộ nhãn, kiểm lỗi giống check_row."""

from __future__ import annotations

import csv
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from src.labeling.cli import main
from src.labeling.data import AlertIndex, interim_clusters, load_alerts
from src.labeling.form import form_data, write_form
from src.labeling.schema import check_row, normalize_row
from src.labeling.sheet import make_sheet


@pytest.fixture
def sheet(norm_dir, tmp_path) -> Path:
    alerts = load_alerts(norm_dir, "russellmitchell")
    cl = interim_clusters(alerts, "russellmitchell")
    cards = tmp_path / "labeling" / "cards"
    return make_sheet(
        cl,
        [c["cluster_id"] for c in cl],
        "C",
        tmp_path / "labels" / "calib_C.csv",
        cards_dir=str(cards),
        index_of={"russellmitchell": AlertIndex(alerts)},
    )


def _embedded(html: str) -> dict:
    m = re.search(r"const DATA = (\{.*?\});\n", html, re.S)
    assert m, "không thấy dữ liệu nhúng"
    return json.loads(m.group(1))


def test_form_embeds_sheet_rows_and_relative_card_links(sheet, tmp_path):
    out = write_form(sheet, tmp_path / "labeling" / "form_calib_C.html")
    data = _embedded(out.read_text(encoding="utf-8"))
    assert data["labeler"] == "C" and data["sheetName"] == "calib_C.csv"
    assert len(data["rows"]) == 6
    assert data["cardHref"]["cl-russellmitchell-tmp2"] == "cards/cl-russellmitchell-tmp2.html"
    assert data["columns"][0] == "cluster_id" and "seconds_spent" in data["fillColumns"]


def test_form_has_no_label_source(sheet, tmp_path):
    """Trang chỉ chứa cột của phiếu: không có nhãn L1 hay nhãn của người khác."""
    html = write_form(sheet, tmp_path / "f.html").read_text(encoding="utf-8").lower()
    for word in ("l1_label", "event_label", "time_label", "l1.csv\"", "calib_b"):
        assert word not in html


def test_form_escapes_data_inside_script(sheet, tmp_path):
    rows = list(csv.DictReader(sheet.open(encoding="utf-8-sig")))
    rows[0]["rule_description"] = "</script><script>alert(1)</script>"
    with sheet.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    html = write_form(sheet, tmp_path / "f.html").read_text(encoding="utf-8")
    assert "<script>alert(1)" not in html
    assert html.count("</script>") == 1
    assert _embedded(html)["rows"][0]["rule_description"] == "</script><script>alert(1)</script>"


def test_form_rejects_sheet_without_core_columns(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("cluster_id,card\ncl-x-1,a.html\n", encoding="utf-8")
    with pytest.raises(ValueError, match="thiếu cột"):
        write_form(bad, tmp_path / "f.html")


def test_form_cli_default_output(sheet, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    main(["form", "--sheet", str(sheet)])
    assert (tmp_path / "labeling" / "form_calib_C.html").exists()
    assert "Xuất phiếu CSV" in capsys.readouterr().out


# Kiểm lỗi trong trang (JS) phải khớp check_row (Python): cùng số lỗi và số lưu ý cho mỗi dòng.
PARITY_CASES = [
    {},
    {"note": "x"},
    {"primary_label": "ATTACK"},
    {"primary_label": "MALICIOUS", "priority": "LOW", "attack_steps": "service_scan"},
    {"primary_label": "malicious", "sub_label": "tp", "priority": "high", "attack_steps": "wpscan; dirb", "mixed": "Yes"},
    {"primary_label": "MALICIOUS", "attack_steps": "dirb"},
    {"primary_label": "MALICIOUS", "priority": "HIGH"},
    {"primary_label": "MALICIOUS", "sub_label": "FP", "priority": "LOW", "attack_steps": "dirb"},
    {"primary_label": "MALICIOUS", "priority": "MEDIUM", "attack_steps": "dirb"},
    {"primary_label": "MALICIOUS", "priority": "LOW", "attack_steps": "dirb; brute_x", "tactic": "scanning"},
    {
        "primary_label": "MALICIOUS",
        "priority": "LOW",
        "attack_steps": "service_scan",
        "tactic": "reconnaissance",
        "certainty": "high",
        "evidence": "1642996740.88211",
        "seconds_spent": "95",
    },
    {"primary_label": "BENIGN"},
    {"primary_label": "BENIGN", "sub_label": "BTP", "note": "host từng bị xâm nhập", "seconds_spent": "40"},
    {"primary_label": "BENIGN", "sub_label": "BTP", "priority": "LOW"},
    {"primary_label": "BENIGN", "sub_label": "BTP", "attack_steps": "dirb", "tactic": "discovery"},
    {"primary_label": "BENIGN", "sub_label": "BTP", "mixed": "yes"},
    {"primary_label": "BENIGN", "sub_label": "BTP", "mixed": "maybe"},
    {"primary_label": "BENIGN", "sub_label": "BTP", "certainty": "sure", "seconds_spent": "2m"},
    {"primary_label": "BENIGN", "sub_label": "FP", "rule_description": "SURICATA TLS invalid record/traffic"},
    {"primary_label": "BENIGN", "sub_label": "FP", "rule_description": "Rule 5503"},
    {"primary_label": "UNCERTAIN"},
    {"primary_label": "UNCERTAIN", "note": "x", "priority": "LOW"},
    {"primary_label": "UNCERTAIN", "note": "log thiếu payload", "seconds_spent": "300"},
]


@pytest.mark.skipif(shutil.which("node") is None, reason="cần node để chạy phần kiểm lỗi JS")
def test_js_check_matches_python_check_row(sheet, tmp_path):
    html = write_form(sheet, tmp_path / "f.html").read_text(encoding="utf-8")
    js = re.search(r"// <check>(.*?)// </check>", html, re.S).group(1)
    data = form_data(sheet, tmp_path / "f.html")
    schema = {k: data[k] for k in ("primaryLabels", "priorities", "certainty", "stepPriority", "priorityRank", "tactics")}
    script = tmp_path / "parity.js"
    script.write_text(
        js
        + f"\nconst S = {json.dumps(schema)};\nconst cases = {json.dumps(PARITY_CASES, ensure_ascii=False)};\n"
        + "console.log(JSON.stringify(cases.map(c => { const r = checkRow(c, S); "
        + "return [r.errors.length, r.warnings.length]; })));\n",
        encoding="utf-8",
    )
    got = json.loads(subprocess.run(["node", str(script)], capture_output=True, text=True, check=True).stdout)
    want = []
    for case in PARITY_CASES:
        r = check_row(normalize_row({"cluster_id": "cl-x-1", **case}))
        want.append([len(r.errors), len(r.warnings)])
    assert got == want
