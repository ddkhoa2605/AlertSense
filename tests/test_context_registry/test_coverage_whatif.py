"""Coverage what-if dựng từ phép đo LDS: khoảng operational / data đúng, nạp được bằng bộ nạp thật, chỉ hiệu lực ở chế độ what-if."""

from __future__ import annotations

import gzip
import importlib.util
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from src.context_registry import runtime as rt
from src.tools.coverage import assess, load_registry

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "make_coverage_whatif.py"
spec = importlib.util.spec_from_file_location("make_coverage_whatif", SCRIPT)
mod = importlib.util.module_from_spec(spec)
sys.modules["make_coverage_whatif"] = mod
spec.loader.exec_module(mod)


def t(s: str) -> datetime:
    return datetime.fromisoformat(s).replace(tzinfo=UTC)


def test_operational_segments_split_at_gaps_and_need_stats() -> None:
    stats = {"first": "2022-01-21T00:00:00", "last": "2022-01-21T10:00:00", "n_gaps_gt_120s": 1, "gaps_gt_120s": [["2022-01-21T04:00:00", 3600.0]]}
    assert mod.operational_segments(stats) == [(t("2022-01-21T00:00:00"), t("2022-01-21T04:00:00")), (t("2022-01-21T05:00:00"), t("2022-01-21T10:00:00"))]
    assert mod.operational_segments({"first": None, "last": None}) == []
    with pytest.raises(mod.CoverageWhatIfError, match="khoảng trống"):
        mod.operational_segments({**stats, "n_gaps_gt_120s": 31})  # danh sách khoảng trống bị cắt: không dựng khoảng đáng tin


def test_data_segments_cut_on_mismatch_and_outside_operational() -> None:
    ops = [(t("2022-01-21T00:00:00"), t("2022-01-21T06:30:00"))]
    eve = {"2022-01-21T01:05:00": 5, "2022-01-21T03:00:00": 2}
    ads = {"2022-01-21T01": 5, "2022-01-21T03": 1}  # giờ 03 lệch
    segs = mod.data_segments(eve, ads, ("2022-01-21T00", "2022-01-21T08"), ops)
    assert segs == [(t("2022-01-21T00:00:00"), t("2022-01-21T03:00:00")), (t("2022-01-21T04:00:00"), t("2022-01-21T06:00:00"))]  # giờ 06 chưa trọn trong operational, 07 ngoài


def test_zero_equals_zero_does_not_count_when_the_sensor_was_dead() -> None:
    ops = [(t("2022-01-21T00:00:00"), t("2022-01-21T02:00:00"))]
    segs = mod.data_segments({}, {}, ("2022-01-21T00", "2022-01-21T05"), ops)
    assert segs == [(t("2022-01-21T00:00:00"), t("2022-01-21T02:00:00"))]


def make_inputs(tmp: Path, lds_alerts: int = 3) -> dict:
    stats = {"first": "2022-01-21T00:00:00", "last": "2022-01-21T23:59:00", "n_gaps_gt_120s": 0, "gaps_gt_120s": [], "max_gap_s": 9.0}
    lds = {"sensorA": {"stats": stats, "eve": {"alerts_per_hour": {"2022-01-21T10": lds_alerts}}},
           "sensorB": {"stats": {**stats, "first": "2022-01-21T08:00:00"}, "eve": {"alerts_per_hour": {}}}}
    (tmp / "lds.json").write_text(json.dumps(lds), encoding="utf-8")
    (tmp / "ipmap.json").write_text(json.dumps({"10.0.0.1": "sensorA", "10.0.0.2": "sensorB"}), encoding="utf-8")
    ads_lines = [json.dumps({"id": f"d{i}", "@timestamp": "2022-01-21T10:15:00Z", "location": "/var/log/suricata/eve.json", "agent": {"ip": "10.0.0.1"}}) for i in range(3)]
    ads_lines.append(json.dumps({"id": "b1", "@timestamp": "2022-01-21T12:00:00Z", "location": "/var/log/suricata/eve.json", "agent": {"ip": "10.0.0.2"}}))
    lds["sensorB"]["eve"]["alerts_per_hour"] = {"2022-01-21T12": 1}
    (tmp / "lds.json").write_text(json.dumps(lds), encoding="utf-8")
    (tmp / "ads.json").write_text("\n".join(ads_lines), encoding="utf-8")
    with gzip.open(tmp / "norm.jsonl.gz", "wt", encoding="utf-8") as fh:
        for i in range(3):
            fh.write(json.dumps({"doc_id": f"d{i}", "host": "HOST_A"}) + "\n")
        fh.write(json.dumps({"doc_id": "b1", "host": "HOST_B"}) + "\n")
    return {"scenario": "sc", "lds_json": str(tmp / "lds.json"), "ads": str(tmp / "ads.json"), "norm": str(tmp / "norm.jsonl.gz"), "ip_map": str(tmp / "ipmap.json"), "window": ["2022-01-21T00", "2022-01-22T00"]}


def test_generated_yaml_is_loadable_and_assess_follows_the_measurements(tmp_path: Path) -> None:
    spec_file = tmp_path / "spec.json"
    spec_file.write_text(json.dumps({"scenarios": [make_inputs(tmp_path)]}), encoding="utf-8")
    out = tmp_path / "cov.yaml"
    assert mod.main(["--spec", str(spec_file), "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# WHAT-IF") and "WHAT-IF (KHÔNG phải phê duyệt của con người)" in text
    registry = load_registry(out)  # bộ nạp thật chấp nhận
    inv = registry.inventories[0]
    assert inv.sources == frozenset({"HOST_A", "HOST_B"})
    # sensorB bắt đầu 08:00: cửa sổ 09:00..12:00 phủ đủ cả hai lớp cho cả hai cảm biến; cửa sổ sớm hơn thì không (cảm biến B chưa chạy)
    ok = assess(registry, "sc", {"HOST_A"}, t("2022-01-21T09:00:00"), t("2022-01-21T11:00:00"))
    early = assess(registry, "sc", {"HOST_A"}, t("2022-01-21T02:00:00"), t("2022-01-21T04:00:00"))
    assert ok.verified and not early.verified and any("HOST_B" in m for m in early.missing)
    # giờ 10 của sensorA lệch nếu LDS có số khác ADS: cắt khoảng data
    spec2 = {"scenarios": [make_inputs(tmp_path, lds_alerts=4)]}
    spec_file.write_text(json.dumps(spec2), encoding="utf-8")
    mod.main(["--spec", str(spec_file), "--out", str(out)])
    broken = assess(load_registry(out), "sc", {"HOST_A"}, t("2022-01-21T09:00:00"), t("2022-01-21T11:00:00"))
    assert not broken.verified and any(m.startswith("data: HOST_A") for m in broken.missing)
    assert yaml.safe_load(out.read_text(encoding="utf-8"))["attestations"]


def test_sensor_with_two_hosts_tokens_is_rejected(tmp_path: Path) -> None:
    spec = make_inputs(tmp_path)
    with gzip.open(tmp_path / "norm.jsonl.gz", "wt", encoding="utf-8") as fh:
        for i, host in enumerate(("HOST_A", "HOST_X", "HOST_A")):
            fh.write(json.dumps({"doc_id": f"d{i}", "host": host}) + "\n")
        fh.write(json.dumps({"doc_id": "b1", "host": "HOST_B"}) + "\n")
    with pytest.raises(mod.CoverageWhatIfError, match="nhiều token"):
        mod.build([spec])


def test_coverage_path_only_applies_in_whatif_mode(tmp_path: Path) -> None:
    cov = tmp_path / "cov.yaml"
    cov.write_text("inventories: []\nattestations: []\n", encoding="utf-8")
    fixture = tmp_path / "f.json"
    fixture.write_text(json.dumps({"items": []}), encoding="utf-8")
    assert rt.coverage_path() is None
    shadow = rt.build_shadow_runtime("dev", None)
    rt.install(shadow)
    try:
        assert rt.coverage_path() is None  # shadow không đổi coverage
    finally:
        rt.uninstall(shadow)
    runtime = rt.build_shadow_runtime("dev", fixture, decides=True, coverage_whatif=cov)
    rt.install(runtime)
    try:
        assert rt.coverage_path() == cov and runtime.summary()["coverage_whatif_sha256"]
    finally:
        rt.uninstall(runtime)
    assert rt.coverage_path() is None
    with pytest.raises(ValueError, match="what-if"):
        rt.build_shadow_runtime("dev", None, decides=False, coverage_whatif=cov)


def test_harness_rejects_coverage_whatif_outside_whatif_mode(tmp_path: Path) -> None:
    from src.evaluation.harness import run

    common = {"clusters_path": tmp_path / "c.jsonl", "norm_dir": tmp_path, "result_dir": tmp_path}
    with pytest.raises(SystemExit):
        run("D", "dev", registry_mode="shadow", coverage_whatif=tmp_path / "c.yaml", **common)
    with pytest.raises(SystemExit):
        run("D", "dev", coverage_whatif=tmp_path / "c.yaml", **common)
