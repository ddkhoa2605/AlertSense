"""Coverage gate B: related_alerts/observation_coverage và config/coverage.yaml (declared + operational + data). Alert trong bộ nhớ, tool THẬT."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.agents.triage.contracts import validate
from src.tools import coverage
from src.tools import related_alerts as _related_alerts  # noqa: F401  (đăng ký template)
from src.tools.base import ToolContext, run
from tests.test_tools.fakes import InMemoryStore, make_alert

PARAMS = {"from": "2022-01-24T02:10:00Z", "to": "2022-01-24T02:20:00Z", "margin": "6h", "cluster_id": "c1"}
SENSOR, OTHER = "HOST_S1", "HOST_S2"
WIDE = ("2022-01-23T00:00:00Z", "2022-01-25T00:00:00Z")  # phủ cửa sổ 2022-01-23T20:10 .. 2022-01-24T08:20


def inventory(*sources: str, **override) -> str:
    base = {"id": "inv1", "scenario": "shaw", "sources": list(sources), "assurance": "AUTHORIZED", "provenance": "chủ hạ tầng, phiếu CHG-1",
            "evidence": "đối chiếu CMDB"}
    base.update(override)
    return "".join(f"  - {k}: {v!r}\n" if k == "id" else f"    {k}: {v!r}\n" for k, v in base.items() if v is not None)


def layer(source: str, kind: str, window=WIDE, **override) -> str:
    base = {"id": f"{source}_{kind}", "scenario": "shaw", "source": source, "layer": kind, "valid_from": window[0], "valid_to": window[1],
            "assurance": "AUTHORIZED", "provenance": "chủ hạ tầng, phiếu CHG-2", "evidence": "heartbeat / ingest không mất bản ghi"}
    base.update(override)
    return "".join(f"  - {k}: {v!r}\n" if k == "id" else f"    {k}: {v!r}\n" for k, v in base.items() if v is not None)


def full(*sources: str, window=WIDE) -> tuple[str, str]:
    return inventory(*sources), "".join(layer(s, k, window) for s in sources for k in coverage.LAYERS)


@pytest.fixture
def registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "coverage.yaml"
    monkeypatch.setattr(coverage, "COVERAGE_PATH", path)

    def write(inventories: str = "", attestations: str = "") -> None:
        path.write_text(("inventories:\n" + inventories if inventories else "inventories: []\n")
                        + ("attestations:\n" + attestations if attestations else "attestations: []\n"), encoding="utf-8")

    return write


def observe(*hosts: str, edges: tuple[str, str] = ("2022-01-23T00:00:00Z", "2022-01-25T00:00:00Z"), **override):
    alerts = [make_alert(f"a{i}", f"2022-01-24T02:1{i}:00Z", "86601", host=h, signature="SURICATA TLS invalid record/traffic")
              for i, h in enumerate(hosts)]
    alerts += [make_alert("e0", edges[0], "52507", host="HOST_X", src_ip=None), make_alert("e1", edges[1], "52507", host="HOST_X", src_ip=None)]
    ctx = ToolContext(store=InMemoryStore(alerts, {"c1": {"doc_ids": [a["doc_id"] for a in alerts[:len(hosts)]]}}), scenario="shaw", split="dev")
    return run("related_alerts", "observation_coverage", {**PARAMS, **override}, ctx)


def verified(res) -> bool:
    return res["status"] == "FOUND"


def test_default_registry_attests_nothing(registry) -> None:
    registry()
    res = observe(SENSOR)
    assert res["status"] == "ERROR" and "declared" in res["error"]


def test_missing_file_attests_nothing(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(coverage, "COVERAGE_PATH", tmp_path / "absent.yaml")
    assert observe(SENSOR)["status"] == "ERROR"


def test_repository_default_file_is_valid_and_empty() -> None:
    assert coverage.load_registry(Path("config/coverage.yaml")) == coverage.Registry()


def test_all_three_layers_for_every_source_verify(registry) -> None:
    registry(*full(SENSOR))
    res = observe(SENSOR)
    assert validate(res, "tool_result") == []
    assert res["status"] == "FOUND" and [(r["field"], r["value"]) for r in res["records"]] == [("host", SENSOR)]


def test_declared_coverage_alone_is_not_verified(registry) -> None:
    """AUTHORIZED xác nhận phần KHAI BÁO, không chứng minh nguồn hoạt động hay dữ liệu đầy đủ."""
    registry(inventory(SENSOR))
    res = observe(SENSOR)
    assert res["status"] == "ERROR" and "chỉ có declared coverage" in res["error"]
    assert "operational: HOST_S1" in res["error"] and "data: HOST_S1" in res["error"]


@pytest.mark.parametrize("missing", ["operational", "data"])
def test_each_layer_is_required_separately(registry, missing) -> None:
    other = "data" if missing == "operational" else "operational"
    registry(inventory(SENSOR), layer(SENSOR, other))
    res = observe(SENSOR)
    assert res["status"] == "ERROR" and f"{missing}: {SENSOR}" in res["error"] and f"{other}: {SENSOR}" not in res["error"]


# --- Phản ví dụ: nguồn im lặng, mất log, nguồn không xuất hiện trong cụm ----------------------------------------------------------


def test_a_silent_source_that_left_no_alert_in_the_cluster_still_blocks(registry) -> None:
    """Nguồn thứ hai (im lặng, không alert nào trong cụm) nằm trong inventory: thiếu bằng chứng của nó thì không VERIFIED dù cảm biến của cụm đủ."""
    registry(inventory(SENSOR, OTHER), "".join(layer(SENSOR, k) for k in coverage.LAYERS))
    res = observe(SENSOR)
    assert res["status"] == "ERROR" and f"operational: {OTHER}" in res["error"] and f"data: {OTHER}" in res["error"]


def test_a_source_with_operational_but_no_data_evidence_is_log_loss_not_coverage(registry) -> None:
    """Nguồn hoạt động nhưng chưa có bằng chứng dữ liệu về đủ (mất log): không VERIFIED."""
    registry(inventory(SENSOR, OTHER), "".join(layer(SENSOR, k) for k in coverage.LAYERS) + layer(OTHER, "operational"))
    res = observe(SENSOR)
    assert res["status"] == "ERROR" and f"data: {OTHER}" in res["error"] and f"operational: {OTHER}" not in res["error"]


def test_the_investigation_source_need_not_appear_in_the_cluster(registry) -> None:
    """Nguồn cần để trả lời q1 có thể chỉ thấy IP đối tác: có đủ ba lớp cho cả hai nguồn thì VERIFIED, record chỉ trích cảm biến của cụm."""
    registry(*full(SENSOR, OTHER))
    res = observe(SENSOR)
    assert res["status"] == "FOUND" and res["total_hits"] == 2 and [r["value"] for r in res["records"]] == [SENSOR]


def test_cluster_sensor_missing_from_the_inventory_blocks(registry) -> None:
    registry(*full(OTHER))
    res = observe(SENSOR)
    assert res["status"] == "ERROR" and f"cảm biến {SENSOR} của cụm không nằm trong khai báo" in res["error"]


# --- Hết hạn, thiếu dữ liệu, dữ liệu tương lai --------------------------------------------------------------------------------------


@pytest.mark.parametrize("window", [
    ("2022-01-24T00:00:00Z", "2022-01-25T00:00:00Z"),  # bắt đầu muộn hơn cửa sổ (23T20:10)
    ("2022-01-23T00:00:00Z", "2022-01-24T08:00:00Z"),  # hết hạn trước cuối cửa sổ (24T08:20)
], ids=["starts_late", "expired_early"])
def test_expired_or_partial_coverage_does_not_count(registry, window) -> None:
    registry(*full(SENSOR, window=window))
    assert observe(SENSOR)["status"] == "ERROR"


def test_attesting_the_future_does_not_let_a_window_beyond_collected_data_verify(registry) -> None:
    """Realtime: phần cửa sổ sau thời điểm đã thu thập chưa tồn tại. Phê duyệt hạn dài không biến nó thành đã quan sát."""
    registry(*full(SENSOR, window=("2022-01-01T00:00:00Z", "2022-12-31T00:00:00Z")))
    res = observe(SENSOR, edges=("2022-01-23T00:00:00Z", "2022-01-24T05:00:00Z"))  # dữ liệu mới tới 05:00, cửa sổ tới 08:20
    assert res["status"] == "ERROR" and "vượt khoảng dữ liệu" in res["error"]


def test_window_before_the_start_of_the_data_does_not_verify(registry) -> None:
    registry(*full(SENSOR))
    res = observe(SENSOR, edges=("2022-01-24T00:00:00Z", "2022-01-25T00:00:00Z"))
    assert res["status"] == "ERROR" and "vượt khoảng dữ liệu" in res["error"]


# --- Phê duyệt không hợp lệ ------------------------------------------------------------------------------------------------------


def test_inferred_or_observed_entries_are_not_counted(registry) -> None:
    for level in ("INFERRED", "OBSERVED"):
        registry(inventory(SENSOR, assurance=level, provenance=None, evidence=None),
                 "".join(layer(SENSOR, k, assurance=level, provenance=None, evidence=None) for k in coverage.LAYERS))
        assert observe(SENSOR)["status"] == "ERROR"


def test_entries_of_another_scenario_are_not_counted(registry) -> None:
    registry(inventory(SENSOR, scenario="russellmitchell"), "".join(layer(SENSOR, k, scenario="russellmitchell") for k in coverage.LAYERS))
    assert observe(SENSOR)["status"] == "ERROR"


@pytest.mark.parametrize("missing", ["provenance", "evidence"])
def test_authorized_without_provenance_or_evidence_is_rejected(registry, missing) -> None:
    registry(inventory(SENSOR, **{missing: None}))
    res = observe(SENSOR)
    assert res["status"] == "ERROR" and missing in res["error"]
    registry(inventory(SENSOR), layer(SENSOR, "operational", **{missing: None}))
    assert missing in observe(SENSOR)["error"]


def test_duplicate_ids_bad_layers_and_bad_windows_are_rejected(registry) -> None:
    registry(inventory(SENSOR) + inventory(SENSOR))
    assert "trùng" in observe(SENSOR)["error"]
    registry(inventory(SENSOR), layer(SENSOR, "operational", id="x", layer="heartbeat"))
    assert "layer" in observe(SENSOR)["error"]
    registry(inventory(SENSOR), layer(SENSOR, "operational", window=("2022-01-25T00:00:00Z", "2022-01-23T00:00:00Z")))
    assert "valid_from" in observe(SENSOR)["error"]
    registry(inventory())
    assert "sources" in observe(SENSOR)["error"]


def test_revoking_takes_effect_on_the_next_call(registry) -> None:
    registry(*full(SENSOR))
    assert verified(observe(SENSOR))
    registry()
    assert not verified(observe(SENSOR))
    registry(*full(SENSOR))
    registry(inventory(SENSOR), "".join(layer(SENSOR, "operational") for _ in range(1)))  # bỏ lớp data
    assert not verified(observe(SENSOR))


def test_cluster_without_alerts_cannot_be_covered(registry) -> None:
    registry(*full(SENSOR))
    assert observe()["status"] == "ERROR"
