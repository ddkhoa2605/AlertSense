"""Fixture dùng chung cho test triage."""

from __future__ import annotations

import pytest

from src.tools import coverage


def write_coverage(path, sources=("HOST_SENSOR",), layers=("operational", "data"), valid_from="2022-01-01T00:00:00Z", valid_to="2022-03-01T00:00:00Z",
                   declared=True, scenario="shaw") -> None:
    """Ghi config/coverage.yaml giả: inventory khai báo `sources` (nếu `declared`) và, cho từng nguồn, các lớp trong `layers` phủ [valid_from, valid_to)."""
    parts = []
    if declared:
        parts.append("inventories:\n  - id: inv\n    scenario: " + scenario + "\n    sources: " + str(list(sources))
                     + "\n    assurance: AUTHORIZED\n    provenance: fixture của test\n    evidence: fixture của test\n")
    layer_rows = "".join(
        f"  - id: {s}_{k}\n    scenario: {scenario}\n    source: {s}\n    layer: {k}\n    valid_from: '{valid_from}'\n    valid_to: '{valid_to}'\n"
        "    assurance: AUTHORIZED\n    provenance: fixture của test\n    evidence: fixture của test\n"
        for s in sources for k in layers
    )
    if layer_rows:
        parts.append("attestations:\n" + layer_rows)
    path.write_text("".join(parts) or "inventories: []\n", encoding="utf-8")


@pytest.fixture
def attested_sensor(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Bao phủ ĐỦ ba lớp (declared, operational, data) cho cảm biến `HOST_SENSOR` của kịch bản `shaw` trong cả tháng 01-02/2022.

    Các test pipeline THẬT về dòng đóng (tls_noise, infra_noise, suricata_mixed) dùng fixture này: coverage gate B đòi bao phủ thì mới gợi ý đóng, mặc định
    (config/coverage.yaml rỗng) thì không. Test về chính cổng nằm ở tests/test_triage/test_coverage_gate.py và không dùng fixture này.
    """
    path = tmp_path / "coverage.yaml"
    write_coverage(path)
    monkeypatch.setattr(coverage, "COVERAGE_PATH", path)
