"""Coverage gate B (05/12): ba family đóng cụm bằng bằng chứng âm tính chỉ gợi ý đóng khi cảm biến của cụm có phê duyệt bao phủ.

Cùng cụm, cùng alert, chỉ khác config/coverage.yaml: có phê duyệt AUTHORIZED phủ trọn ±6 giờ thì đóng như trước, không có thì NEEDS_EVIDENCE với lý do
MISSING_EVIDENCE (retriage mở lại khi có phê duyệt), mọi điều kiện đóng khác vẫn đạt. Pipeline thật, tool thật.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from src.tools import coverage
from tests.test_triage.conftest import write_coverage
from tests.test_triage.test_families_next_pipeline import _baseline
from tests.test_triage.test_families_next_pipeline import _triage as infra_triage
from tests.test_triage.test_suricata_mixed import GOOD_OWN
from tests.test_triage.test_suricata_mixed import _v as mixed_verdict
from tests.test_triage.test_tls_v4_pipeline import REC, _s
from tests.test_triage.test_tls_v4_pipeline import _triage as tls_triage

MISSING = {"code": "MISSING_EVIDENCE", "slots": ["observation_coverage"], "rounds": 1}


def reason(v: dict) -> dict:
    """ne_reason không kể `attention`: mức ưu tiên là fail-safe HIGH khi chưa hỏi q8, không thuộc việc kiểm cổng này."""
    return {k: x for k, x in v["ne_reason"].items() if k != "attention"}


def attest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **options) -> None:
    path = tmp_path / "coverage.yaml"
    write_coverage(path, **options)
    monkeypatch.setattr(coverage, "COVERAGE_PATH", path)


@pytest.fixture(autouse=True)
def no_attestation_by_default(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(coverage, "COVERAGE_PATH", tmp_path / "absent.yaml")


def slots(v: dict) -> dict[str, str]:
    return {k: f["value"] for k, f in v["fact_slots"].items()}


def tls(tmp_path):
    return tls_triage(tmp_path, [_s("o1", "2022-01-29T10:00:00Z", REC)], [REC])


def test_tls_noise_without_coverage_does_not_close_although_every_other_condition_holds(tmp_path) -> None:
    v = tls(tmp_path)
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)
    assert reason(v) == MISSING and slots(v)["observation_coverage"] == "UNRESOLVED"
    assert (slots(v)["related_ip_activity"], slots(v)["cluster_unexplained_alerts"], slots(v)["cluster_signatures"],
            slots(v)["source_peer_breadth"]) == ("NONE", "NONE", "TLS_INVALID_ONLY", "NARROW")


def test_tls_noise_with_full_coverage_closes(tmp_path, monkeypatch) -> None:
    attest(tmp_path, monkeypatch)
    v = tls(tmp_path / "run")
    assert (v["label"], v["close_suggestion_allowed"], slots(v)["observation_coverage"]) == ("BTP", True, "VERIFIED")
    assert v["verifier"] == "pass" and "ne_reason" not in v


@pytest.mark.parametrize("options", [
    {"valid_from": "2022-01-29T10:00:00Z"},                # coverage bắt đầu muộn hơn cửa sổ ±6 giờ
    {"valid_to": "2022-01-29T12:00:00Z"},                  # coverage hết hạn sớm hơn cửa sổ ±6 giờ
    {"sources": ("HOST_OTHER",)},                          # cảm biến của cụm không nằm trong khai báo
    {"layers": ("operational",)},                          # mất log: chưa có lớp data
    {"layers": ("data",)},                                 # chưa có lớp operational
    {"layers": ()},                                        # chỉ có declared
    {"declared": False},                                   # có operational + data nhưng không có khai báo nguồn
    {"sources": ("HOST_SENSOR", "HOST_SILENT"), "layers": ("operational", "data"), "_silent_without_evidence": True},  # nguồn im lặng ngoài cụm
], ids=["starts_late", "expired", "foreign_sensor", "no_data_layer", "no_operational_layer", "declared_only", "no_declaration", "silent_source"])
def test_partial_or_foreign_coverage_does_not_count(tmp_path, monkeypatch, options) -> None:
    options = dict(options)
    if options.pop("_silent_without_evidence", False):
        # HOST_SILENT khai báo nhưng chỉ HOST_SENSOR có bằng chứng operational + data
        path = tmp_path / "coverage.yaml"
        write_coverage(path, sources=("HOST_SENSOR",))
        text = path.read_text(encoding="utf-8").replace("sources: ['HOST_SENSOR']", "sources: ['HOST_SENSOR', 'HOST_SILENT']")
        path.write_text(text, encoding="utf-8")
        monkeypatch.setattr(coverage, "COVERAGE_PATH", path)
    else:
        attest(tmp_path, monkeypatch, **options)
    v = tls(tmp_path / "run")
    assert (v["label"], v["close_suggestion_allowed"], reason(v)) == ("NEEDS_EVIDENCE", False, MISSING)


def test_revoking_the_attestation_stops_the_closure_on_the_next_triage(tmp_path, monkeypatch) -> None:
    attest(tmp_path, monkeypatch)
    assert tls(tmp_path / "one")["close_suggestion_allowed"] is True
    (tmp_path / "coverage.yaml").write_text("attestations: []\n", encoding="utf-8")
    assert tls(tmp_path / "two")["close_suggestion_allowed"] is False


def test_the_closing_rows_stay_closed_when_a_blocking_condition_is_added_even_with_coverage(tmp_path, monkeypatch) -> None:
    """Có phê duyệt bao phủ không nới điều kiện nào khác: alert thứ hai mang chữ ký lạ vẫn chặn đóng."""
    attest(tmp_path, monkeypatch)
    v = tls_triage(tmp_path, [_s("o1", "2022-01-29T10:00:00Z", REC), _s("o2", "2022-01-29T10:01:00Z", "ET MALWARE Something")], [REC])
    assert (v["label"], v["close_suggestion_allowed"]) == ("NEEDS_EVIDENCE", False)


@pytest.mark.usefixtures("authorized_allowlist")
def test_infra_noise_closes_only_with_coverage(tmp_path, monkeypatch) -> None:
    (tmp_path / "without").mkdir()
    (tmp_path / "with").mkdir()
    v = infra_triage(tmp_path / "without", *_baseline())
    assert (v["family"], v["label"], v["close_suggestion_allowed"], reason(v)) == ("infra_noise", "NEEDS_EVIDENCE", False, MISSING)
    attest(tmp_path, monkeypatch)
    v = infra_triage(tmp_path / "with", *_baseline())
    assert (v["label"], v["close_suggestion_allowed"]) == ("BTP", True)


@pytest.mark.usefixtures("authorized_allowlist")
def test_suricata_mixed_closes_only_with_coverage(tmp_path, monkeypatch) -> None:
    (tmp_path / "without").mkdir()
    (tmp_path / "with").mkdir()
    v, _ = mixed_verdict(tmp_path / "without", GOOD_OWN)
    assert (v["family"], v["label"], v["close_suggestion_allowed"]) == ("suricata_mixed", "NEEDS_EVIDENCE", False)
    assert v["ne_reason"]["code"] == "MISSING_EVIDENCE" and "observation_coverage" in v["ne_reason"]["slots"]
    attest(tmp_path, monkeypatch)
    v, _ = mixed_verdict(tmp_path / "with", GOOD_OWN)
    assert (v["label"], v["close_suggestion_allowed"]) == ("BTP", True)
