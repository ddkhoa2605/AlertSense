"""scripts/sample_blind.py: tầng gán mù theo đúng hành vi đã dùng để rút mẫu, chỉ dữ liệu giả."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[2] / "scripts" / "sample_blind.py"
_SPEC = importlib.util.spec_from_file_location("sample_blind", _PATH)
sample_blind = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(sample_blind)

ATTACKER = "NET_A.1.2"


@pytest.fixture
def l1(tmp_path):
    rows = ["c1,MALICIOUS,s,0", "c2,BENIGN,s,3", "c3,BENIGN,s,0", "c4,BENIGN,s,0", "c5,BENIGN,s,"]
    path = tmp_path / "l1.csv"
    path.write_text("\n".join(["cluster_id,primary_label,scenario,time_label_attack_alerts", *rows]), encoding="utf-8")
    return path


def test_strata_match_only_the_src_ip_of_the_cluster_key(l1):
    def c(cid, src=None, **extra):
        return {"cluster_id": cid, "key": {"src_ip": src, "host": "HOST_1"}, **extra}

    clusters = [c("c1"), c("c2"), c("c3", ATTACKER), c("c4", dst_ip=ATTACKER), c("c5", "NET_A.9.9")]
    assert sample_blind.build_strata(clusters, l1, {"s": {ATTACKER}}) == {
        "c1": "attack", "c2": "benign_priority", "c3": "benign_priority", "c4": "benign_other", "c5": "benign_other",
    }  # fmt: skip
    assert "host trùng" not in sample_blind.__doc__


def test_missing_attacker_file_stops_instead_of_dropping_the_ip_match(tmp_path, monkeypatch):
    path = tmp_path / "l1_attacker_ips_dev.md"
    with pytest.raises(SystemExit, match="l1_attacker_ips_dev.md.*--arbiter"):
        sample_blind.attacker_tokens(path, None)
    monkeypatch.setattr(sample_blind, "pseudonymize_ip", lambda ip, _: f"T_{ip}")
    path.write_text("# tiêu đề\n- shaw: 10.0.0.1, 10.0.0.2\n", encoding="utf-8")
    assert sample_blind.attacker_tokens(path, None) == {"shaw": {"T_10.0.0.1", "T_10.0.0.2"}}
