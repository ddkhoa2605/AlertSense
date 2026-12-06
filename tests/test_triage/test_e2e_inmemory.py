"""Tích hợp: CLI → pipeline → tool THẬT (related_alerts, asset_lookup) → Verifier đọc file .gz thật.

Mọi tool là bản thật, gồm 3 template `log_search` (src/tools/log_search.py, thay bản tạm từ 19/11: bản tạm tự đăng ký
lại template nên lỗi "đăng ký hai lần" khi chạy riêng file này). Dữ liệu là alert tự dựng, không phải dev thật: bước kiểm
trên dev nằm ở `scripts/` / buổi tích hợp.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.fernet import Fernet

import src.tools.log_search  # noqa: F401  (đăng ký 3 template thật)
from src.agents.triage import __main__ as cli
from src.agents.triage.environment import build_environment, ensure_tools_loaded
from src.agents.triage.guard.mapping_store import EncryptedMappingStore
from src.agents.triage.pipeline import run_clusters
from src.context import SimulatedCMDB
from src.tools import base
from tests.test_tools.fakes import InMemoryStore, make_alert

NORM = "alerts-dev-shaw"
SRC, OTHER_SRC = "NET_EXT.122", "NET_EXT.7"


def _cluster(cid: str, rule: str, host: str, src: str | None, alerts: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": "1", "cluster_id": cid, "cluster_config_version": "v1", "scenario": "shaw", "split": "dev",
        "key": {"rule_id": rule, "host": host, "src_ip": src}, "first_ts": alerts[0]["@timestamp"],
        "last_ts": alerts[-1]["@timestamp"], "alert_count": len(alerts), "doc_ids": [a["doc_id"] for a in alerts],
        "representative_doc_id": alerts[0]["doc_id"], "suricata_signatures": [], "suppression": None, "reopen": False,
    }


@pytest.fixture
def world(tmp_path):
    mapping = EncryptedMappingStore(tmp_path / "mapping.enc", Fernet.generate_key())
    user = mapping.pseudonymize("USER", "jhall")  # local_account
    tp = [make_alert(f"w{i}", f"2022-01-24T02:1{i}:00.000000Z", "31101", url=f"/p{i}",
                     user_agent="WPScan v3.8.20" if i == 0 else "-") for i in range(6)]
    benign = [make_alert(f"b{i}", f"2022-01-24T02:2{i}:00.000000Z", "31101", src_ip=OTHER_SRC, url="/remote.php/dav/files/USER_A/Photo.jpg?x=32&y=32&preview=1",  # 4.4c: 404 ảnh thu nhỏ Nextcloud
                         user_agent="Mozilla/5.0") for i in range(2)]
    noise = [
        make_alert("scan31151", "2022-01-24T03:00:00.000000Z", "31151", user_agent="WPScan v3.8.20"),  # cùng nguồn
        make_alert("pam1", "2022-01-24T02:25:00.000000Z", "5503", src_ip=OTHER_SRC,
                   rule={"id": "5503", "level": 5, "groups": ["authentication_failed"], "mitre": [], "description": "x"}),  # không phải quét: chỉ làm cửa sổ có log
        make_alert("hostscan", "2022-01-24T03:00:00.000000Z", "31101", host="HOST_005", src_ip="NET_EXT.9"),
    ]
    sudo = [make_alert("sd1", "2022-01-24T03:30:00.000000Z", "5402", host="HOST_005", src_ip=None, user=user,
                       process="sudo")]
    alerts = tp + benign + noise + sudo
    clusters = {
        "cl-shaw-1": _cluster("cl-shaw-1", "31101", "HOST_004", SRC, tp),
        "cl-shaw-2": _cluster("cl-shaw-2", "31101", "HOST_004", OTHER_SRC, benign),
        "cl-shaw-3": _cluster("cl-shaw-3", "5402", "HOST_005", None, sudo),
    }
    norm = tmp_path / "norm"
    norm.mkdir()
    with gzip.open(norm / "shaw.jsonl.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(a) + "\n" for a in alerts)
    store = InMemoryStore(alerts, clusters)
    return store, SimulatedCMDB(mapping), norm


def _env(world):
    store, cmdb, norm = world
    return build_environment(store, cmdb=cmdb, norm_dir=norm)


def test_all_demo_tools_are_registered_once_log_search_stand_ins_exist() -> None:
    import src.tools.asset_lookup  # noqa: F401
    import src.tools.related_alerts  # noqa: F401

    assert base.missing_implementations() == []


def test_ensure_tools_loaded_names_what_is_missing(monkeypatch) -> None:
    monkeypatch.delitem(base._IMPLS, ("log_search", "session_process"))
    with pytest.raises(RuntimeError, match="log_search/session_process"):
        ensure_tools_loaded()


def test_three_clusters_end_to_end_with_real_tools(world) -> None:
    out = run_clusters(["cl-shaw-1", "cl-shaw-2", "cl-shaw-3"], _env(world))
    assert out.run["context_tag"] == "context-v2"
    tp, benign, priv = out.verdicts
    assert (tp["label"], tp["priority"], tp["verifier"]) == ("TP", "HIGH", "pass")
    assert {s: f["value"] for s, f in tp["fact_slots"].items() if s not in ("probe_paths", "request_explained", "web_followup")} == {
        "scanner_signature": "WPSCAN", "scan_activity_same_source": "FOUND", "scan_breadth": "WIDE",
        "source_host_breadth": "NARROW",  # tool thật hosts_touched_by_source trên kho trong bộ nhớ (v3)
        "source_peer_breadth": "UNRESOLVED"}  # v6 (W5): cửa sổ ±10 phút bắt đầu trước dữ liệu, chỉ chặn đóng, TP không đổi
    assert (benign["label"], benign["verifier"], benign["close_suggestion_allowed"]) == ("BTP", "pass", True)
    assert (priv["family"], priv["label"], priv["priority"], priv["verifier"]) == (
        "privilege_escalation", "TP", "CRITICAL", "pass")
    assert priv["fact_slots"]["actor_class"]["value"] == "LOCAL_ACCOUNT"  # CMDB thật qua CmdbRecordStore


def test_context_tag_can_be_explicitly_overridden(world) -> None:
    store, cmdb, norm = world
    env = build_environment(store, cmdb=cmdb, norm_dir=norm, context_tag="context-v1")
    assert run_clusters(["cl-shaw-1"], env).run["context_tag"] == "context-v1"


def test_wpscan_cluster_does_not_match_itself_for_same_source_activity(world) -> None:
    """Cụm 31101 chỉ có alert 31101 của chính nó thì same_source phải ra NONE, không tự khớp (lỗi đã lường trước)."""
    store, cmdb, norm = world
    store.alerts[:] = [a for a in store.alerts if a["doc_id"] != "scan31151"]
    out = run_clusters(["cl-shaw-1"], build_environment(store, cmdb=cmdb, norm_dir=norm))
    assert out.verdicts[0]["fact_slots"]["scan_activity_same_source"]["value"] == "NONE"
    assert out.verdicts[0]["label"] == "NEEDS_EVIDENCE"  # WPSCAN + NONE: không khớp dòng nào


def test_cli_prints_the_story_and_writes_files(world, tmp_path, capsys) -> None:
    out_dir = tmp_path / "runs"
    code = cli.main(["run", "--cluster", "cl-shaw-1", "--out", str(out_dir)], env_factory=lambda a: _env(world))
    text = capsys.readouterr().out
    assert code == 0
    for expected in ("Câu hỏi và bằng chứng:", "scanner_signature = WPSCAN", "Entailment: dòng 1",
                     "Verdict: TP / HIGH | Verifier: pass", "web_scan#q1"):
        assert expected in text
    (folder,) = list(out_dir.iterdir())
    assert (folder / "verdict.json").exists() and (folder / "ledger.jsonl").exists()


def test_cli_triages_clusters_outside_every_family_as_needs_evidence(world, capsys) -> None:
    """A2.3: cụm không family và KHÔNG template vẫn ra verdict, không ném OutOfScopeError.

    Dùng rule 86601 với một chữ ký không template nào nhận: `select_template` không bao giờ áp `generic` cho 86601 (host
    của Suricata là cảm biến), nên đây là đường "chưa có template" duy nhất còn lại sau khi `generic` được duyệt (2b)."""
    store, cmdb, norm = world
    alert = make_alert("p", "2022-01-24T02:25:00.000000Z", "86601", signature="SURICATA STREAM reassembly overlap")
    cluster = _cluster("cl-shaw-9", "86601", "HOST_004", OTHER_SRC, [alert])
    cluster["suricata_signatures"] = ["SURICATA STREAM reassembly overlap"]
    store.clusters["cl-shaw-9"] = cluster
    code = cli.main(["run", "--cluster", "cl-shaw-9", "--no-write"],
                    env_factory=lambda a: build_environment(store, cmdb=cmdb, norm_dir=norm))
    out = capsys.readouterr().out
    assert code == 0 and "ngoài family, chưa có template" in out and "cl-shaw-9=NEEDS_EVIDENCE" in out


def test_cli_triages_an_out_of_family_cluster_through_the_generic_template(world, capsys) -> None:
    """`generic` v3 đã duyệt (2b): cụm ngoài family có src_ip đi qua template. Không có LLM nên verdict vẫn là
    NEEDS_EVIDENCE, và ngoài family thì không bao giờ gợi ý đóng."""
    store, cmdb, norm = world
    pam = next(a for a in store.alerts if a["doc_id"] == "pam1")  # alert có thật trong kho (rule 5503, nguồn OTHER_SRC)
    store.clusters["cl-shaw-10"] = _cluster("cl-shaw-10", "5503", "HOST_004", OTHER_SRC, [pam])
    code = cli.main(["run", "--cluster", "cl-shaw-10", "--no-write"],
                    env_factory=lambda a: build_environment(store, cmdb=cmdb, norm_dir=norm))
    out = capsys.readouterr().out
    assert code == 0 and "ngoài family, template generic@3" in out and "cl-shaw-10=NEEDS_EVIDENCE" in out
    # q1 theo nguồn thấy alert quét 31101 của CÙNG nguồn trên cùng host (cụm cl-shaw-2), mà q1 cũ (khoá theo host + loại
    # theo rule) cũng thấy; điểm mới là nó không cần cùng host. Không có LLM nên verdict vẫn NEEDS_EVIDENCE.
    assert "generic#q1" in out and "scan_alerts_from_source" in out
    assert "gợi ý đóng: không" in out  # ngoài family không bao giờ đóng


def test_cli_reports_unknown_cluster_with_exit_code_1(world, capsys) -> None:
    code = cli.main(["run", "--cluster", "cl-shaw-404", "--no-write"], env_factory=lambda a: _env(world))
    assert code == 1 and "cl-shaw-404" in capsys.readouterr().err


def test_terminal_output_neutralises_escape_sequences_from_logs(world, capsys) -> None:
    store, cmdb, norm = world
    store.alerts[0]["user_agent"] = "WPScan \x1b[2J\x1b[31mXOA MAN HINH"  # log do kẻ tấn công kiểm soát
    cli.main(["run", "--cluster", "cl-shaw-1", "--no-write"],
             env_factory=lambda a: build_environment(store, cmdb=cmdb, norm_dir=norm))
    assert "\x1b" not in capsys.readouterr().out


def test_cluster_with_stale_host_token_is_rejected_loudly(world, capsys) -> None:
    """Cụm gom với token cũ (HOST_001) + dữ liệu chuẩn hóa token mới: phải báo lỗi, không im lặng ra NEEDS_EVIDENCE."""
    store, cmdb, norm = world
    store.clusters["cl-shaw-1"]["key"]["host"] = "HOST_001"
    code = cli.main(["run", "--cluster", "cl-shaw-1", "--no-write"],
                    env_factory=lambda a: build_environment(store, cmdb=cmdb, norm_dir=norm))
    err = capsys.readouterr().err
    assert code == 1 and "token giả danh khác nhau" in err and "out/clusters_check" in err


def test_missing_store_module_is_a_clear_error(capsys) -> None:
    if Path("src/tools/store.py").exists():
        pytest.skip("đã có store của Quân")
    code = cli.main(["run", "--cluster", "cl-shaw-1", "--no-write"])
    assert code == 1 and "store.py" in capsys.readouterr().err
