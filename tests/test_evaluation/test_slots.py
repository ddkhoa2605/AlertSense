"""Task 7b.2: lệnh slots so slot do LLM điền với bộ trích tất định, đo JSON / trích dẫn hợp lệ, latency, cost."""

import json

import pytest

from src.evaluation import slots
from tests.test_triage.test_llm_facts import WS_ORACLE, ScriptedLLM
from tests.test_triage.test_pipeline import WS_CLUSTER, cmdb_env, make_env  # noqa: F401 - cmdb_env là fixture

SCHEMA = {"properties": {"value": {"enum": ["WIDE", "NARROW", "UNRESOLVED"]},
                         "evidence_ids": {"items": {"enum": ["e1", "e2"]}}}}  # fmt: skip


@pytest.mark.parametrize("text, expected", [
    ('{"value": "WIDE", "evidence_ids": ["e1"]}', (True, True)),
    ('{"value": "UNRESOLVED", "evidence_ids": []}', (True, True)),
    ("không phải JSON", (False, False)),
    ('{"value": "WIDE"}', (False, False)),
    ('{"value": "HUGE", "evidence_ids": ["e1"]}', (True, False)),
    ('{"value": "WIDE", "evidence_ids": ["e9"]}', (True, False)),
    ('{"value": "WIDE", "evidence_ids": ["e1", "e1"]}', (True, False)),
    ('{"value": "WIDE", "evidence_ids": []}', (True, False)),
])  # fmt: skip
def test_check_reply(text, expected):
    assert slots.check_reply(text, SCHEMA)[:2] == expected


def _measure(cmdb_env, answers):  # noqa: F811
    llm = slots.RecordingLLM(ScriptedLLM(answers))
    extractor = slots.RecordingExtractor(llm)
    env = make_env(cmdb_env)
    cluster_ms = slots.measure([WS_CLUSTER], env, extractor)
    return extractor, llm, cluster_ms


def test_oracle_llm_matches_deterministic_on_every_slot(cmdb_env):  # noqa: F811
    extractor, llm, cluster_ms = _measure(cmdb_env, WS_ORACLE)
    assert [(r.slot, r.llm, r.deterministic) for r in extractor.rows] == [
        ("scanner_signature", "WPSCAN", "WPSCAN"), ("scan_breadth", "WIDE", "WIDE")]
    assert all(r.cluster_id == WS_CLUSTER for r in extractor.rows) and len(cluster_ms) == 1
    s = slots.summarize(extractor.rows, llm.calls, alerts=4)
    assert (s["match"], s["comparable"], s["json_ok"], s["cite_ok"], s["calls"]) == (2, 2, 2, 2, 2)
    assert s["cost_usd"] == pytest.approx(2 * (400 * 0.10 + 40 * 0.50) / 1e6)


def test_wrong_value_is_a_mismatch_not_a_failure(cmdb_env):  # noqa: F811
    extractor, llm, _ = _measure(cmdb_env, {**WS_ORACLE, "scan_breadth": ("NARROW", "url")})
    s = slots.summarize(extractor.rows, llm.calls, alerts=4)
    assert s["match"] == 1 and s["failed"] == 0 and s["per_slot"]["scan_breadth"]["mismatch"] == 1
    text = slots.render(s, provider="local", model="m", skills=False, sha="abc", clusters=1, cluster_p95_ms=5.0,
                        mismatches=[r for r in extractor.rows if r.llm != r.deterministic])
    assert "**1/2 (50.0%)**" in text and "| NARROW | WIDE |" in text


def test_broken_json_counts_against_json_validity_and_slot_is_rejected(cmdb_env):  # noqa: F811
    extractor, llm, _ = _measure(cmdb_env, {**WS_ORACLE, "scan_breadth": lambda *a: "không phải JSON"})
    s = slots.summarize(extractor.rows, llm.calls, alerts=4)
    breadth = [r for r in extractor.rows if r.slot == "scan_breadth"][0]
    assert breadth.failed and breadth.llm is None
    assert s["json_ok"] < s["calls"] and ("JSON không parse được", s["calls"] - s["json_ok"]) in s["problems"]


def test_select_clusters_alternates_families():
    class Store:
        data = {f"w{i}": "31101" for i in range(5)} | {"p1": "5402", "x1": "9999"}

        def cluster_ids(self):
            return list(self.data)

        def cluster(self, cid):
            return {"key": {"rule_id": self.data[cid]}, "suricata_signatures": []}

    policies = {"web_scan": {"family": "web_scan", "selectors": {"rule_ids": ["31101"]}},
                "privilege_escalation": {"family": "privilege_escalation", "selectors": {"rule_ids": ["5402"]}}}
    assert slots.select_clusters(Store(), policies, 3) == ["p1", "w0", "w1"]


def test_provider_is_required():
    with pytest.raises(SystemExit):
        slots.main([])


@pytest.mark.parametrize("name", ["test.jsonl", "val.jsonl"])
def test_only_dev_clusters_and_no_llm_before_the_check(tmp_path, monkeypatch, name):
    path = tmp_path / name
    split = name.split(".")[0]
    path.write_text(json.dumps({"cluster_id": "c1", "split": split}) + "\n", encoding="utf-8")
    monkeypatch.setattr("src.agents.triage.llm_clients.make_json_llm",
                        lambda *a, **k: pytest.fail("không được dựng LLM"))
    with pytest.raises(SystemExit):
        slots.main(["--provider", "local", "--clusters", str(path)])
