"""A1.6 (2.8): bọc pipeline bằng LangGraph StateGraph. Mỗi node gọi hàm thuần đã có, nên verdict phải giống hệt hàm thuần."""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.fernet import Fernet

from src.agents.triage.budget import Budget
from src.agents.triage.contracts import validate
from src.agents.triage.graph import build_triage_graph, run_clusters_graph
from src.agents.triage.guard.mapping_store import EncryptedMappingStore
from src.agents.triage.investigate import EvidenceIds
from src.agents.triage.pipeline import ClusterTrace, run_clusters
from src.context import SimulatedCMDB
from tests.test_triage.test_pipeline import PE_BTP, PE_TP, WS_BENIGN, WS_CLUSTER
from tests.test_triage.test_pipeline_scope import MAIL, NO_TEMPLATE, CitingLLM, _env

SIX = [WS_CLUSTER, WS_BENIGN, PE_TP, PE_BTP, MAIL, NO_TEMPLATE]  # hai family, một template + Classifier, một không template
RUN_ID = "run-20261122-dev-D"
VOLATILE = {"latency_ms"}


@pytest.fixture
def cmdb_env(tmp_path):
    mapping = EncryptedMappingStore(tmp_path / "mapping.enc", Fernet.generate_key())
    return mapping, SimulatedCMDB(mapping)


def _ledger(ledger: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{k: v for k, v in e.items() if k != "retrieved_at"} for e in ledger]  # retrieved_at theo giờ chạy


def _strip(verdict: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in verdict.items() if k not in VOLATILE}


@pytest.mark.parametrize("config", ["D", "C"])
def test_graph_matches_plain_pipeline(cmdb_env, config: str) -> None:
    """Verdict từ graph == verdict từ hàm thuần trên 6 cụm (bỏ qua latency_ms), kể cả evidence ledger."""
    env = _env(cmdb_env, classifier=CitingLLM())
    plain = run_clusters(SIX, env, config=config, run_id=RUN_ID)
    graph = run_clusters_graph(SIX, env, config=config, run_id=RUN_ID)
    assert [_strip(v) for v in graph.verdicts] == [_strip(v) for v in plain.verdicts]
    assert _ledger(graph.ledger) == _ledger(plain.ledger)
    assert {k: v for k, v in graph.run.items() if k not in ("started_at", "finished_at")} == {
        k: v for k, v in plain.run.items() if k not in ("started_at", "finished_at")}


@pytest.mark.parametrize("config", ["D", "C"])
def test_graph_matches_plain_pipeline_when_budget_runs_out(cmdb_env, config: str) -> None:
    """Luật hết ngân sách (không đóng cụm) nằm ở bước dùng chung, nên graph phải giống hàm thuần cả khi hết ngân sách."""
    env = _env(cmdb_env, classifier=CitingLLM("BTP"))
    env.budget = Budget(max_tool_calls=1)
    plain = run_clusters(SIX, env, config=config, run_id=RUN_ID)
    graph = run_clusters_graph(SIX, env, config=config, run_id=RUN_ID)
    assert any(e["status"] == "SKIPPED_BUDGET" for e in plain.ledger)  # ca thử có thật sự hết ngân sách
    assert [_strip(v) for v in graph.verdicts] == [_strip(v) for v in plain.verdicts]
    assert not any(v["label"] in ("FP", "BTP") and v["close_suggestion_allowed"] for v in graph.verdicts
                   if any(e["status"] == "SKIPPED_BUDGET" and e["cluster_id"] == v["cluster_id"] for e in graph.ledger))


def test_graph_family_branch_goes_through_the_shared_budget_downgrade(cmdb_env, monkeypatch) -> None:
    """Chốt chống lệch: nếu graph tự dựng verdict family riêng thì luật hạ nhãn của pipeline sẽ không chạy ở đây."""
    from src.agents.triage import pipeline

    seen: list[str] = []
    real = pipeline._downgrade_if_budget_skipped
    monkeypatch.setattr(pipeline, "_downgrade_if_budget_skipped",
                        lambda verdict, ledger: (seen.append(verdict["cluster_id"]), real(verdict, ledger))[1])
    run_clusters_graph([WS_CLUSTER, PE_TP], _env(cmdb_env, classifier=None), run_id=RUN_ID)
    assert set(seen) == {WS_CLUSTER, PE_TP}


def test_graph_verdicts_are_valid_for_every_branch(cmdb_env) -> None:
    out = run_clusters_graph(SIX, _env(cmdb_env, classifier=CitingLLM()), run_id=RUN_ID)
    assert all(validate(v, "verdict") == [] for v in out.verdicts)
    assert {v["path"] for v in out.verdicts} == {"family", "out_of_family"}
    assert all(isinstance(t, ClusterTrace) for t in out.traces)


def test_graph_has_the_expected_nodes(cmdb_env) -> None:
    graph = build_triage_graph(_env(cmdb_env, classifier=None), config="D")
    nodes = set(graph.get_graph().nodes) - {"__start__", "__end__"}
    assert {"route", "plan", "investigate", "fill_slots", "entail", "assemble", "classify", "no_template", "verify"} <= nodes


def test_graph_never_raises_on_scope_and_shares_evidence_ids(cmdb_env) -> None:
    out = run_clusters_graph([NO_TEMPLATE, MAIL, WS_CLUSTER], _env(cmdb_env, classifier=CitingLLM()), run_id=RUN_ID)
    ids = [e["evidence_id"] for e in out.ledger]
    assert len(ids) == len(set(ids)) and ids[0] == "ev-0001"  # chung một EvidenceIds trong cả run


def test_single_cluster_invoke_returns_verdict_and_trace(cmdb_env) -> None:
    env = _env(cmdb_env, classifier=None)
    graph = build_triage_graph(env, config="D")
    state = graph.invoke({"cluster": env.clusters[WS_CLUSTER], "run_id": RUN_ID, "ids": EvidenceIds()})
    assert state["verdict"]["cluster_id"] == WS_CLUSTER and state["trace"].verdict is state["verdict"]
