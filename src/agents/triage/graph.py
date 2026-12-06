"""Pipeline triage bọc bằng LangGraph `StateGraph` (A1.6): cùng các bước, cùng kết quả như `pipeline.run_clusters`.

```
route ─┬─ (có policy hoặc template) → plan → investigate ─┬─ (family) → fill_slots → entail → follow_up → assemble ─┐
       │                                                  └─ (ngoài family) → classify ─────────────────────────────┴→ verify → END
       └─ (không policy, không template) → no_template → END
```

Mỗi node chỉ gọi hàm thuần đã có (`plan`, `investigate`, `fill_slots`, `evaluate`...) và các bước dựng / kiểm verdict dùng
chung với `pipeline.py` (`_family_verdict`, `_out_of_family_verdict`, `_verify_verdict`); graph chỉ thêm điều phối và trạng
thái tường minh, không thêm quy tắc nào, nên luật mới ở pipeline (ví dụ hạ nhãn khi hết ngân sách) tự có ở đây. Verdict phải
giống hệt hàm thuần (trừ `latency_ms`); test `test_graph_matches_plain_pipeline` giữ điều đó. Hàm thuần vẫn là mặc định; graph là lớp bọc để quan sát từng bước.

Graph xử lý MỘT cụm mỗi lần `invoke`; `run_clusters_graph` chạy nhiều cụm và dựng `run.json` bằng chính `run_clusters`.
Không dùng checkpointer: không có interrupt, mỗi lần chạy độc lập.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from src.agents.triage.classifier import no_template_verdict
from src.agents.triage.entailment import Decision, evaluate
from src.agents.triage.facts import SlotFill, fill_slots
from src.agents.triage.investigate import EvidenceIds, Investigation, investigate
from src.agents.triage.pipeline import (
    ClusterTrace,
    Environment,
    RunOutput,
    _family_verdict,
    _out_of_family_verdict,
    _verify_verdict,
    follow_up_round,
    run_clusters,
)
from src.agents.triage.planner import PlannedQuestion, plan, plan_template
from src.agents.triage.policy import select_family
from src.agents.triage.templates import select_template
from src.agents.triage.verifier import VerifierResult


class TriageState(TypedDict, total=False):
    """Trạng thái của một cụm đi qua graph. Đầu vào: `cluster`, `run_id`, `ids`. Đầu ra: `verdict`, `trace`."""

    cluster: Mapping[str, Any]
    run_id: str
    ids: EvidenceIds  # dùng chung giữa các cụm của một run (D7)
    started: float
    policy: Mapping[str, Any] | None
    template: Mapping[str, Any] | None
    alert: Mapping[str, Any]
    planned: list[PlannedQuestion]
    investigation: Investigation
    extractor_before: Any
    fills: dict[str, SlotFill]
    decision: Decision | None
    rounds: int  # số lượt điều tra (R36)
    budget_blocked: bool  # lượt 2 có câu cần hỏi nhưng không đủ ngân sách
    verdict: dict[str, Any]
    verifier: VerifierResult | None
    trace: ClusterTrace


def _latency_ms(state: TriageState) -> int:
    return int((time.perf_counter() - state["started"]) * 1000)


def build_triage_graph(env: Environment, *, config: str = "D") -> CompiledStateGraph:
    def route(state: TriageState) -> dict[str, Any]:
        cluster = state["cluster"]
        policy = select_family(cluster, env.policies)
        template = None if policy is not None else select_template(cluster, env.templates)
        update: dict[str, Any] = {"started": time.perf_counter(), "policy": policy, "template": template}
        if policy is not None or template is not None:
            update["alert"] = env.alert_of(cluster)
        return update

    def after_route(state: TriageState) -> str:
        return "plan" if state["policy"] is not None or state["template"] is not None else "no_template"

    def plan_node(state: TriageState) -> dict[str, Any]:
        policy, cluster, alert = state["policy"], state["cluster"], state["alert"]
        planned = plan(cluster, alert, policy) if policy is not None else plan_template(cluster, alert, state["template"])
        return {"planned": planned}

    def investigate_node(state: TriageState) -> dict[str, Any]:
        cluster = state["cluster"]
        return {"investigation": investigate(
            state["planned"], env.toolbox_for(cluster), run_id=state["run_id"], cluster_id=cluster["cluster_id"],
            ids=state["ids"], budget=env.budget,
        )}

    def after_investigate(state: TriageState) -> str:
        return "fill_slots" if state["policy"] is not None else "classify"

    def fill_slots_node(state: TriageState) -> dict[str, Any]:
        extractor = env.fact_extractor
        before = extractor.snapshot() if extractor is not None else None
        fills = fill_slots(state["planned"], state["investigation"].ledger, state["policy"], llm_extractor=extractor)
        return {"extractor_before": before, "fills": fills}

    def entail_node(state: TriageState) -> dict[str, Any]:
        slots = {name: fill.value for name, fill in state["fills"].items()}
        return {"decision": evaluate(state["policy"], state["cluster"]["key"]["rule_id"], slots)}

    def follow_up_node(state: TriageState) -> dict[str, Any]:
        """Lượt 2 (R36), dùng chung `follow_up_round` với hàm thuần: tối đa một lượt thêm, nên graph vẫn không có vòng."""
        more = follow_up_round(
            state["cluster"], state["alert"], state["policy"], env, run_id=state["run_id"], ids=state["ids"],
            extractor=env.fact_extractor, planned=state["planned"], investigation=state["investigation"],
            fills=state["fills"], decision=state["decision"],
        )
        return {"planned": more.planned, "investigation": more.investigation, "fills": more.fills,
                "decision": more.decision, "rounds": more.rounds, "budget_blocked": more.budget_blocked}

    def assemble_node(state: TriageState) -> dict[str, Any]:
        verdict = _family_verdict(
            state["cluster"], state["policy"], state["decision"], state["fills"], state["planned"],
            state["investigation"].ledger, env, run_id=state["run_id"], latency_ms=_latency_ms(state),
            extractor_before=state["extractor_before"], rounds=state.get("rounds", 1),
            budget_blocked=state.get("budget_blocked", False),
        )
        return {"verdict": verdict}

    def classify_node(state: TriageState) -> dict[str, Any]:
        verdict = _out_of_family_verdict(
            state["cluster"], state["planned"], state["investigation"], env, run_id=state["run_id"],
            latency_ms=_latency_ms(state),
        )
        return {"verdict": verdict, "decision": None, "fills": {}}

    def verify_node(state: TriageState) -> dict[str, Any]:
        policy = state["policy"]
        rounds = state.get("rounds", 1)
        result, verdict = _verify_verdict(state["verdict"], state["investigation"].ledger, env, policy=policy,
                                          config=config, rounds=rounds)
        trace = ClusterTrace(state["cluster"], policy, state["planned"], state["investigation"],
                             state["fills"], state["decision"], result, verdict, state["template"], rounds=rounds)
        return {"verdict": verdict, "verifier": result, "trace": trace}

    def no_template_node(state: TriageState) -> dict[str, Any]:
        verdict = no_template_verdict(state["cluster"], run_id=state["run_id"])
        trace = ClusterTrace(state["cluster"], None, [], Investigation(), {}, None, None, verdict)
        return {"verdict": verdict, "trace": trace}

    graph = StateGraph(TriageState)
    for name, fn in (
        ("route", route), ("plan", plan_node), ("investigate", investigate_node), ("fill_slots", fill_slots_node),
        ("entail", entail_node), ("follow_up", follow_up_node), ("assemble", assemble_node), ("classify", classify_node), ("verify", verify_node),
        ("no_template", no_template_node),
    ):
        graph.add_node(name, fn)
    graph.add_edge(START, "route")
    graph.add_conditional_edges("route", after_route, {"plan": "plan", "no_template": "no_template"})
    graph.add_edge("plan", "investigate")
    graph.add_conditional_edges("investigate", after_investigate, {"fill_slots": "fill_slots", "classify": "classify"})
    graph.add_edge("fill_slots", "entail")
    graph.add_edge("entail", "follow_up")
    graph.add_edge("follow_up", "assemble")
    graph.add_edge("assemble", "verify")
    graph.add_edge("classify", "verify")
    graph.add_edge("verify", END)
    graph.add_edge("no_template", END)
    return graph.compile()


def run_clusters_graph(
    cluster_ids: Sequence[str],
    env: Environment,
    *,
    config: str = "D",
    out_dir: Path | str | None = None,
    run_id: str | None = None,
    now: datetime | None = None,
) -> RunOutput:
    """`run_clusters` với mỗi cụm đi qua graph. Kiểm đầu vào, dựng `run.json`, kiểm hợp đồng và ghi file giống hệt."""
    graph = build_triage_graph(env, config=config)

    def runner(cluster: Mapping[str, Any], _env: Environment, *, run_id: str, config: str, ids: EvidenceIds) -> ClusterTrace:
        return graph.invoke({"cluster": cluster, "run_id": run_id, "ids": ids})["trace"]

    return run_clusters(cluster_ids, env, config=config, out_dir=out_dir, run_id=run_id, now=now, runner=runner)
