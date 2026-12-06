"""Triage qua API: pipeline của Khoa → verdict → routing C1.4. Không lưu gì: lưu là việc của `repository.py`.

Không import FastAPI: CLI và eval dùng lại được. Cụm và alert đọc từ `NormalizedStore` (data/normalized + clusters) hoặc `OpenSearchStore` (ALERTSENSE_ALERT_STORE).
"""

from __future__ import annotations

import dataclasses
import logging
import re
import secrets
import threading
from collections.abc import Iterable, Mapping
from typing import Any

from src.agents.triage.contracts import validate
from src.agents.triage.guard.service import UNTRUSTED_FIELDS
from src.agents.triage.pipeline import CONFIGS, RUN_ID_MAX, Environment, OutOfScopeError, make_run_id, run_clusters
from src.agents.triage.policy import select_family
from src.api.triage.repository import TriageRecord
from src.correlation.engine import Incident, correlate
from src.correlation.tactics import cluster_tactics, kill_chain_sorted
from src.routing.engine import DEFAULT_THRESHOLDS, RoutingThresholds, build_context, route
from src.services.cost_guard import CostGuard
from src.tools.blast_radius import blast_radius
from src.tools.opensearch_store import OpenSearchStore
from src.tools.store import NormalizedStore, StoreDataError

RUN_ID = re.compile(r"run-[A-Za-z0-9_-]{4,64}")  # contracts/run.json#/$defs/run_id
SURICATA_RULE = "86601"  # host của alert Suricata là cảm biến
CLUSTER_ID = re.compile(r"cl-[a-z]+-[0-9]+")  # contracts/cluster.json
logger = logging.getLogger("alertsense.triage")


class ClusterNotFoundError(LookupError):
    pass


class AlertNotFoundError(LookupError):
    """doc_id không thuộc phạm vi của cụm (cụm, evidence của run mới nhất, cùng split + kịch bản). API trả 404."""


class TriageDataError(RuntimeError):
    """Dữ liệu cụm / alert lệch nhau (ví dụ cụm gom bằng token cũ). API trả 409."""


class OutOfFamilyError(ValueError):
    """Pipeline từ chối cụm vì phạm vi (OutOfScopeError). Từ 6.5 cụm ngoài family đi nhánh template / Classifier (#124),
    nên lỗi này chỉ còn là lưới an toàn: API trả 422."""


def is_run_id(value: str) -> bool:
    return bool(RUN_ID.fullmatch(value))


def api_run_id(split: str, config: str, cluster_id: str) -> str:
    """run_id của pipeline (theo giây) + 4 hex ngẫu nhiên: bấm triage hai lần trong một giây không trùng khoá runs."""
    suffix = secrets.token_hex(2)
    run_id = f"{make_run_id(split, config, cluster_id)}-{suffix}"
    return run_id if len(run_id) <= RUN_ID_MAX else f"{make_run_id(split, config)}-{suffix}"


class TriageService:
    def __init__(
        self,
        env: Environment,
        store: NormalizedStore | OpenSearchStore,
        thresholds: RoutingThresholds = DEFAULT_THRESHOLDS,
        cmdb: Any = None,
    ):
        self.env = env
        # 6.8: file là gốc; `sync_policies` thay env bằng bản có policy Lead đã duyệt. `env_lock` tách khỏi `_lock` vì
        # `_lock` giữ suốt một lần triage (20–30 giây khi dùng LLM), request đọc không được chờ.
        self.file_policies = dict(env.policies)
        self.policy_signature: tuple[Any, ...] = ()
        self.env_lock = threading.Lock()
        self.store = store
        self.cmdb = cmdb  # SimulatedCMDB cho blast radius (6.4); None thì endpoint trả 409
        self.thresholds = thresholds
        # Sự cố (D2.1) tính một lần lúc dựng: routing quy tắc 2 cần số tactic của sự cố chứa cụm.
        self.incidents: dict[str, Incident] = correlate(self.clusters(), store.alerts_in_cluster).by_cluster()
        # Một triage một lúc trong tiến trình: run_id lấy theo giây; DB (khoá chính runs) chặn trùng giữa tiến trình.
        self._lock = threading.Lock()

    def extractor_info(self) -> dict[str, Any]:
        """Bộ điền slot đang dùng (TRIAGE_EXTRACTOR) và thống kê LLM từ lúc dựng service; UI hiện cho analyst biết."""
        ex = self.env.fact_extractor
        if ex is None:
            return {"mode": "deterministic", "provider": None, "model": None, "effort": None, "llm_calls": 0,
                    "failed_calls": 0, "cost_usd": 0.0, "disagreements": 0}  # fmt: skip
        stats = ex.stats
        return {
            "mode": "llm-checked" if ex.checked else "llm",
            "provider": getattr(ex.llm, "provider", None),
            "model": stats.model or ex.llm.model,
            "effort": ex.llm.effort,
            "llm_calls": stats.calls,
            "failed_calls": stats.failed_calls,
            "cost_usd": round(stats.cost_usd, 6),
            "disagreements": stats.disagreement_count,
        }

    # --- Alert của cụm và sự cố (UI: xem alert gốc, trang sự cố) ---------------------------------------------------

    ALERT_FIELDS = ("doc_id", "@timestamp", "rule", "host", "src_ip", "dst_ip", "user", "src_user", "dst_user",
                    "process", "command_line", "url", "user_agent", "suricata_signature", "location", "full_log",
                    "untrusted_fields", "injection_suspect")  # fmt: skip

    def alerts(self, cluster_id: str, limit: int) -> tuple[int, list[dict[str, Any]]]:
        """(tổng số alert, tối đa `limit` alert đã giả danh, alert đại diện đứng đầu). Chỉ trường của NormalizedAlert."""
        cluster = self.cluster(cluster_id)
        try:
            alerts = list(self.store.alerts_in_cluster(cluster_id))
        except StoreDataError as exc:
            raise TriageDataError(str(exc)) from exc
        rep = cluster.get("representative_doc_id")
        alerts.sort(key=lambda a: (a.get("doc_id") != rep, a.get("@timestamp", "")))
        return len(alerts), [self.alert_view(a) for a in alerts[:limit]]

    @classmethod
    def alert_view(cls, alert: Mapping[str, Any]) -> dict[str, Any]:
        """Alert (đã giả danh từ ingest) chỉ còn trường của NormalizedAlert; client luôn biết trường nào là dữ liệu
        không tin cậy (guard D1.1). Không reveal: reveal chỉ qua /pseudonyms/{token}."""
        view = {k: alert[k] for k in cls.ALERT_FIELDS if k in alert}
        view.setdefault("untrusted_fields", list(UNTRUSTED_FIELDS))
        return view

    def alerts_by_doc(self, cluster: Mapping[str, Any], doc_ids: Iterable[str]) -> dict[str, Mapping[str, Any]]:
        """doc_id -> alert gốc (đã giả danh) trong đúng split + kịch bản của cụm; doc_id không có thì bỏ qua.

        Alert của cụm đi qua chỉ mục của store; alert truy hồi ngoài cụm (evidence) quét kịch bản một lần, vì
        `AlertStore` chưa có hàm tra theo doc_id."""
        wanted = set(doc_ids)
        try:
            found = {a["doc_id"]: a for a in self.store.alerts_in_cluster(cluster["cluster_id"]) if a["doc_id"] in wanted}
            if wanted - set(found):
                found |= {a["doc_id"]: a for a in self.store.scenario_alerts(cluster["scenario"])
                          if a["doc_id"] in wanted and a["doc_id"] not in found}  # fmt: skip
        except StoreDataError as exc:
            raise TriageDataError(str(exc)) from exc
        # Phạm vi = split + kịch bản (chưa có tenant): alert lệch phạm vi coi như không có.
        return {d: a for d, a in found.items() if (a.get("split"), a.get("scenario")) == (cluster["split"], cluster["scenario"])}

    def alert_index(self, cluster: Mapping[str, Any]) -> str:
        """Tên index alert của kịch bản chứa cụm (= `source.index` của evidence truy hồi alert)."""
        return self.store.index_for(cluster["scenario"])

    def raw_alert(self, cluster_id: str, doc_id: str, ledger: Iterable[Mapping[str, Any]] | None) -> dict[str, Any]:
        """Một alert gốc (đã giả danh) của cụm, chỉ khi `doc_id` thuộc cụm hoặc là `source.doc_id` của evidence trong
        `ledger` (run mới nhất của cụm, router truyền vào) có `source.index` là index alert của đúng split + kịch bản.
        Ngoài phạm vi: `AlertNotFoundError` (API trả 404, không nói lý do)."""
        cluster = self.cluster(cluster_id)
        index = self.alert_index(cluster)
        in_scope = doc_id in cluster["doc_ids"] or any(
            (src := e.get("source")) and (src.get("doc_id"), src.get("index")) == (doc_id, index) for e in ledger or ()
        )
        alert = self.alerts_by_doc(cluster, [doc_id]).get(doc_id) if in_scope else None
        if alert is None:
            raise AlertNotFoundError(doc_id)
        return self.alert_view(alert)

    def incident_list(self) -> list[Incident]:
        unique = {inc.incident_id: inc for inc in self.incidents.values()}
        return sorted(unique.values(), key=lambda i: (-len(i.tactics), i.first_ts, i.incident_id))

    def incident(self, incident_id: str) -> Incident | None:
        return next((i for i in self.incidents.values() if i.incident_id == incident_id), None)

    def tactics_of(self, cluster_id: str) -> list[str]:
        """Tactic của riêng một cụm (theo bảng của correlation), để trang sự cố xếp cụm vào từng bước kill-chain."""
        return kill_chain_sorted(cluster_tactics(self.store.alerts_in_cluster(cluster_id)))

    def template(self, template_id: str) -> Mapping[str, Any] | None:
        """Question template đã duyệt (`templates/*.json`, status approved) mà pipeline dùng cho cụm ngoài family."""
        return (self.env.templates or {}).get(template_id)

    def family_of(self, cluster: Mapping[str, Any], env: Environment | None = None) -> str | None:
        policy = select_family(cluster, (env or self.env).policies)
        return policy["family"] if policy else None

    def cluster(self, cluster_id: str) -> Mapping[str, Any]:
        if not CLUSTER_ID.fullmatch(cluster_id):
            raise ClusterNotFoundError(cluster_id)
        try:
            return self.store.cluster(cluster_id)
        except KeyError:
            raise ClusterNotFoundError(cluster_id) from None

    def clusters(self) -> list[Mapping[str, Any]]:
        return [self.store.cluster(cid) for cid in self.store.cluster_ids()]

    def blast_radius(self, cluster_id: str) -> dict[str, Any]:
        """Tài sản khác cùng zone giả lập với host của cụm (tool `src.tools.blast_radius`, 6.4). Cụm Suricata có host
        là cảm biến, không phải máy bị tấn công: kết quả vẫn trả nhưng gắn `host_is_sensor` để UI ghi chú."""
        cluster = self.cluster(cluster_id)
        if self.cmdb is None:
            raise TriageDataError("Chưa có CMDB giả lập")
        host = cluster["key"]["host"]
        try:
            result = blast_radius(host, scenario=cluster["scenario"], store=self.store, cmdb=self.cmdb)
        except (LookupError, ValueError) as exc:
            raise TriageDataError(f"Không tính được blast radius: {exc}") from exc
        return {"cluster_id": cluster_id, **result, "host_is_sensor": cluster["key"]["rule_id"] == SURICATA_RULE}

    def incident_of(self, cluster_id: str) -> Incident | None:
        return self.incidents.get(cluster_id)

    def triage(self, cluster_id: str, *, config: str = "D", cost_guard: CostGuard | None = None) -> TriageRecord:
        """Chạy pipeline + routing cho một cụm. `cost_guard` (C6.2, API dựng mỗi request): vượt trần chi phí LLM ngày thì
        chạy không LLM (bộ trích tất định; cụm ngoài family ra NEEDS_EVIDENCE) và routing gắn `cost_cap`. Chế độ tất định không bị chặn."""
        if config not in CONFIGS:
            raise ValueError(f"config phải là một trong {CONFIGS}")
        cluster = self.cluster(cluster_id)
        with self._lock:
            # Chụp env một lần, sau khi tới lượt: routing và pipeline dùng cùng một phiên bản policy dù Lead duyệt giữa chừng.
            env = self.env
            # Cụm ngoài family (6.5): pipeline chạy template + Classifier, không template thì NEEDS_EVIDENCE. Routing không có
            # policy nên coi mọi slot là quyết định (an toàn hơn) và quy tắc 4 / 5 chặn gợi ý đóng.
            policy = select_family(cluster, env.policies)
            try:
                incident = self.incidents.get(cluster_id)
                context = build_context(
                    self.store.alerts_in_cluster(cluster_id),
                    incident_tactics=incident.tactics if incident else (),
                    policy=policy,
                )
            except (StoreDataError, ValueError, KeyError) as exc:
                raise TriageDataError(f"dữ liệu cụm {cluster_id} không đọc được: {exc}") from exc
            # Kiểm ngay trước khi chạy. Chi phí chỉ vào DB khi router lưu kết quả, nên lần cuối còn ngân sách có thể vượt
            # trần một ít (chi phí của các cụm đang chạy dở); lần sau thì bị chặn.
            # Cụm ngoài family gọi LLM qua Classifier, không qua Fact Extractor: trần chi phí phải chặn cả hai. Tắt Classifier
            # thì cụm ra NEEDS_EVIDENCE (classify_out_of_family với client None), không bịa verdict.
            uses_llm = env.fact_extractor is not None or env.classifier_llm is not None
            if uses_llm and cost_guard is not None and not cost_guard.allow_llm():
                logger.warning("vượt trần chi phí LLM ngày (%s USD): triage %s không gọi LLM",
                               cost_guard.limit_usd, cluster_id)  # fmt: skip
                env = dataclasses.replace(env, fact_extractor=None, classifier_llm=None)
                context = dataclasses.replace(context, cost_capped=True)
            try:
                run_id = api_run_id(cluster["split"], config, cluster_id)
                output = run_clusters([cluster_id], env, config=config, run_id=run_id)
            except OutOfScopeError as exc:  # pragma: no cover - pipeline không còn ném lỗi này; giữ cho chắc
                raise OutOfFamilyError(str(exc)) from exc
            except (StoreDataError, ValueError, KeyError) as exc:  # ví dụ token cụm lệch alert (environment.alert_of)
                raise TriageDataError(str(exc)) from exc
        verdict = output.verdicts[0]
        decision = route(verdict, context, self.thresholds).to_contract()
        errors = validate(decision, "routing_decision")
        if errors:  # pragma: no cover - engine và hợp đồng có test riêng
            raise RuntimeError(f"RoutingDecision sai hợp đồng: {errors}")
        return TriageRecord(output.run, cluster, output.ledger, verdict, decision)
