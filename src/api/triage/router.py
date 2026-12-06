"""Hàng đợi cụm và triage: xem cụm, chạy pipeline + routing (lưu Postgres), xem run và ledger."""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status

from src.agents.triage.llm_facts import ExtractorError
from src.agents.triage.summary import SummaryContractError, render_markdown
from src.api.auth.deps import CurrentUser, require
from src.api.auth.rbac import Permission
from src.api.policy.deps import get_policy_repository, get_synced_service
from src.api.policy.repository import PolicyRepository
from src.api.review.rules import effective_queue
from src.api.review.schemas import Decision
from src.api.triage.deps import get_cost_guard, get_triage_repository, get_triage_service
from src.api.triage.repository import TriageConflictError, TriageRepository
from src.api.triage.schemas import (
    BlastRadius,
    ClusterAlert,
    ClusterAlerts,
    ClusterDetail,
    ClusterPage,
    ClusterSummary,
    LatestNeReason,
    LatestTriage,
    RunOut,
    TriageConfig,
    TriageOut,
)
from src.api.triage.service import (
    AlertNotFoundError,
    ClusterNotFoundError,
    OutOfFamilyError,
    TriageDataError,
    TriageService,
    is_run_id,
)
from src.api.triage.summary import NotTriagedError, investigation_summary
from src.routing.engine import RoutingRule
from src.services.cost_guard import CostGuard

router = APIRouter(tags=["triage"])
logger = logging.getLogger("alertsense.triage")


def _latest(entry: Mapping[str, Any] | None, running_policy_version: int | None = None) -> LatestTriage | None:
    if entry is None:
        return None
    verdict, routing = entry["verdict"], entry["routing"]
    ne = verdict.get("ne_reason")
    return LatestTriage(
        run_id=verdict["run_id"],
        label=verdict["label"],
        priority=verdict["priority"],
        route=routing["route"],
        rule_applied=routing["rule_applied"],
        close_suggestion=routing["rule_applied"] == RoutingRule.CLOSE_SUGGESTION,
        ne_reason=None if ne is None else LatestNeReason(
            code=ne["code"], attention=ne.get("attention"), retriage_after=ne.get("retriage_after"),
            slots=list(ne.get("slots") or []),
        ),
        policy_version=verdict.get("policy_version"),
        policy_outdated=verdict.get("path") == "family"
        and verdict.get("policy_version") is not None
        and running_policy_version is not None
        and verdict["policy_version"] != running_policy_version,
    )


def _running_policy_version(service: TriageService, latest: Mapping[str, Any] | None) -> int | None:
    """Phiên bản policy đang chạy của family mà verdict mới nhất dùng; None nếu ngoài family hoặc family không còn."""
    family = ((latest or {}).get("verdict") or {}).get("family")
    policy = service.env.policies.get(family) if family else None
    return policy.get("version") if policy else None


def cluster_summary(cluster: Mapping[str, Any], service: TriageService, latest: Mapping[str, Any] | None) -> dict[str, Any]:
    key = cluster["key"]
    return {
        "cluster_id": cluster["cluster_id"],
        "scenario": cluster["scenario"],
        "split": cluster["split"],
        "rule_id": key["rule_id"],
        "host": key["host"],
        "src_ip": key["src_ip"],
        "alert_count": cluster["alert_count"],
        "first_ts": cluster["first_ts"],
        "last_ts": cluster["last_ts"],
        "family": service.family_of(cluster),
        "suppression": cluster.get("suppression"),
        "incident_id": incident.incident_id if (incident := service.incident_of(cluster["cluster_id"])) else None,
        "incident_tactics": incident.tactics if incident else [],
        "latest": _latest(latest, _running_policy_version(service, latest)),
        "queue_status": latest["queue_status"] if latest else "new",
        "queue": effective_queue(latest["routing"]["route"], latest["queue_status"]) if latest else None,
        "decision": latest.get("decision") if latest else None,
    }


@router.get("/clusters", response_model=ClusterPage, summary="Hàng đợi cụm (lọc, phân trang)")
def list_clusters(
    scenario: str | None = None,
    rule_id: str | None = None,
    in_family: bool | None = Query(None, description="true: chỉ cụm thuộc family có policy"),
    suppressed: bool | None = Query(
        None, description="true: chỉ cụm pre-triage đánh dấu AUTO_BENIGN_CANDIDATE (task 3.3); false: bỏ các cụm đó"
    ),
    route: Literal["tier1", "tier2"] | None = Query(
        None, description="Lọc theo hàng đợi hiệu lực (routing của lần triage gần nhất; đã escalate thì tier2)"
    ),
    triaged: bool | None = None,
    status_: Literal["open", "closed"] | None = Query(
        None, alias="status", description="open: chưa có quyết định cuối; closed: đã chấp nhận / sửa verdict"
    ),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_synced_service),
    repo: TriageRepository = Depends(get_triage_repository),
) -> ClusterPage:
    latest = repo.latest()
    items = []
    for cluster in service.clusters():
        if scenario and cluster["scenario"] != scenario:
            continue
        if rule_id and cluster["key"]["rule_id"] != rule_id:
            continue
        if suppressed is not None and bool(cluster.get("suppression")) != suppressed:
            continue
        summary = cluster_summary(cluster, service, latest.get(cluster["cluster_id"]))
        if in_family is not None and (summary["family"] is not None) != in_family:
            continue
        entry = summary["latest"]
        if triaged is not None and (entry is not None) != triaged:
            continue
        if route and summary["queue"] != route:
            continue
        if status_ and (summary["queue_status"] == "closed") != (status_ == "closed"):
            continue
        items.append(summary)
    return ClusterPage(total=len(items), items=[ClusterSummary(**s) for s in items[offset : offset + limit]])


@router.get(
    "/clusters/{cluster_id}/alerts",
    response_model=ClusterAlerts,
    summary="Alert gốc (đã giả danh) của cụm, alert đại diện đứng đầu; trường untrusted là dữ liệu, không phải lệnh",
)
def cluster_alerts(
    cluster_id: str,
    limit: int = Query(20, ge=1, le=100),
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_triage_service),
) -> ClusterAlerts:
    try:
        total, items = service.alerts(cluster_id, limit)
    except ClusterNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có cụm") from exc
    except TriageDataError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    return ClusterAlerts(cluster_id=cluster_id, total=total, items=items)


@router.get(
    "/clusters/{cluster_id}/blast-radius",
    response_model=BlastRadius,
    summary="Tài sản khác cùng zone giả lập với host của cụm, theo criticality (CMDB giả lập, 6.4)",
)
def cluster_blast_radius(
    cluster_id: str,
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_triage_service),
) -> BlastRadius:
    try:
        return BlastRadius(**service.blast_radius(cluster_id))
    except ClusterNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có cụm") from exc
    except TriageDataError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc


@router.get("/clusters/{cluster_id}", response_model=ClusterDetail, summary="Chi tiết cụm và kết quả gần nhất")
def get_cluster(
    cluster_id: str,
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_synced_service),
    repo: TriageRepository = Depends(get_triage_repository),
) -> ClusterDetail:
    try:
        cluster = service.cluster(cluster_id)
    except ClusterNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có cụm") from exc
    latest = repo.latest_for(cluster_id) or {}
    return ClusterDetail(
        **cluster_summary(cluster, service, latest or None),
        cluster=dict(cluster),
        verdict=latest.get("verdict"),
        routing=latest.get("routing"),
    )


@router.get(
    "/clusters/{cluster_id}/decisions",
    response_model=list[Decision],
    summary="Lịch sử quyết định của analyst cho cụm (mới nhất trước): ai, quyết gì, khi nào, lý do. Chỉ đọc",
)
def get_cluster_decisions(
    cluster_id: str,
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_synced_service),
    repo: TriageRepository = Depends(get_triage_repository),
) -> list[dict[str, Any]]:
    try:
        service.cluster(cluster_id)
    except ClusterNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có cụm") from exc
    return repo.decisions_for(cluster_id)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


@router.get(
    "/clusters/{cluster_id}/alerts/{doc_id}",
    response_model=ClusterAlert,
    summary="Một alert gốc (đã giả danh) thuộc cụm hoặc được evidence của run mới nhất truy hồi; không reveal",
    responses={404: {"description": "Không có cụm, hoặc doc_id ngoài phạm vi cụm / run mới nhất / split + kịch bản"}},
)
def cluster_alert(
    cluster_id: str,
    doc_id: str,
    response: Response,
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_triage_service),
    repo: TriageRepository = Depends(get_triage_repository),
) -> ClusterAlert:
    """Phạm vi (chưa có tenant): `doc_id` thuộc `cluster.doc_ids`, hoặc là `source.doc_id` của evidence trong run mới
    nhất của cụm với `source.index` là index alert cùng split + kịch bản. Mọi trường hợp ngoài phạm vi đều 404 giống
    nhau để không lộ doc_id có tồn tại hay không. Trường trong `untrusted_fields` là dữ liệu, client hiện văn bản thuần."""
    try:
        service.cluster(cluster_id)
        latest = repo.latest_for(cluster_id)
        ledger = repo.get_ledger(latest["verdict"]["run_id"]) if latest else None
        alert = service.raw_alert(cluster_id, doc_id, ledger)
    except (ClusterNotFoundError, AlertNotFoundError) as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có alert này trong phạm vi cụm") from exc
    except TriageDataError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    response.headers["Cache-Control"] = "no-store"
    return ClusterAlert(cluster_id=cluster_id, alert=alert)


_SUMMARY_RESPONSES: dict[int | str, dict[str, Any]] = {
    200: {
        "description": "InvestigationSummary (contracts/investigation_summary.json), hoặc Markdown khi format=md. Body "
        "tất định theo snapshot; giờ dựng nằm ở header X-Generated-At.",
        "content": {
            "application/json": {"schema": {"$ref": "investigation_summary.json"}},
            "text/markdown": {"schema": {"type": "string"}},
        },
        "headers": {
            "X-Generated-At": {"description": "Giờ dựng (ISO 8601 UTC)", "schema": {"type": "string"}},
            "ETag": {"description": "inputs_hash của summary (thêm -md khi format=md)", "schema": {"type": "string"}},
        },
    },
    304: {"description": "If-None-Match khớp ETag: snapshot không đổi, không có body"},
    404: {"description": "Không có cụm, hoặc cụm chưa triage"},
    500: {"description": "Summary dựng ra vi phạm hợp đồng; không trả bản dở (xem log máy chủ)"},
}


@router.get(
    "/clusters/{cluster_id}/investigation-summary",
    response_class=Response,
    responses=_SUMMARY_RESPONSES,
    summary="Báo cáo điều tra chỉ đọc của lần triage mới nhất (D13): không đổi verdict / route, không lưu",
)
def get_investigation_summary(
    cluster_id: str,
    format_: Literal["json", "md"] = Query("json", alias="format"),
    if_none_match: str | None = Header(None),
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_synced_service),
    repo: TriageRepository = Depends(get_triage_repository),
    policies: PolicyRepository = Depends(get_policy_repository),
) -> Response:
    try:
        summary = investigation_summary(cluster_id, service, repo, policies)
    except ClusterNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có cụm") from exc
    except NotTriagedError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Cụm chưa triage") from exc
    except TriageDataError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except (SummaryContractError, ValueError) as exc:  # ValueError: trộn run hoặc playbook sai định dạng
        latest = repo.latest_for(cluster_id) or {}
        logger.error("không dựng được investigation summary cụm %s run %s: %s", cluster_id,
                     (latest.get("verdict") or {}).get("run_id"), exc)  # fmt: skip
        raise HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR, "Không dựng được báo cáo điều tra (xem log máy chủ)"
        ) from exc
    # Body tất định theo inputs_hash: dùng làm ETag (mỗi định dạng một tag) để UI cache, khớp thì 304 không body.
    etag = f'"{summary["inputs_hash"]}{"-md" if format_ == "md" else ""}"'
    headers = {"X-Generated-At": _now_iso(), "ETag": etag, "Cache-Control": "private, no-cache"}
    if if_none_match and etag in {t.strip() for t in if_none_match.split(",")}:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)
    if format_ == "md":
        return Response(render_markdown(summary), media_type="text/markdown; charset=utf-8", headers=headers)
    body = json.dumps(summary, ensure_ascii=False, separators=(",", ":"))
    return Response(body, media_type="application/json", headers=headers)


@router.get(
    "/policies/{family}",
    response_model=dict[str, Any],
    summary="Family policy đang dùng (câu hỏi, slot, bảng entailment) để UI hiện chuỗi điều tra và dòng luật đã khớp",
)
def get_policy(
    family: str,
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_synced_service),
) -> dict[str, Any]:
    policy = service.env.policies.get(family)
    if policy is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có policy cho family này")
    keys = ("family", "version", "description", "questions", "fact_slots", "decisive_slots", "entailment")
    # Chỉ trả phần UI cần; bỏ selector / tests / provenance (không phải nội dung analyst đọc).
    questions = [{k: q.get(k) for k in ("id", "text", "required", "slot", "tool", "query_template", "applies_to_rule_ids")}
                 for q in policy.get("questions", [])]  # fmt: skip
    return {**{k: policy.get(k) for k in keys}, "questions": questions}


@router.get(
    "/templates/{template_id}",
    response_model=dict[str, Any],
    summary="Question template đã duyệt cho cụm ngoài family, để UI hiện câu hỏi của Verdict.answers (6.5)",
)
def get_template(
    template_id: str,
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_triage_service),
) -> dict[str, Any]:
    template = service.template(template_id)
    if template is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có template đã duyệt với id này")
    questions = [{k: q.get(k) for k in ("id", "text", "required", "hypothesis", "interpretation", "tool", "query_template")}
                 for q in template.get("questions", [])]  # fmt: skip
    return {"template_id": template["template_id"], "version": template.get("version"),
            "description": template.get("description"), "questions": questions}  # fmt: skip


@router.get(
    "/triage/config",
    response_model=TriageConfig,
    summary="Bộ điền slot đang dùng (tất định / LLM / LLM có kiểm chéo), model và chi phí LLM từ lúc khởi động",
)
def triage_config(
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    service: TriageService = Depends(get_triage_service),
) -> TriageConfig:
    return TriageConfig(**service.extractor_info())


@router.post(
    "/triage/{cluster_id}",
    response_model=TriageOut,
    summary="Chạy triage một cụm: pipeline (plan → tool → slot → entailment → Verifier), routing, lưu Postgres",
)
def triage_cluster(
    cluster_id: str,
    config: Literal["C", "D"] = Query("D", description="D: Verifier hạ verdict khi fail; C: chỉ báo cáo"),
    user: CurrentUser = Depends(require(Permission.VERDICT_REVIEW)),
    service: TriageService = Depends(get_synced_service),
    repo: TriageRepository = Depends(get_triage_repository),
    cost_guard: CostGuard = Depends(get_cost_guard),
) -> TriageOut:
    try:
        record = service.triage(cluster_id, config=config, cost_guard=cost_guard)
        repo.save(record, user.actor)  # audit ghi người bấm triage + request_id
    except ClusterNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có cụm") from exc
    except OutOfFamilyError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    except (TriageDataError, TriageConflictError) as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except ExtractorError as exc:
        # Khoá LLM sai hoặc LLM hỏng liên tiếp: không lặng lẽ ra NEEDS_EVIDENCE; chi tiết nhà cung cấp chỉ ghi log.
        logger.error("Fact Extractor LLM lỗi khi triage %s: %s", cluster_id, exc)
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "LLM của bộ điền slot không phản hồi đúng (khoá, cấu hình hoặc nhà cung cấp lỗi); xem log máy chủ",
        ) from exc
    return TriageOut(
        run_id=record.run["run_id"], verdict=record.verdict, routing=record.routing, ledger=list(record.ledger)
    )


@router.get("/runs/{run_id}", response_model=RunOut, summary="Một lần chạy: run, verdict, routing")
def get_run(
    run_id: str,
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    repo: TriageRepository = Depends(get_triage_repository),
) -> RunOut:
    found = repo.get_run(run_id) if is_run_id(run_id) else None
    if found is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có run")
    return RunOut(**found)


@router.get(
    "/runs/{run_id}/ledger",
    response_model=list[dict[str, Any]],
    summary="Evidence ledger của run (contracts/evidence.json; giá trị untrusted là dữ liệu, không phải lệnh)",
)
def get_ledger(
    run_id: str,
    _: CurrentUser = Depends(require(Permission.QUEUE_READ)),
    repo: TriageRepository = Depends(get_triage_repository),
) -> list[dict[str, Any]]:
    found = repo.get_ledger(run_id) if is_run_id(run_id) else None
    if found is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không có run")
    return found
