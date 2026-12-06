"""Trang quản trị: những gì admin cần biết để giữ hệ thống chạy, không đụng nội dung alert.

Admin không có `queue:read` hay `audit:read` (rbac.py): các endpoint ở đây chỉ trả số đếm và cấu hình, không trả cụm,
verdict hay giá trị log. Chỉ đọc; đổi ngưỡng routing / danh sách suppression vẫn qua PR + duyệt (chưa có luồng sửa).
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, status

from src.api.admin.schemas import (
    AdminAuditEntry,
    AdminAuditPage,
    BudgetStatus,
    DataStatus,
    PolicyInfo,
    PolicyOverview,
    RoutingOverview,
    RoutingRuleInfo,
    ScenarioData,
    SuppressionOverview,
    SuppressionRuleInfo,
    SystemStatus,
    UserCounts,
)
from src.api.audit.repository import AuditRepository
from src.api.audit.router import get_audit_repository
from src.api.auth.deps import CurrentUser, require
from src.api.auth.rbac import Permission
from src.api.policy.deps import get_synced_service
from src.api.stats.coverage import SUPPRESSION_PATH
from src.api.triage.deps import get_cost_guard, get_triage_repository
from src.api.triage.repository import TriageRepository
from src.api.triage.schemas import TriageConfig
from src.api.triage.service import TriageService
from src.api.users.deps import get_user_repository
from src.api.users.repository import UserRepository
from src.config import Settings, get_settings
from src.routing.engine import DEFAULT_THRESHOLDS, RULES
from src.services.cost_guard import CostGuard

router = APIRouter(prefix="/admin", tags=["admin"])

_STARTED = time.monotonic()
AUTO_BENIGN = "AUTO_BENIGN_CANDIDATE"
# Bảng cấu hình admin được xem lịch sử: tài khoản, phiên bản policy, suppression. Không có bảng chứa nội dung alert.
ADMIN_AUDIT_TABLES = ("users", "policy_versions", "suppression_rules")


def get_suppression_path() -> Path:
    return SUPPRESSION_PATH


def _loaded(clusters: list[Mapping[str, Any]], repo: TriageRepository) -> dict[str, Mapping[str, Any]]:
    """Triage gần nhất của các cụm đang nạp. DB có thể giữ verdict của cụm không nạp (eval trên tập khác): không đếm,
    để số ở đây khớp với hàng đợi."""
    ids = {c["cluster_id"] for c in clusters}
    return {cid: e for cid, e in repo.latest().items() if cid in ids}


@router.get(
    "/system",
    response_model=SystemStatus,
    summary="Tình trạng API, dữ liệu đã nạp, bộ điền slot, ngân sách LLM, tài khoản",
)
def system(
    _: CurrentUser = Depends(require(Permission.USERS_MANAGE)),
    settings: Settings = Depends(get_settings),
    service: TriageService = Depends(get_synced_service),
    repo: TriageRepository = Depends(get_triage_repository),
    guard: CostGuard = Depends(get_cost_guard),
    users: UserRepository = Depends(get_user_repository),
) -> SystemStatus:
    clusters = service.clusters()
    latest = _loaded(clusters, repo)
    scenarios: dict[str, dict[str, Any]] = {}
    for c in clusters:
        s = scenarios.setdefault(c["scenario"], {"scenario": c["scenario"], "split": c["split"], "clusters": 0,
                                                 "first_ts": None, "last_ts": None})  # fmt: skip
        s["clusters"] += 1
        s["first_ts"] = min(filter(None, (s["first_ts"], c["first_ts"])))
        s["last_ts"] = max(filter(None, (s["last_ts"], c["last_ts"])))
    stamps = [e["created_at"] for e in latest.values() if e.get("created_at")]
    data = DataStatus(
        clusters=len(clusters),
        triaged=len(latest),
        last_triage_at=max(stamps) if stamps else None,
        scenarios=[ScenarioData(**s) for _, s in sorted(scenarios.items())],
    )
    spent = guard.spent_today()
    budget = BudgetStatus(
        limit_usd=guard.limit_usd,
        spent_today_usd=round(spent, 6),
        remaining_usd=None if guard.limit_usd is None else round(max(0.0, guard.limit_usd - spent), 6),
        timezone=str(guard.tz),
        capped=not guard.allow_llm(),
    )
    accounts = users.list()
    active = [u for u in accounts if u.active]
    return SystemStatus(
        env=settings.app_env,
        uptime_seconds=int(time.monotonic() - _STARTED),
        data=data,
        extractor=TriageConfig(**service.extractor_info()),
        budget=budget,
        users=UserCounts(total=len(accounts), active=len(active), by_role=dict(Counter(str(u.role) for u in active))),
    )


@router.get(
    "/routing",
    response_model=RoutingOverview,
    summary="Ngưỡng và thứ tự quy tắc routing đang chạy, phân bố cụm theo quy tắc",
)
def routing(
    _: CurrentUser = Depends(require(Permission.ROUTING_CONFIGURE)),
    service: TriageService = Depends(get_synced_service),
    repo: TriageRepository = Depends(get_triage_repository),
) -> RoutingOverview:
    current = DEFAULT_THRESHOLDS.as_dict()
    decisions = [e["routing"] for e in _loaded(service.clusters(), repo).values() if e.get("routing")]
    by_rule = Counter(str(d["rule_applied"]) for d in decisions)
    return RoutingOverview(
        thresholds=current,
        rules=[
            RoutingRuleInfo(order=i, rule=str(rule), route=str(route), clusters=by_rule.get(str(rule), 0))
            for i, (rule, route, _cond) in enumerate(RULES, start=1)
        ],  # fmt: skip
        routed=len(decisions),
        by_route=dict(Counter(str(d["route"]) for d in decisions)),
        # Bản ghi trước 0007 có thresholds rỗng: không đếm là lệch vì không biết ngưỡng lúc đó
        stale_thresholds=sum(1 for d in decisions if d.get("thresholds") and d["thresholds"] != current),
    )


def _suppression_rules(path: Path) -> list[Mapping[str, Any]]:
    if not path.exists():
        return []
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "File suppression sai cú pháp (xem log máy chủ)"
        ) from exc
    return list(doc.get("rules") or [])


@router.get(
    "/suppression",
    response_model=SuppressionOverview,
    summary="Quyết định suppression đã duyệt và số cụm mỗi quyết định đóng thẳng",
)
def suppression(
    _: CurrentUser = Depends(require(Permission.SUPPRESSION_MANAGE)),
    service: TriageService = Depends(get_synced_service),
    path: Path = Depends(get_suppression_path),
) -> SuppressionOverview:
    rules = _suppression_rules(path)
    owner = {str(rid): str(r["id"]) for r in rules for rid in r.get("rule_ids") or []}
    counts: dict[str, Counter] = {str(r["id"]): Counter() for r in rules}
    total = 0
    for c in service.clusters():
        suppressed = c.get("suppression") == AUTO_BENIGN
        total += suppressed
        rule_id = owner.get(str(c["key"]["rule_id"]))
        if rule_id is None:
            continue
        if suppressed:
            counts[rule_id]["clusters"] += 1
            counts[rule_id]["alerts"] += int(c.get("alert_count") or 0)
        else:
            counts[rule_id]["held"] += 1
    return SuppressionOverview(
        source=str(path),
        rules=[
            SuppressionRuleInfo(
                id=str(r["id"]),
                rule_ids=[str(x) for x in r.get("rule_ids") or []],
                why=str(r.get("why") or ""),
                suppressed_clusters=counts[str(r["id"])]["clusters"],
                suppressed_alerts=counts[str(r["id"])]["alerts"],
                held_clusters=counts[str(r["id"])]["held"],
            )
            for r in rules
        ],  # fmt: skip
        total_suppressed=total,
    )


@router.get(
    "/policies",
    response_model=PolicyOverview,
    summary="Phiên bản policy đang chạy theo family và số cụm cần triage lại",
)
def policies(
    _: CurrentUser = Depends(require(Permission.USERS_MANAGE)),
    service: TriageService = Depends(get_synced_service),
    repo: TriageRepository = Depends(get_triage_repository),
) -> PolicyOverview:
    running = service.env.policies
    clusters = service.clusters()
    latest = _loaded(clusters, repo)
    in_family: Counter = Counter()
    triaged: Counter = Counter()
    outdated: Counter = Counter()
    for c in clusters:
        family = service.family_of(c)
        if family is None:
            continue
        in_family[family] += 1
        entry = latest.get(c["cluster_id"])
        if entry is None:
            continue
        triaged[family] += 1
        # Cùng quy tắc với cờ policy_outdated của hàng đợi (triage/router.py `_latest`): so với bản đang chạy của
        # family mà verdict đã dùng
        verdict = entry.get("verdict") or {}
        version = verdict.get("policy_version")
        current = (running.get(verdict.get("family")) or {}).get("version")
        outdated[family] += (verdict.get("path") == "family" and version is not None and current is not None
                             and version != current)  # fmt: skip
    files = getattr(service, "file_policies", {}) or {}
    items = []
    for family, policy in sorted(running.items()):
        file_version = (files.get(family) or {}).get("version")
        items.append(PolicyInfo(
            family=family, version=int(policy["version"]), file_version=file_version,
            source="file" if file_version == policy["version"] else "approved",
            in_family_clusters=in_family[family], triaged=triaged[family], outdated=outdated[family],
        ))  # fmt: skip
    return PolicyOverview(policies=items, outdated_total=sum(outdated.values()))


@router.get(
    "/audit",
    response_model=AdminAuditPage,
    summary="Lịch sử thay đổi tài khoản, policy, suppression (không có hoạt động triage)",
)
def admin_audit(
    entity_type: str | None = Query(None, description="users | policy_versions | suppression_rules; bỏ trống là cả ba"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    _: CurrentUser = Depends(require(Permission.USERS_MANAGE)),
    audit: AuditRepository = Depends(get_audit_repository),
) -> AdminAuditPage:
    if entity_type is not None and entity_type not in ADMIN_AUDIT_TABLES:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"entity_type chỉ nhận {', '.join(ADMIN_AUDIT_TABLES)}"
        )
    total, items = audit.list(entity_type=entity_type, limit=limit, offset=offset, entity_types=ADMIN_AUDIT_TABLES)
    return AdminAuditPage(total=total, items=[AdminAuditEntry(**{k: i.get(k) for k in AdminAuditEntry.model_fields})
                                              for i in items])  # fmt: skip
