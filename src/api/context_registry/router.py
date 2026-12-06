"""Context Registry API: KHUNG HỢP ĐỒNG (M7a). Handler chưa hiện thực: trả 501 để Quân hiện thực theo docs/context_registry_api.md.

Đã chốt ở đây (không đổi khi hiện thực): đường dẫn, phương thức, mô hình request/response, quyền theo vai trò (điều kiện cần), mã lỗi.
Phần hiện thực phải thêm kiểm authority theo (environment, kind, scope) cho cả đọc lẫn ghi, ETag/If-Match, audit cùng giao dịch.
"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status

from src.api.auth.deps import CurrentUser, require
from src.api.auth.rbac import Permission
from src.api.context_registry import service as svc
from src.api.context_registry.schemas import (
    ApproveIn,
    AuthorityIn,
    BundleDecisionIn,
    CandidateOut,
    ContextItemOut,
    Kind,
    ListOut,
    ProblemOut,
    ProposeIn,
    RejectIn,
    RevokeIn,
    Status,
)

router = APIRouter(prefix="/context", tags=["context-registry"])

_NOT_IMPLEMENTED = {501: {"model": ProblemOut, "description": "Hợp đồng đã chốt, chưa hiện thực"}}
_WRITE_ERRORS = {
    403: {"model": ProblemOut, "description": "Thiếu quyền vai trò, hoặc không có authority trên (environment, kind, scope)"},
    409: {"model": ProblemOut, "description": "`content_hash` / ETag lệch, hoặc trạng thái đã đổi"},
    422: {"model": ProblemOut, "description": "Vi phạm ràng buộc hợp đồng (`violations`)"},
    **_NOT_IMPLEMENTED,
}


_NOT_FOUND = "Không có mục này hoặc bạn không có quyền đọc"


def _time(value: str | None, registry: svc.Registry, name: str):
    try:
        return svc.parse_as_of(value, registry)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"{name}: cần ISO-8601 có múi giờ") from exc


def _read(registry: svc.Registry, user: CurrentUser, item_id: str, as_of):
    try:
        return svc.read_one(registry, user, item_id, as_of)
    except svc.PermissionDeniedError as exc:  # id không có và id không được đọc: cùng một lỗi
        raise HTTPException(status.HTTP_404_NOT_FOUND, _NOT_FOUND) from exc


def _page(rows: list, cursor: str | None, limit: int) -> tuple[list, str | None]:
    start = int(cursor) if cursor and cursor.isdigit() else 0
    end = start + limit
    return rows[start:end], (str(end) if end < len(rows) else None)


def _todo() -> None:
    raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED, "Chưa hiện thực: xem docs/context_registry_api.md")


# --- Đọc ----------------------------------------------------------------------------------------------------------


@router.get("/items", response_model=ListOut, summary="Danh sách mục context (lọc; chỉ trả mục người gọi có authority đọc)", responses=_NOT_IMPLEMENTED)
def list_items(
    environment: str = Query(...),
    kind: Kind | None = None,
    status_: Status | None = Query(None, alias="status"),
    host: str | None = None,
    effective_at: str | None = Query(None, description="ISO-8601: chỉ mục có hiệu lực thực tại thời điểm này"),
    cursor: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    user: CurrentUser = Depends(require(Permission.CONTEXT_READ)),
    registry: svc.Registry = Depends(svc.get_registry),
) -> ListOut:
    now = registry.store.current_time()
    at = _time(effective_at, registry, "effective_at") if effective_at else None
    rows = []
    for item in svc.readable(registry, user, now):
        if item["environment"] != environment or (kind and item["kind"] != kind) or (status_ and not svc.status_matches(item, status_, now)):
            continue
        if host and host not in item["scope"].get("hosts", ()):
            continue
        if at is not None:  # đã duyệt và chưa hết hạn TẠI `at` (không xét host/điểm quan sát: danh sách không có yêu cầu cụ thể)
            then = registry.store.get(item["id"], at)
            if then is None or not svc.status_matches(then, "APPROVED", at):
                continue
        rows.append(item)
    rows.sort(key=lambda i: (i["recorded_at"], i["id"]), reverse=True)
    page, next_cursor = _page(rows, cursor, limit)
    return ListOut(items=[ContextItemOut(**svc.envelope(i)) for i in page], next_cursor=next_cursor)


@router.get("/items/{item_id}", response_model=ContextItemOut, summary="Chi tiết một phiên bản (kèm content_hash làm ETag)", responses={404: {"model": ProblemOut}, **_NOT_IMPLEMENTED})
def get_item(
    item_id: str,
    response: Response,
    as_of: str | None = Query(None, description="ISO-8601; mặc định bây giờ"),
    host: str | None = Query(None, description="Cùng `observation_point`, `path` để tính hiệu lực thực"),
    observation_point: str | None = None,
    path: str | None = None,
    user: CurrentUser = Depends(require(Permission.CONTEXT_READ)),
    registry: svc.Registry = Depends(svc.get_registry),
) -> ContextItemOut:
    at = _time(as_of, registry, "as_of")
    item = _read(registry, user, item_id, at)
    effective = None
    if as_of or host or observation_point or path:
        effective = registry.store.effective(item_id, svc.request_for(host, observation_point, path), at)
    out = svc.envelope(item, effective, at)
    response.headers["ETag"] = f'"{out["content_hash"]}"'
    return ContextItemOut(**out)


@router.get("/items/{item_id}/history", summary="Lịch sử sự kiện bất biến của một mục (audit theo mục)", responses=_NOT_IMPLEMENTED)
def item_history(item_id: str, user: CurrentUser = Depends(require(Permission.CONTEXT_READ)), registry: svc.Registry = Depends(svc.get_registry)) -> list[dict]:
    _read(registry, user, item_id, registry.store.current_time())
    return registry.store.events_for(item_id)


@router.get("/candidates", response_model=list[CandidateOut], summary="Ứng viên do Candidate Generator gom, kèm tác động ước tính", responses=_NOT_IMPLEMENTED)
def list_candidates(
    environment: str = Query(...),
    kind: Kind | None = None,
    identity_state: Literal["RESOLVED", "AMBIGUOUS", "UNKNOWN", "NOT_APPLICABLE"] | None = None,
    user: CurrentUser = Depends(require(Permission.CONTEXT_READ)),
    registry: svc.Registry = Depends(svc.get_registry),
) -> list[CandidateOut]:
    return [
        CandidateOut(candidate=c)
        for c in registry.candidates
        if c["environment"] == environment
        and (kind is None or c["kind"] == kind)
        and (identity_state is None or c["identity_state"] == identity_state)
        and svc.can_read(registry, user, c["environment"], c["kind"], c["scope"])
    ]


@router.get("/queue", summary="Hàng đợi duyệt theo bó (bundle): mục, phụ thuộc, tác động ước tính chưa kiểm chứng", responses=_NOT_IMPLEMENTED)
def approval_queue(environment: str = Query(...), user: CurrentUser = Depends(require(Permission.CONTEXT_READ)), registry: svc.Registry = Depends(svc.get_registry)) -> list[dict]:
    now = registry.store.current_time()
    estimates = {c["context_item_id"]: c.get("fast_estimate") for c in registry.candidates if c.get("context_item_id")}
    bundles: dict[str, list[dict]] = {}
    for item in svc.readable(registry, user, now):
        if item["environment"] == environment and item["status"] == "UNDER_REVIEW":
            bundles.setdefault(item.get("bundle_id") or item["id"], []).append(item)
    out = []
    for bundle_id, items in bundles.items():
        items.sort(key=lambda i: i["id"])
        out.append({
            "bundle_id": bundle_id,
            "environment": environment,
            "submitted_at": max(i["recorded_at"] for i in items),
            "items": [{**svc.envelope(i), "requires": i.get("requires", []), "fast_estimate": estimates.get(i["id"])} for i in items],
        })
    return sorted(out, key=lambda b: b["submitted_at"])


@router.get("/missing", summary="Context còn thiếu theo cụm (từ missing_context[] đã lưu)", responses=_NOT_IMPLEMENTED)
def missing(environment: str = Query(...), cluster_id: str | None = None, _: CurrentUser = Depends(require(Permission.CONTEXT_READ))) -> list[dict]:
    _todo()
    raise AssertionError


@router.get("/affected", summary="Cụm bị ảnh hưởng bởi một sự kiện Registry (dependency tracking)", responses=_NOT_IMPLEMENTED)
def affected(event_seq: int = Query(..., ge=1), _: CurrentUser = Depends(require(Permission.CONTEXT_READ))) -> list[dict]:
    _todo()
    raise AssertionError


@router.get("/identity/resolve", summary="Giải IP lưu lượng thành host: RESOLVED / AMBIGUOUS / UNKNOWN", responses=_NOT_IMPLEMENTED)
def resolve_identity(
    environment: str = Query(...),
    traffic_ip: str = Query(..., description="IP lưu lượng; KHÔNG phải agent_ip"),
    event_time: str = Query(...),
    observation_point: str | None = None,
    as_of: str | None = None,
    _: CurrentUser = Depends(require(Permission.CONTEXT_READ)),
) -> dict:
    _todo()
    raise AssertionError


@router.get("/coverage", summary="Bằng chứng coverage (append-only) theo nguồn và khoảng thời gian", responses=_NOT_IMPLEMENTED)
def coverage(source_id: str | None = None, _: CurrentUser = Depends(require(Permission.CONTEXT_READ))) -> list[dict]:
    _todo()
    raise AssertionError


@router.get("/snapshots/{snapshot_id}", summary="Manifest snapshot bất biến", responses=_NOT_IMPLEMENTED)
def get_snapshot(snapshot_id: str, _: CurrentUser = Depends(require(Permission.CONTEXT_READ))) -> dict:
    _todo()
    raise AssertionError


@router.get("/schemas/{name}", summary="JSON Schema của hợp đồng (context_item, context_candidate...) cho form UI", responses={404: {"model": ProblemOut}, **_NOT_IMPLEMENTED})
def get_schema(name: str, _: CurrentUser = Depends(require(Permission.CONTEXT_READ))) -> dict:
    schema = svc.load_schema(name)
    if schema is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Không có schema: {name}")
    return schema


@router.get("/audit", summary="Nhật ký audit của Registry (hash chain), lọc theo mục, người, loại sự kiện", responses=_NOT_IMPLEMENTED)
def audit(
    item_id: str | None = None,
    actor: str | None = None,
    cursor: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    user: CurrentUser = Depends(require(Permission.CONTEXT_READ)),
    registry: svc.Registry = Depends(svc.get_registry),
) -> dict:
    now = registry.store.current_time()
    visible = {i["id"] for i in svc.readable(registry, user, now)}  # sự kiện của mục không được đọc không lộ ra
    who = svc.principal(actor) if actor else None
    rows = [e for e in reversed(registry.store.log_snapshot())
            if e["item_id"] in visible and (item_id is None or e["item_id"] == item_id) and (who is None or e["actor"] == who)]  # fmt: skip
    page, next_cursor = _page(rows, cursor, limit)
    return {"items": page, "next_cursor": next_cursor, "chain_valid": registry.store.verify_audit_chain()}


# --- Ghi ----------------------------------------------------------------------------------------------------------


@router.post("/items", response_model=ContextItemOut, status_code=status.HTTP_201_CREATED, summary="Đề xuất mục mới hoặc phiên bản mới (luôn CANDIDATE)", responses=_WRITE_ERRORS)
def propose(body: ProposeIn, _: CurrentUser = Depends(require(Permission.CONTEXT_PROPOSE))) -> ContextItemOut:
    _todo()
    raise AssertionError


@router.post("/items/{item_id}/submit", response_model=ContextItemOut, summary="Gửi duyệt (CANDIDATE hoặc NEEDS_REVIEW -> UNDER_REVIEW)", responses=_WRITE_ERRORS)
def submit(item_id: str, _: CurrentUser = Depends(require(Permission.CONTEXT_PROPOSE))) -> ContextItemOut:
    _todo()
    raise AssertionError


@router.post("/items/{item_id}/approve", response_model=ContextItemOut, summary="Duyệt (cần authority; không tự duyệt; gắn content_hash; If-Match)", responses=_WRITE_ERRORS)
def approve(item_id: str, body: ApproveIn, _: CurrentUser = Depends(require(Permission.CONTEXT_APPROVE))) -> ContextItemOut:
    _todo()
    raise AssertionError


@router.post("/items/{item_id}/reject", response_model=ContextItemOut, summary="Từ chối (bắt buộc lý do)", responses=_WRITE_ERRORS)
def reject(item_id: str, body: RejectIn, _: CurrentUser = Depends(require(Permission.CONTEXT_APPROVE))) -> ContextItemOut:
    _todo()
    raise AssertionError


@router.post("/items/{item_id}/revoke", response_model=ContextItemOut, summary="Thu hồi (emergency=true cần quyền riêng context:revoke_emergency)", responses=_WRITE_ERRORS)
def revoke(item_id: str, body: RevokeIn, _: CurrentUser = Depends(require(Permission.CONTEXT_REVOKE))) -> ContextItemOut:
    _todo()
    raise AssertionError


@router.post("/items/{item_id}/emergency-revoke", response_model=ContextItemOut, summary="Thu hồi khẩn của Admin: không kèm quyền duyệt, hậu kiểm bắt buộc", responses=_WRITE_ERRORS)
def emergency_revoke(item_id: str, body: RevokeIn, _: CurrentUser = Depends(require(Permission.CONTEXT_REVOKE_EMERGENCY))) -> ContextItemOut:
    _todo()
    raise AssertionError


@router.post("/bundles/{bundle_id}/decisions", summary="Duyệt theo bó: quyết định từng mục, duyệt một phần được; một giao dịch, audit từng mục", responses=_WRITE_ERRORS)
def decide_bundle(bundle_id: str, body: BundleDecisionIn, _: CurrentUser = Depends(require(Permission.CONTEXT_APPROVE))) -> dict:
    _todo()
    raise AssertionError


# --- Cài đặt (Admin; giai đoạn 1: authority) --------------------------------------------------------------------


@router.get("/authority", summary="Bản ghi authority: ai duyệt/thu hồi được kind/scope nào ở environment nào", responses=_NOT_IMPLEMENTED)
def list_authority(environment: str = Query(...), _: CurrentUser = Depends(require(Permission.CONTEXT_SETTINGS))) -> list[dict]:
    _todo()
    raise AssertionError


@router.put("/authority", summary="Cấp authority (Admin không được tự cấp context:approve cho chính mình; có audit)", responses=_WRITE_ERRORS)
def grant_authority(body: AuthorityIn, _: CurrentUser = Depends(require(Permission.CONTEXT_SETTINGS))) -> dict:
    _todo()
    raise AssertionError
