"""Router gộp của API AlertSense, gắn vào app dưới `/api/v1` (`src/main.py`, `openapi_export.py`).

Mỗi tính năng là một package `router.py` / `schemas.py` / `deps.py` + tầng dữ liệu; endpoint kiểm quyền
bằng `Depends(require(Permission.X))`. Tính năng mới thêm package
rồi `include_router` ở đây.
"""

from fastapi import APIRouter

from src.api.admin.router import router as admin_router
from src.api.approvals.router import router as approvals_router
from src.api.audit.router import router as audit_router
from src.api.auth.router import router as auth_router
from src.api.context_registry.router import router as context_registry_router
from src.api.incidents.router import router as incidents_router
from src.api.policy.router import router as policy_router
from src.api.pseudonyms.router import router as pseudonyms_router
from src.api.review.router import router as review_router
from src.api.stats.router import router as stats_router
from src.api.triage.router import router as triage_router
from src.api.users.router import router as users_router

router = APIRouter()
router.include_router(auth_router)
router.include_router(users_router)
router.include_router(pseudonyms_router)
router.include_router(policy_router)  # trước triage: /policies/review không rơi vào /policies/{family}
router.include_router(triage_router)
router.include_router(review_router)
router.include_router(approvals_router)
router.include_router(incidents_router)
router.include_router(audit_router)
router.include_router(stats_router)
router.include_router(context_registry_router)
router.include_router(admin_router)
