"""Tool `asset_lookup` cho demo MVP (Khoa viết): hồ sơ tài khoản trong CMDB giả lập (D1.2).

`user_profile(user)` bọc `SimulatedCMDB.asset_lookup`. CMDB chỉ nhận token đã qua guard (`USER_…`) và không bao
giờ trả tên gốc. Mỗi trường của hồ sơ là một record với `index = "cmdb"` và `doc_id` = token user, để Verifier
tra lại được qua `CmdbRecordStore`.

Không có hồ sơ → NONE với `host_alert_count_in_window = None`: đây là tra bảng, "không có trong bảng" là câu trả
lời đầy đủ (D2), không phải cửa sổ log rỗng.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from src.tools.base import Hits, Record, ToolContext, ToolContractError, register

CMDB_INDEX = "cmdb"
USER_FIELDS = ("account_type", "privileged")  # trường của hồ sơ user đưa vào bằng chứng


@register("asset_lookup", "user_profile")
def user_profile(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    if ctx.cmdb is None:
        raise ToolContractError("asset_lookup/user_profile cần ToolContext.cmdb (SimulatedCMDB)")
    user = params["user"]
    profile = ctx.cmdb.asset_lookup(user)
    if profile is None:
        return Hits([])
    return Hits([Record(CMDB_INDEX, user, name, profile[name]) for name in USER_FIELDS if profile.get(name) is not None])


class CmdbRecordStore:
    """`RecordStore` của Verifier (#92) cho evidence có `index = "cmdb"`: `get("cmdb", token)` → hồ sơ CMDB.

    Dùng trong `CompositeRecordStore({"alerts-": NormalizedRecordStore(...), "cmdb": CmdbRecordStore(cmdb)})`.
    Index khác "cmdb" hoặc token không có hồ sơ thì trả None (trích dẫn fail).
    """

    def __init__(self, cmdb: Any) -> None:
        self.cmdb = cmdb

    def get(self, index: str, doc_id: str) -> Mapping[str, Any] | None:
        if index != CMDB_INDEX:
            return None
        try:
            return self.cmdb.asset_lookup(doc_id)
        except ValueError:  # CMDB từ chối đầu vào không phải token
            return None
