"""Investigation Summary qua API (D13, Việc 1): gom đầu vào của ĐÚNG một run rồi gọi builder của Khoa. Không lưu gì.

Đầu vào: verdict + routing + created_at từ `latest_for` (cùng run_id), ledger của chính run đó (None nếu không có,
builder ghi SNAPSHOT_INCOMPLETE), policy của family đúng phiên bản verdict đã dùng (ngoài family: `policy=None`, vì
verdict ngoài family không mang policy_version hay template_id), playbook của family hoặc `generic`, alert (đã giả
danh) của cụm + alert mà evidence truy hồi, lấy từ cùng store với `/clusters/{id}/alerts`.
Không import FastAPI.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from src.agents.triage.summary import build_summary, load_playbook
from src.api.policy.repository import PolicyRepository
from src.api.policy.service import policy_at
from src.api.triage.repository import TriageRepository
from src.api.triage.service import TriageService

# Builder chỉ đọc các trường này của alert (event_ts, nhãn timeline, độ phủ DNS) và rule.{id, level, description}
# cho câu "Điều gì đã xảy ra"; không đưa trường untrusted vào. Mô tả rule là văn bản ruleset Wazuh, không untrusted.
SUMMARY_ALERT_FIELDS = ("doc_id", "@timestamp", "dns_queries_status")
SUMMARY_RULE_FIELDS = ("id", "level", "description")
GENERIC_PLAYBOOK = "generic"


class NotTriagedError(LookupError):
    """Cụm chưa có kết quả triage. API trả 404 (contract không có trạng thái NOT_TRIAGED)."""


def _alerts(service: TriageService, cluster: Mapping[str, Any], ledger: list[dict[str, Any]] | None) -> dict[str, Any]:
    index = service.alert_index(cluster)
    docs = set(cluster["doc_ids"]) | {
        src["doc_id"] for e in ledger or () if (src := e.get("source")) and src.get("index") == index
    }
    out = {}
    for doc_id, alert in service.alerts_by_doc(cluster, docs).items():
        view = {k: alert[k] for k in SUMMARY_ALERT_FIELDS if k in alert}
        rule = alert.get("rule") or {}
        view["rule"] = {k: rule[k] for k in SUMMARY_RULE_FIELDS if k in rule}
        out[doc_id] = view
    return out


def investigation_summary(
    cluster_id: str, service: TriageService, repo: TriageRepository, policies: PolicyRepository
) -> dict[str, Any]:
    """Summary của lần triage mới nhất. Raise ClusterNotFoundError / NotTriagedError; builder raise
    SummaryContractError hoặc ValueError (trộn run) thì để router trả 500, không trả summary dở."""
    cluster = service.cluster(cluster_id)
    latest = repo.latest_for(cluster_id)
    if latest is None:
        raise NotTriagedError(cluster_id)
    verdict, routing = latest["verdict"], latest["routing"]
    run_id = verdict["run_id"]
    ledger = repo.get_ledger(run_id)  # None giữ nguyên: thiếu ledger khác ledger rỗng
    policy, family = None, None
    if verdict["path"] == "family" and verdict.get("family"):
        family = verdict["family"]
        # Không tìm được đúng phiên bản (đã xoá khỏi lịch sử): dùng bản đang chạy, builder ghi POLICY_VERSION_MISMATCH
        # và bỏ diễn giải, nên không có gì bị trình bày như thể khớp bảng luật hiện hành.
        policy = policy_at(service, policies, family, verdict.get("policy_version")) or service.env.policies.get(family)
    # Ngoài family: policy=None (builder từ chối template). Family chưa có playbook riêng: dùng generic.
    playbook = (load_playbook(family) if family else None) or load_playbook(GENERIC_PLAYBOOK)
    return build_summary(
        verdict=verdict, routing=routing, ledger=ledger, cluster=cluster, snapshot_at=latest["created_at"],
        policy=policy, playbook=playbook, alerts=_alerts(service, cluster, ledger),
    )  # fmt: skip
