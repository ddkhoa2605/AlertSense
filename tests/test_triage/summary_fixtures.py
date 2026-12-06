"""Đầu vào của các ví dụ InvestigationSummary (D13): verdict / ledger / cluster / routing có sẵn trong contracts/examples/ + policy,
playbook, alert minh hoạ. Dữ liệu minh hoạ như các ví dụ hợp đồng khác, không phải kết quả chạy thật."""

from __future__ import annotations

import copy
import json
from typing import Any

import yaml

from src.agents.triage.contracts import CONTRACTS_DIR

EXAMPLES = CONTRACTS_DIR / "examples"


def load(name: str) -> Any:
    text = (EXAMPLES / name).read_text(encoding="utf-8")
    return yaml.safe_load(text) if name.endswith(".yaml") else json.loads(text)


def tls_policy() -> dict[str, Any]:
    """Policy tls_noise thật, đặt version = 7 cho khớp verdict ví dụ."""
    policy = yaml.safe_load((CONTRACTS_DIR.parent / "policies" / "tls_noise.yaml").read_text(encoding="utf-8"))
    policy = copy.deepcopy(policy)
    policy["version"] = 7
    return policy


TLS_PLAYBOOK = {
    "playbook_id": "tls_noise",
    "playbook_version": 1,
    "reviewed_by": None,  # chưa review: không có claim INTERPRETATION
    "interpretations": [],
    "next_checks": [
        {
            "check_id": "tls_noise.related_ip_activity.ERROR",
            "trigger": {"slot": "related_ip_activity", "reason": "ERROR"},
            "text": "Chờ dữ liệu tới mốc retriage_after rồi triage lại, hoặc tra thủ công alert của cùng IP nguồn trong cửa sổ ±6 giờ.",
            "data_needed": "Alert của cùng src_ip trong cửa sổ ±6 giờ quanh cụm.",
            "available_in_dataset": True,
        },
        {
            "check_id": "tls_noise.related_ip_activity.DATA_NOT_AVAILABLE",
            "trigger": {"slot": "related_ip_activity", "reason": "DATA_NOT_AVAILABLE"},
            "text": "Triage lại cụm để có ledger của một run đầy đủ trước khi đọc summary.",
            "data_needed": "Ledger hoàn chỉnh của run mới nhất.",
            "available_in_dataset": True,
        },
    ],
}

WEB_PLAYBOOK = {
    "playbook_id": "web_scan",
    "playbook_version": 1,
    "reviewed_by": "Dương",
    "interpretations": [
        {
            "mapping_id": "web_scan.post_scan_success.FOUND",
            "slot": "post_scan_success",
            "value": "FOUND",
            "status": ["FOUND"],
            "evidence_fields": ["rule.id"],
            "direction": "supports_attack",
            "text": "Sau cụm có alert tấn công web thành công trên cùng host (mapping web_scan.post_scan_success.FOUND): ủng hộ giả thuyết tấn công.",
        }
    ],
    "next_checks": [
        {
            "check_id": "web_scan.q4.SKIPPED_BUDGET",
            "trigger": {"slot": None, "reason": "SKIPPED_BUDGET"},
            "text": "Chạy lại câu hỏi bị bỏ vì ngân sách ngoài giới hạn để xem các URL phân biệt trong cụm.",
            "data_needed": "URL phân biệt của cụm từ log web.",
            "available_in_dataset": True,
        }
    ],
}

TLS_ALERTS = {
    "1643047899.11001": {"@timestamp": "2022-01-24T18:11:39.000000Z", "rule": {"id": "86601", "level": 3, "description": "Suricata: Alert - ET INFO TLS Invalid Handshake"}},
    "1643047901.11044": {"@timestamp": "2022-01-24T18:11:41.000000Z", "rule": {"id": "86601", "level": 3, "description": "Suricata: Alert - ET INFO TLS Invalid Handshake"}},
}
WEB_ALERTS = {
    "1642995612.12345": {"@timestamp": "2022-01-24T03:40:12.000000Z", "rule": {"id": "31101", "level": 5, "description": "Web server 400 error code."}},
    "1642995640.12401": {"@timestamp": "2022-01-24T03:40:40.000000Z", "rule": {"id": "31101", "level": 5, "description": "Web server 400 error code."}},
    "1642995960.13020": {"@timestamp": "2022-01-24T03:46:00.000000Z", "rule": {"id": "31101", "level": 5, "description": "Web server 400 error code."}},
    "1642996740.88211": {"@timestamp": "2022-01-24T03:59:00.000000Z", "rule": {"id": "31104", "level": 6, "description": "Common web attack."}},
}

CASES = {
    "investigation_summary.ne_missing_evidence.valid.json": "ne_missing_evidence",
    "investigation_summary.family_tp.valid.json": "family_tp",
    "investigation_summary.ne_snapshot_incomplete.valid.json": "ne_snapshot_incomplete",
}


def inputs(case: str) -> dict[str, Any]:
    """Tham số của build_summary cho từng ví dụ."""
    if case == "family_tp":
        return {
            "verdict": load("verdict.family.valid.json"), "routing": load("routing_decision.valid.json"),
            "ledger": load("evidence.valid.json"), "cluster": load("cluster.web_scan.valid.json"),
            "snapshot_at": "2026-11-16T05:12:05Z", "policy": load("family_policy.valid.yaml"),
            "playbook": copy.deepcopy(WEB_PLAYBOOK), "alerts": copy.deepcopy(WEB_ALERTS),
        }  # fmt: skip
    routing = {**load("routing_decision.valid.json"), "run_id": "run-20261202-dev-D-01", "cluster_id": "cl-russellmitchell-1389",
               "route": "tier2", "rule_applied": "needs_evidence"}  # fmt: skip
    ledger = None if case == "ne_snapshot_incomplete" else load("evidence.window_error.valid.json")
    return {
        "verdict": load("verdict.needs_evidence.valid.json"), "routing": routing, "ledger": ledger,
        "cluster": load("cluster.tls_noise.valid.json"), "snapshot_at": "2026-12-02T05:00:01Z",
        "policy": tls_policy(), "playbook": copy.deepcopy(TLS_PLAYBOOK), "alerts": copy.deepcopy(TLS_ALERTS),
    }  # fmt: skip
