"""2b.5 — lệnh soạn NHÁP family policy bằng LLM, để mở rộng độ phủ family mà không phải viết tay từng YAML.

    python -m src.agents.triage.policy_draft --family mail_auth --rules 9705,9751,5503,5551
    python -m src.agents.triage.policy_draft --family mail_auth --rules 9705 --dry-run   # in, không ghi file

Nháp ra `policies/drafts/<family>.yaml` + ca test nháp ở `policies/drafts/tests/<family>/`, và **không bao giờ chạy
được**: `load_policies` chỉ đọc gốc `policies/`, còn policy đang chạy phải có `approved_by` cho từng câu (2b.2). Người
vai A đọc nháp, sửa, rồi tự chuyển hai chỗ đó ra `policies/` và `tests/<family>/` và điền `approved_by`.

Ba việc code làm, không nhường cho LLM:

1. **Thu dữ kiện từ dev** (`collect_facts`): số cụm theo nhãn L1, và **trường nào có giá trị thật trong alert**. LLM chỉ
   thấy số đếm đã tổng hợp, không thấy alert thô — nên không có đường cho nội dung untrusted vào prompt, và không viết
   được câu hỏi dựa trên trường rỗng (lỗi hay gặp nhất: 9701 thiếu cả `user` lẫn `src_ip`, alert DNS rỗng `url`).
2. **Ép bất biến an toàn** (`_harden`): mọi câu mang `provenance: llm_draft` + `approved_by: null`; dòng cuối luôn là
   `otherwise: NEEDS_EVIDENCE`; **bỏ mọi dòng đóng cho rule mà dev không có cụm BENIGN nào** (không có ca nào kiểm thì
   không có căn cứ đóng); `hypothesis` / `rationale` LLM viết bị tách khỏi YAML (D5 cấm hai trường này trong câu hỏi) và
   chuyển thành chú thích đầu file cho người duyệt đọc.
3. **Kiểm nháp** bằng đúng hai lớp của bản chạy — `validate(..., "family_policy")` rồi `check_policy` — cộng kiểm mỗi câu
   gọi query template có thật với đúng bộ tham số. Không qua thì raise `DraftError`, không ghi file.

Ca test nháp cũng do code sinh, không do LLM: với mỗi rule, lấy một cụm MALICIOUS và một cụm BENIGN của dev, suy giá trị
slot từ dòng entailment tương ứng, rồi lấy verdict kỳ vọng bằng chính `evaluate`. Nhờ vậy ca luôn khớp bảng; việc người
duyệt phải làm là kiểm *giá trị slot* có đúng với cụm thật hay không — nháp ghi rõ đó là giả định.

Chỉ đọc `clusters/dev.jsonl`, `labels/dev/l1.csv`, `data/normalized/{russellmitchell,shaw}.jsonl.gz`.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from src.agents.prompts import load_prompt
from src.agents.triage.contracts import CONTRACTS_DIR, check_policy, validate
from src.agents.triage.entailment import UNRESOLVED, applicable_slots, evaluate
from src.agents.triage.facts import EXTRACTORS
from src.tools.base import DEMO_SPECS, ToolContractError, spec

ROOT = Path(__file__).resolve().parents[3]
DRAFTS_DIR = ROOT / "policies" / "drafts"
SYSTEM_PROMPT = "triage/policy_draft.md"
USER_PROMPT = "triage/policy_draft_user.md"

CLOSING_VERDICTS = ("BTP", "FP")

# Placeholder hợp lệ cho `params`, theo `contracts/question_template.json#/$defs/placeholder` — nguồn sự thật là chính
# regex đó, `_check` kiểm theo nó, còn danh sách này để ĐƯA VÀO PROMPT (một test ghim hai bên không lệch nhau).
# Bốn trường trong `untrusted_fields` (full_log, url, user_agent, command_line) không có ở đây: kẻ tấn công kiểm soát
# chúng nên không được làm tham số query (R7).
PLACEHOLDERS: tuple[str, ...] = (
    "$cluster.cluster_id", "$cluster.first_ts", "$cluster.last_ts", "$cluster.alert_count",
    "$cluster.representative_doc_id", "$cluster.key.rule_id", "$cluster.key.host", "$cluster.key.src_ip",
    "$alert.doc_id", "$alert.scenario", "$alert.@timestamp", "$alert.rule.id", "$alert.rule.level",
    "$alert.suricata_signature", "$alert.host", "$alert.location", "$alert.src_ip",
    "$alert.dst_ip", "$alert.user", "$alert.src_user", "$alert.dst_user", "$alert.process",
)
# Hợp đồng cho phép, nhưng KHÔNG gợi ý: `rule.groups` là mảng, và `planner.resolve_placeholder` trả None cho list,
# nên câu hỏi dùng nó luôn không chạy được (`runnable` False) — gợi ý nó chỉ dẫn LLM vào chỗ chết.
UNUSABLE_PLACEHOLDERS: tuple[str, ...] = ("$alert.rule.groups",)

# Nhãn L1 và kịch bản dev được phép đưa vào prompt. Mọi giá trị khác chỉ được đếm, không được in nguyên văn: cả hai
# đều đến từ file ngoài code (CSV nhãn, JSON cụm), nên đây là biên "chỉ đưa số đếm" của prompt (Codex review vòng 3).
KNOWN_LABELS: tuple[str, ...] = ("BENIGN", "MALICIOUS")
NO_LABEL = "KHÔNG CÓ NHÃN"
DEV_SCENARIOS: tuple[str, ...] = ("russellmitchell", "shaw")

# Giá trị mà từng hàm trích trong `facts.EXTRACTORS` THẬT SỰ trả về, **theo từng trạng thái tool**. Không phải mọi giá
# trị slot khai, và cũng không phải một phạm vi chung cho cả hai trạng thái: nhánh `if not found` của mỗi hàm trích
# khác nhau hẳn. `source_host_breadth` chẳng hạn cố tình trả None ở NONE ("nguồn không có alert nào thì không biết
# chạm bao nhiêu host"), nên status NONE không sinh được BROAD lẫn NARROW.
# `None` = không bó được (actor_class trả `account_type` của CMDB viết hoa); frozenset() rỗng = chỉ ra UNRESOLVED.
# Mọi hàm trích còn có thể trả None khi record không có field nó cần, và `_fill_one` đổi None thành UNRESOLVED — nên
# đây là giới hạn TRÊN của tập sinh được, đúng hướng an toàn cho phép kiểm.
EXTRACTOR_VALUES: dict[str, dict[str, frozenset[str] | None]] = {
    "scanner_signature": {"FOUND": frozenset({"WPSCAN", "NMAP"}), "NONE": frozenset({"NONE"})},
    "scan_breadth": {"FOUND": frozenset({"WIDE", "NARROW"}), "NONE": frozenset({"NARROW"})},
    "source_host_breadth": {"FOUND": frozenset({"BROAD", "NARROW"}), "NONE": frozenset()},
    "source_peer_breadth": {"FOUND": frozenset({"BROAD", "NARROW"}), "NONE": frozenset()},
    "session_via": {"FOUND": frozenset({"SU_SUDO", "SSH", "OTHER"}), "NONE": frozenset()},
    "actor_class": {"FOUND": None, "NONE": frozenset()},
    "privileged_command": {"FOUND": frozenset({"CREDENTIAL_ACCESS", "ACCOUNT_CHANGE", "DOWNLOAD_EXEC", "ROOT_SHELL", "LIST", "OTHER"}),
                           "NONE": frozenset()},
    "host_changes_after": {"FOUND": frozenset({"ACCOUNT_CHANGED", "SYSTEM_CHANGED"}), "NONE": frozenset({"NONE"})},
    "probe_paths": {"FOUND": frozenset({"PROBING", "NO_PROBE"}), "NONE": frozenset()},
    "request_explained": {"FOUND": frozenset({"APP_BEHAVIOR", "UNEXPLAINED"}), "NONE": frozenset()},
    "cluster_signatures": {"FOUND": frozenset({"TLS_INVALID_ONLY", "OTHER"}), "NONE": frozenset()},
    "blockers_summary": {"FOUND": frozenset({"OTHER_PRESENT", "BACKGROUND_ONLY", "ALL_EXPLAINED"}), "NONE": frozenset()},
    "observed_blockers": {"FOUND": frozenset({"OTHER_PRESENT", "BACKGROUND_ONLY"}), "NONE": frozenset({"NONE_OBSERVED"})},
    "cluster_composition": {"FOUND": frozenset({"BACKGROUND_CANDIDATE", "HAS_GA", "HAS_PROTOCOL_ANOMALY", "HAS_SCAN", "OTHER"}), "NONE": frozenset()},
    "dns_in_cluster_explained": {"FOUND": frozenset({"ALL_APPROVED", "NOT_ALL_APPROVED"}), "NONE": frozenset({"NONE_IN_CLUSTER"})},
    "apt_in_cluster_explained": {"FOUND": frozenset({"ALL_APPROVED", "NOT_ALL_APPROVED"}), "NONE": frozenset({"NONE_IN_CLUSTER"})},
}

# Query template mà mỗi hàm trích ĐÃ ĐƯỢC CHỨNG MINH đọc được, lấy từ các policy đang chạy. Đây **không** phải danh
# sách đóng: một hàm trích chỉ lọc theo `field` của record, nên template khác cũng có thể nuôi được nó (Codex review
# vòng 4: `session_via` + `priv_events_before_on_host` chạy ra SU_SUDO). Vì không chứng minh được chiều "không tương
# thích", ghép ngoài bảng này chỉ thành **ghi chú cho người duyệt**, không phải lỗi.
EXTRACTOR_TEMPLATES: dict[str, tuple[str, str]] = {
    "actor_class": ("asset_lookup", "user_profile"),
    "scan_breadth": ("log_search", "distinct_urls_in_cluster"),
    "scanner_signature": ("log_search", "scanner_signature_in_cluster"),
    "session_via": ("log_search", "session_process"),
    "source_host_breadth": ("related_alerts", "hosts_touched_by_source"),
    "source_peer_breadth": ("related_alerts", "peer_breadth_by_source"),
    "privileged_command": ("log_search", "commands_in_cluster"),
    "host_changes_after": ("related_alerts", "host_changes_after_cluster"),
    "probe_paths": ("log_search", "distinct_urls_in_cluster"),
    "request_explained": ("log_search", "all_urls_in_cluster"),
    "cluster_signatures": ("log_search", "signatures_in_cluster"),
    "blockers_summary": ("related_alerts", "blockers_breakdown"),
    "observed_blockers": ("related_alerts", "blockers_in_observed_window"),
    "cluster_composition": ("log_search", "signatures_in_cluster"),
    "dns_in_cluster_explained": ("log_search", "dns_in_cluster_explained"),
    "apt_in_cluster_explained": ("log_search", "apt_in_cluster_explained"),
}


@lru_cache(maxsize=1)
def _placeholder_re() -> re.Pattern[str]:
    schema = json.loads((CONTRACTS_DIR / "question_template.json").read_text(encoding="utf-8"))
    return re.compile(schema["$defs"]["placeholder"]["pattern"])

# Trường của NormalizedAlert mà câu hỏi có thể dựa vào. `collect_facts` đếm số alert CÓ giá trị ở từng trường, vì bản
# nháp viết tay trước đây hỏng đúng ở chỗ này: câu hỏi dựa vào trường mà dữ liệu sau chuẩn hoá để rỗng.
FACT_FIELDS = ("src_ip", "dst_ip", "user", "url", "user_agent", "process", "command_line", "suricata_signature")

def _obj(properties: Mapping[str, Any]) -> dict[str, Any]:
    """Object đóng, mọi trường required — dạng duy nhất mà JSON mode `strict` của OpenAI nhận (như llm_facts,
    classifier). Trường nào có thể vắng thì khai type nullable và để code bỏ giá trị null, chứ không để optional."""
    return {"type": "object", "additionalProperties": False,
            "required": list(properties), "properties": dict(properties)}


# Schema đầu ra gửi cho LLM. KHÁC hình dạng YAML ở hai chỗ, vì `strict` không nhận khoá động: slot và điều kiện `when`
# đi ở dạng *mảng* (`slots`, `conditions`), rồi `_harden` đổi thành `fact_slots` / `when` của hợp đồng.
_PARAM_SCHEMA = _obj({"name": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,31}$"},
                      "value": {"type": "string", "minLength": 1}})
# `UNRESOLVED` là giá trị hệ thống: hợp đồng cấm khai nó trong `values` hay dùng nó trong `when`.
_SLOT_VALUE = {"type": "string", "pattern": "^[A-Z][A-Z0-9_]*$", "not": {"const": UNRESOLVED}}
# `minItems: 1` quan trọng: `[]` mà lọt qua thì các phép kiểm truthiness bên dưới bỏ nó đi, biến một phạm vi rule
# RỖNG thành phạm vi TOÀN family — tức một dòng đóng hẹp thành dòng đóng cho mọi rule.
_RULE_IDS = {"type": ["array", "null"], "minItems": 1,
             "items": {"type": "string", "pattern": "^[0-9]{1,6}$"}}

DRAFT_SCHEMA: dict[str, Any] = _obj({
    "description": {"type": "string", "minLength": 1},
    "questions": {
        "type": "array", "minItems": 1, "maxItems": 8,
        "items": _obj({
            "id": {"type": "string", "pattern": "^q[0-9]{1,2}$"},  # hợp đồng chỉ nhận 1–2 chữ số
            "text": {"type": "string", "minLength": 5, "maxLength": 300},
            "required": {"type": "boolean"},
            "slot": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$"},
            "tool": {"enum": ["ti_lookup", "asset_lookup", "alert_history", "related_alerts", "log_search",
                              "blast_radius"]},
            "query_template": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$"},
            "params": {"type": "array", "items": _PARAM_SCHEMA},
            # Chỉ khai khi giá trị slot suy thẳng từ trạng thái tool; null ở một nhánh nghĩa là không ánh xạ nhánh đó.
            "value_map": {
                "type": ["object", "null"], "additionalProperties": False, "required": ["FOUND", "NONE"],
                "properties": {"FOUND": {"type": ["string", "null"], "pattern": "^[A-Z][A-Z0-9_]*$"},
                               "NONE": {"type": ["string", "null"], "pattern": "^[A-Z][A-Z0-9_]*$"}},
            },
            "applies_to_rule_ids": _RULE_IDS,
            # Hai trường chỉ dành cho người duyệt; `_harden` tách ra khỏi YAML vì D5 cấm chúng trong câu hỏi.
            "hypothesis": {"enum": ["malicious", "benign", "context"]},
            "rationale": {"type": "string", "minLength": 1},
        }),
    },
    "slots": {
        "type": "array", "minItems": 1,
        "items": _obj({
            "name": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$"},
            "description": {"type": "string", "minLength": 1},
            "values": {"type": "array", "minItems": 2, "uniqueItems": True, "items": _SLOT_VALUE},
            "absence_values": {"type": "array", "items": _SLOT_VALUE},
            "rule_ids": _RULE_IDS,
        }),
    },
    "decisive_slots": {"type": "array", "minItems": 1, "uniqueItems": True,
                       "items": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$"}},
    "entailment": {
        "type": "array", "minItems": 1,
        "items": _obj({
            "when_rule_ids": _RULE_IDS,
            "conditions": {
                "type": "array", "minItems": 1,
                "items": _obj({
                    "slot": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$"},
                    "values": {"type": "array", "minItems": 1, "uniqueItems": True, "items": _SLOT_VALUE},
                }),
            },
            "verdict": {"enum": ["TP", "FP", "BTP"]},
            "priority": {"type": ["string", "null"], "enum": ["CRITICAL", "HIGH", "LOW", None]},
            "close_suggestion": {"type": "boolean"},
            "note": {"type": ["string", "null"]},
        }),
    },
})


# Từ khoá bị lược khỏi bản gửi nhà cung cấp. `llm_clients.OpenAIJsonLLM` gửi schema nguyên văn với `strict: true`
# (và `LocalJsonLLM` kế thừa nó), nên một từ khoá không được nhận làm **cả request** bị từ chối.
#
# Mức độ chắc chắn khác nhau giữa các từ khoá: `not` / `if` / `allOf` / `oneOf` thì tài liệu nói rõ là không nhận;
# còn `minItems`, `pattern`, `minLength`... thì tuỳ model và tuỳ thời điểm (bản fine-tuned siết hơn bản thường).
# Vì vậy lược **tất cả** cho chắc, theo đúng quy ước repo đã dùng: `classifier.output_schema` không đưa khoảng của
# `confidence` vào schema vì "một số nhà cung cấp không nhận; code kiểm". Lược đi không mất gì — `_validate_shape`
# kiểm bằng `DRAFT_SCHEMA` đầy đủ ngay khi LLM trả về.
#
# Lưu ý: đây KHÔNG phải bộ chuyển schema sang `strict` tổng quát, chỉ đủ cho các ràng buộc `DRAFT_SCHEMA` đang dùng.
_UNSUPPORTED_BY_STRICT_MODE = frozenset({
    "minLength", "maxLength", "pattern", "format", "minimum", "maximum", "multipleOf",
    "patternProperties", "unevaluatedProperties", "propertyNames", "minProperties", "maxProperties",
    "unevaluatedItems", "contains", "minContains", "maxContains", "minItems", "maxItems", "uniqueItems",
    "not", "if", "then", "else", "allOf", "oneOf", "dependentSchemas",
})


def _provider_schema(node: Any) -> Any:
    """Bản gửi cho LLM: bỏ các từ khoá nhà cung cấp không nhận. `DRAFT_SCHEMA` đầy đủ vẫn dùng để kiểm tại chỗ.

    Bỏ ràng buộc khỏi schema gửi đi KHÔNG nới lỏng gì: `_validate_shape` kiểm bằng `DRAFT_SCHEMA` đầy đủ ngay khi LLM
    trả về, nên một nháp vi phạm vẫn bị từ chối — chỉ là bị từ chối ở lớp của mình thay vì lớp của nhà cung cấp.
    """
    if isinstance(node, dict):
        return {k: _provider_schema(v) for k, v in node.items() if k not in _UNSUPPORTED_BY_STRICT_MODE}
    if isinstance(node, list):
        return [_provider_schema(v) for v in node]
    return node


PROVIDER_SCHEMA: dict[str, Any] = _provider_schema(DRAFT_SCHEMA)


class DraftError(ValueError):
    """Nháp không dùng được: LLM trả sai hình dạng, gọi template không có, hoặc không qua check_policy."""


# --- 1. Dữ kiện từ dev -------------------------------------------------------------------------------------------


def collect_facts(
    rules: Sequence[str],
    *,
    clusters_path: Path | None = None,
    labels_path: Path | None = None,
    norm_dir: Path | None = None,
) -> dict[str, Any]:
    """Số liệu dev cho từng rule: cụm theo nhãn, kịch bản, cụm ví dụ, và số alert CÓ giá trị ở từng trường.

    Không trả giá trị thật của trường nào, chỉ số đếm — prompt không được chứa nội dung alert.
    """
    clusters_path = clusters_path or ROOT / "clusters" / "dev.jsonl"
    labels_path = labels_path or ROOT / "labels" / "dev" / "l1.csv"
    norm_dir = norm_dir if norm_dir is not None else ROOT / "data" / "normalized"

    with labels_path.open(encoding="utf-8") as fh:
        labels = {r["cluster_id"]: r["primary_label"] for r in csv.DictReader(fh)}

    facts: dict[str, Any] = {
        r: {"clusters": 0, "labels": {}, "scenarios": set(), "examples": {}, "alerts": 0,
            "field_coverage": {}, "coverage_measured": False}
        for r in rules
    }
    wanted = set(rules)
    by_rule: dict[str, list[Mapping[str, Any]]] = {r: [] for r in rules}
    for line in clusters_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        cluster = json.loads(line)
        split = cluster.get("split")
        if split != "dev":
            # Nháp policy chỉ được hình thành từ dev. `NormalizedStore` chặn tập test nhưng vẫn cho validation, mà
            # validation chỉ để ĐO metric, không để chỉnh policy — nên chặn ngay ở đây.
            raise DraftError(f"cụm {cluster.get('cluster_id')} thuộc split {split!r}; nháp policy chỉ đọc dev")
        rule_id = cluster["key"]["rule_id"]
        if rule_id not in wanted:
            continue
        entry = facts[rule_id]
        entry["clusters"] += 1
        entry["scenarios"].add(cluster["scenario"])
        label = labels.get(cluster["cluster_id"], "KHÔNG CÓ NHÃN")
        entry["labels"][label] = entry["labels"].get(label, 0) + 1
        # Cụm ví dụ cho ca test nháp: giữ tối đa 2 mỗi nhãn, đủ để người duyệt đối chiếu.
        examples = entry["examples"].setdefault(label, [])
        if len(examples) < 2:
            examples.append(cluster["cluster_id"])
        by_rule[rule_id].append(cluster)

    if norm_dir.exists():
        from src.tools.store import NormalizedStore

        store = NormalizedStore(norm_dir, clusters_path)
        for rule_id, clusters in by_rule.items():
            entry = facts[rule_id]
            entry["coverage_measured"] = True
            counts = dict.fromkeys(FACT_FIELDS, 0)
            for cluster in clusters:
                for alert in store.alerts_in_cluster(cluster["cluster_id"]):
                    entry["alerts"] += 1
                    for field in FACT_FIELDS:
                        if alert.get(field):
                            counts[field] += 1
            entry["field_coverage"] = counts

    for entry in facts.values():
        entry["scenarios"] = sorted(entry["scenarios"])
    return facts


def closable_rules(facts: Mapping[str, Any]) -> set[str]:
    """Rule có ít nhất một cụm BENIGN trên dev: chỉ chúng được phép có dòng đóng (quy tắc 7 của prompt)."""
    return {rule for rule, f in facts.items() if f["labels"].get("BENIGN", 0) > 0}


def _named_counts(
    counts: Mapping[str, int], known: Sequence[str], no_label: str
) -> list[tuple[str, int]]:
    """(tên, số đếm) cho prompt: chỉ nêu tên của các nhãn đã biết; nhãn lạ gộp lại, chỉ còn số đếm."""
    out = [(name, counts[name]) for name in known if counts.get(name)]
    if counts.get(no_label):
        out.append(("chưa có nhãn", counts[no_label]))
    other = sum(v for k, v in counts.items() if k not in known and k != no_label)
    if other:
        out.append(("nhãn lạ", other))
    return out


def render_facts(facts: Mapping[str, Any]) -> str:
    lines: list[str] = []
    for rule, f in sorted(facts.items()):
        # Nhãn và tên kịch bản đến từ file ngoài code (CSV nhãn, JSON cụm). Gộp một dòng là chưa đủ — chuỗi lạ vẫn đi
        # nguyên văn vào prompt — nên chỉ in những giá trị đã biết, còn lại gộp thành một mục chỉ có số đếm.
        labels = ", ".join(f"{name}={count}" for name, count in _named_counts(f["labels"], KNOWN_LABELS, NO_LABEL))
        scenarios = ", ".join(s for s in f["scenarios"] if s in DEV_SCENARIOS)
        unknown_scenarios = sum(1 for s in f["scenarios"] if s not in DEV_SCENARIOS)
        if unknown_scenarios:
            scenarios = ", ".join(filter(None, [scenarios, f"{unknown_scenarios} kịch bản lạ"]))
        lines.append(f"- rule {rule}: {f['clusters']} cụm dev ({labels or 'không có cụm nào'}); "
                     f"kịch bản {scenarios or '—'}.")
        if not f["coverage_measured"]:
            lines.append("    trường: CHƯA ĐO (không có data/normalized) — đừng dựa vào trường nào ngoài rule_id/host")
        elif f["alerts"]:
            filled = ", ".join(f"{k} {v}/{f['alerts']}" for k, v in sorted(f["field_coverage"].items()))
            lines.append(f"    alert: {f['alerts']}; số alert CÓ giá trị ở từng trường: {filled}")
    return "\n".join(lines)


def render_templates() -> str:
    return "\n".join(
        f"- `{s.tool}` / `{s.template_id}`, tham số {list(s.params)}: {s.summary.strip().splitlines()[0][:200]}"
        for s in DEMO_SPECS
    )


# --- 2. Ép bất biến an toàn ---------------------------------------------------------------------------------------

def _row_scope(row: Mapping[str, Any], rules: Sequence[str]) -> list[str]:
    scope = row.get("when", {}).get("rule_id")
    if isinstance(scope, str):
        return [scope]
    return list(scope) if scope else list(rules)


def _question(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Một câu hỏi family: đổi `params` từ mảng sang map, bỏ trường null, ép provenance / approved_by.

    `hypothesis` và `rationale` KHÔNG vào đây: `family_question` khai `additionalProperties: false` và D5 cấm hai
    trường đó trong câu hỏi, nên chúng thành chú thích đầu file nháp.
    """
    params = {p["name"]: p["value"] for p in raw["params"]}
    if len(params) != len(raw["params"]):
        raise DraftError(f"{raw['id']}: params có tên trùng nhau")
    question: dict[str, Any] = {
        "id": raw["id"], "text": raw["text"], "required": raw["required"],
        "tool": raw["tool"], "query_template": raw["query_template"], "params": params,
        "slot": raw["slot"],
        "provenance": "llm_draft",  # nháp LLM, kể cả khi LLM tự ghi khác
        "approved_by": None,        # chưa ai duyệt → policy không chạy được (2b.2)
    }
    if raw.get("applies_to_rule_ids"):
        question["applies_to_rule_ids"] = list(raw["applies_to_rule_ids"])
    value_map = {k: v for k, v in (raw.get("value_map") or {}).items() if v}
    if value_map:
        question["value_map"] = value_map
    return question


def _fact_slots(raw_slots: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    slots: dict[str, Any] = {}
    for raw in raw_slots:
        if raw["name"] in slots:
            raise DraftError(f"slot {raw['name']} khai hai lần")
        slot: dict[str, Any] = {"description": raw["description"], "values": list(raw["values"])}
        if raw.get("absence_values"):
            slot["absence_values"] = list(raw["absence_values"])
        if raw.get("rule_ids"):
            slot["rule_ids"] = list(raw["rule_ids"])
        slots[raw["name"]] = slot
    return slots


def _row(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Một dòng entailment: đổi `conditions` + `when_rule_ids` thành `when`, và ép ràng buộc priority của hợp đồng."""
    when: dict[str, Any] = {}
    if raw.get("when_rule_ids"):
        when["rule_id"] = list(raw["when_rule_ids"])
    for cond in raw["conditions"]:
        if cond["slot"] in when:
            raise DraftError(f"dòng entailment nêu slot {cond['slot']} hai lần")
        values = list(cond["values"])
        when[cond["slot"]] = values[0] if len(values) == 1 else values
    row: dict[str, Any] = {"when": when, "verdict": raw["verdict"]}
    if raw["verdict"] == "TP":
        # Hợp đồng bắt dòng TP có priority và cấm nó gợi ý đóng. Mặc định HIGH do code điền, ghi rõ ở đầu file nháp.
        row["priority"] = raw.get("priority") or "HIGH"
        row["close_suggestion"] = False
    else:
        row["close_suggestion"] = bool(raw.get("close_suggestion"))  # hợp đồng cấm priority ở dòng FP / BTP
    if raw.get("note"):
        row["note"] = raw["note"]
    return row


def _harden(draft: Mapping[str, Any], family: str, rules: Sequence[str], can_close: set[str]) -> dict[str, Any]:
    """Dựng policy đầy đủ từ phần LLM soạn, ép các bất biến mà nháp không được phép tự quyết."""
    kept: list[dict[str, Any]] = []
    dropped: list[tuple[dict[str, Any], list[str]]] = []
    for row in (_row(r) for r in draft["entailment"]):
        if row["verdict"] in CLOSING_VERDICTS or row["close_suggestion"]:
            scope = _row_scope(row, rules)
            if not set(scope) <= can_close:
                dropped.append((row, sorted(set(scope) - can_close)))
                continue
        kept.append(row)
    if not kept:
        raise DraftError(
            "không còn dòng entailment nào sau khi bỏ dòng đóng không có căn cứ; "
            "family này chưa đủ dữ kiện để có policy, đừng tạo nháp"
        )

    policy = {
        "schema_version": "1",
        "family": family,
        "version": 1,
        "description": draft["description"],
        "selectors": {"rule_ids": list(rules)},
        "questions": [_question(q) for q in draft["questions"]],
        "fact_slots": _fact_slots(draft["slots"]),
        "decisive_slots": list(draft["decisive_slots"]),
        "entailment": [*kept, {"otherwise": "NEEDS_EVIDENCE"}],
        "tests": [f"tests/{family}/*.json"],
    }
    return {
        "policy": policy,
        "dropped_rows": dropped,
        "hypotheses": {q["id"]: (q["hypothesis"], q["rationale"]) for q in draft["questions"]},
    }


def _asks(q: Mapping[str, Any], rule_id: str) -> bool:
    """Câu hỏi này có được hỏi cho rule này không (`applies_to_rule_ids` null = mọi rule của family)."""
    scope = q.get("applies_to_rule_ids")
    return not scope or rule_id in scope


def _family_rules(policy: Mapping[str, Any]) -> list[str]:
    """Mọi rule của family: `rule_ids`, cộng 86601 khi chữ ký Suricata chọn cụm (như `policy.policy_rules`)."""
    rules = list(policy["selectors"].get("rule_ids", []))
    if policy["selectors"].get("suricata_signatures") and "86601" not in rules:
        rules.append("86601")
    return rules


def _slot_ownership(policy: Mapping[str, Any]) -> list[str]:
    """Mỗi rule phải có ĐÚNG MỘT câu hỏi cho mỗi slot áp cho rule đó.

    Hai lớp kiểm của bản chạy không thấy việc này, nhưng runtime thì có, ở cả hai phía:
    - **Hai câu một slot**: `fill_slots` raise "slot ... có hơn một câu hỏi trong kế hoạch" → pipeline chết.
    - **Không câu nào**: slot nằm trong `applicable_slots(policy, rule)` nhưng không bao giờ được điền, nên luôn
      UNRESOLVED. Dòng entailment nào dựa vào nó thì không bao giờ khớp, và ca test nháp lại khẳng định một giá trị
      mà runtime không thể sinh ra.

    Phạm vi hiệu dụng là GIAO của ba thứ: rule của family, `applies_to_rule_ids` của câu, và `rule_ids` của slot.
    """
    errors = []
    for rule_id in _family_rules(policy):
        applicable = set(applicable_slots(policy, rule_id))
        owners: dict[str, list[str]] = {}
        for q in policy["questions"]:
            if q["slot"] in applicable and _asks(q, rule_id):
                owners.setdefault(q["slot"], []).append(q["id"])
        for slot in sorted(applicable):
            ids = owners.get(slot, [])
            if len(ids) > 1:
                errors.append(f"rule {rule_id}: slot {slot} có {len(ids)} câu hỏi ({', '.join(ids)}); "
                              f"fill_slots chỉ nhận một câu mỗi slot")
            elif not ids:
                errors.append(f"rule {rule_id}: slot {slot} áp cho rule này nhưng không câu hỏi nào điền nó, "
                              f"nên nó luôn UNRESOLVED")
    return errors


def _extractable(policy: Mapping[str, Any]) -> list[str]:
    """Mỗi câu phải điền được slot ở CẢ HAI trạng thái tool dùng được (FOUND và NONE).

    `_fill_one` (facts.py) lấy giá trị từ `value_map[status]`, và chỉ khi không có mới gọi `EXTRACTORS[slot]` — thiếu
    cả hai thì nó **raise**. Slot do LLM đặt tên gần như chắc chắn không có trong `EXTRACTORS`, nên nháp phải khai
    `value_map` đủ hai nhánh. (Bộ trích LLM chỉ đỡ được nhánh FOUND, nên không tính là đủ.)
    """
    errors = []
    for q in policy["questions"]:
        if q["slot"] in EXTRACTORS:
            continue
        missing = sorted({"FOUND", "NONE"} - set(q.get("value_map") or {}))
        if missing:
            errors.append(f"{q['id']}: slot {q['slot']} không có hàm trích trong EXTRACTORS, nên value_map phải khai "
                          f"cả FOUND và NONE (thiếu {', '.join(missing)}); nếu không fill_slots sẽ raise")
    return errors


TOOL_STATUSES = ("FOUND", "NONE")  # hai trạng thái tool dùng được; ERROR / TIMEOUT / SKIPPED_BUDGET luôn ra UNRESOLVED


def _producible_values(policy: Mapping[str, Any], slot: str, rule_id: str) -> set[str] | None:
    """Giá trị runtime sinh ra được cho slot **ở rule này**, hoặc None khi rule đó không có câu hỏi nào điền slot.

    Mô hình đúng theo `_fill_one`, **theo từng trạng thái**: với mỗi status, giá trị là `value_map[status]` nếu có
    ánh xạ, còn không thì rơi về `EXTRACTORS[slot]` (phạm vi trả về thật của hàm trích, xem `EXTRACTOR_VALUES`).
    Nên một `value_map` khai thiếu một nhánh **vẫn** có thể sinh giá trị của hàm trích ở nhánh đó.

    Chỉ gộp các câu hỏi được hỏi cho `rule_id`: hai câu cùng slot với phạm vi rule rời nhau sinh ra tập khác nhau, gộp
    chung sẽ nhận một dòng mà rule cụ thể không bao giờ tới (Codex review vòng 4).
    """
    owners = [q for q in policy["questions"] if q["slot"] == slot and _asks(q, rule_id)]
    if not owners:
        return None
    declared = set(policy["fact_slots"][slot]["values"])
    producible: set[str] = set()
    for q in owners:
        value_map = q.get("value_map") or {}
        for status in TOOL_STATUSES:
            if status in value_map:
                producible.add(value_map[status])
            else:
                producible |= _extractor_fallback(slot, status, declared)
    return producible & declared  # giá trị ngoài `values` bị `_fill_one` trả về UNRESOLVED


def _extractor_fallback(slot: str, status: str, declared: set[str]) -> set[str]:
    """Giá trị hàm trích sinh được cho slot ở trạng thái này. Rỗng khi slot không có hàm trích, hoặc hàm trích trả None."""
    per_status = EXTRACTOR_VALUES.get(slot)
    if per_status is None:
        return set()  # slot LLM đặt tên: không có hàm trích, chỉ value_map sinh được giá trị
    bounded = per_status.get(status, frozenset())
    return declared if bounded is None else set(bounded)


def _rows_reachable(policy: Mapping[str, Any]) -> list[str]:
    """Mọi giá trị bảng entailment đòi phải là giá trị runtime sinh ra được, xét **cho từng rule** dòng đó áp vào.

    Khai `values: [FOUND, NONE, AUTHORIZED]` nhưng không nhánh nào sinh ra `AUTHORIZED`, rồi viết dòng đòi nó, thì
    dòng đó **không bao giờ khớp** — mà ca test nháp vẫn khẳng định verdict của nó.
    """
    errors = []
    for i, row in enumerate(policy["entailment"], start=1):
        for rule_id in _row_scope(row, _family_rules(policy)):
            applicable = set(applicable_slots(policy, rule_id))
            conditions = {k: v for k, v in row.get("when", {}).items() if k != "rule_id"}
            if not set(conditions) <= applicable:
                # Một slot điều kiện không áp cho rule này thì CẢ dòng không khớp được ở đây — đúng như `_target_row`.
                # Xét lẻ từng điều kiện sẽ từ chối oan một dòng vẫn dùng tốt ở rule khác (Codex review vòng 5).
                continue
            for key, cond in conditions.items():
                producible = _producible_values(policy, key, rule_id)
                if producible is None:
                    continue  # `_slot_ownership` đã báo slot không có câu hỏi ở rule này
                unreachable = sorted(set(_as_list(cond)) - producible)
                if unreachable:
                    errors.append(f"entailment[{i}].when.{key}: ở rule {rule_id}, {unreachable} không nằm trong các "
                                  f"giá trị runtime sinh ra được ({sorted(producible)}), nên dòng không bao giờ khớp")
    return errors


def _unproven_extractor_pairings(policy: Mapping[str, Any]) -> list[str]:
    """Ghi chú (KHÔNG phải lỗi): slot dùng hàm trích được nuôi bằng template chưa chứng minh là đọc được.

    Hàm trích chỉ lọc record theo `field`, nên không chứng minh được chiều "template này không nuôi được hàm trích"
    mà không có khai báo field cho từng template — thứ thuộc `src/tools/` của vai D. Vì vậy chỉ nêu cho người duyệt.
    """
    notes = []
    for q in policy["questions"]:
        slot = q["slot"]
        if slot not in EXTRACTOR_TEMPLATES:
            continue
        if all(status in (q.get("value_map") or {}) for status in TOOL_STATUSES):
            continue  # không nhánh nào rơi về hàm trích
        expected = EXTRACTOR_TEMPLATES[slot]
        if (q["tool"], q["query_template"]) != expected:
            notes.append(f"{q['id']}: slot {slot} điền bằng hàm trích tất định; cặp đã dùng thật là "
                         f"{expected[0]}/{expected[1]}, còn {q['tool']}/{q['query_template']} thì CHƯA ai kiểm — "
                         f"xem hàm trích có đọc được record của template này không")
    return notes


def _params_resolvable(policy: Mapping[str, Any]) -> list[str]:
    """Tham số là placeholder đúng cú pháp, hoặc hằng số.

    Hợp đồng đã bắt placeholder sai dạng `$...` bằng regex riêng của nó, nhưng **không** bắt được một placeholder gõ
    theo cú pháp khác: `{{cluster.src_ip}}` không bắt đầu bằng `$` nên hợp đồng coi là hằng số hợp lệ, rồi lúc chạy
    `planner._fill_params` truyền nguyên văn chuỗi đó vào tool. Nhánh `$` ở đây chỉ là lớp đỡ thứ hai, cho trường hợp
    hợp đồng về sau nới regex.
    """
    errors = []
    for q in policy["questions"]:
        for name, value in q["params"].items():
            if not isinstance(value, str):
                continue
            if "{{" in value or "}}" in value:
                errors.append(f"{q['id']}.params.{name}: {value!r} dùng cú pháp `{{{{...}}}}`; placeholder phải là "
                              f"`$cluster....` hoặc `$alert....` (ví dụ $cluster.key.src_ip)")
            elif value in UNUSABLE_PLACEHOLDERS:
                # Hợp đồng cho phép, nhưng `resolve_placeholder` không điền được (ví dụ trường mảng), nên câu hỏi
                # vĩnh viễn không chạy được. Không gợi ý là chưa đủ: phải từ chối khi LLM vẫn trả về nó.
                errors.append(f"{q['id']}.params.{name}: {value!r} không điền được lúc chạy (giá trị không phải số / "
                              f"chuỗi), nên câu hỏi sẽ không bao giờ gọi tool; chọn một trong {', '.join(PLACEHOLDERS)}")
            elif value.startswith("$") and not _placeholder_re().fullmatch(value):
                errors.append(f"{q['id']}.params.{name}: {value!r} không phải placeholder hợp lệ; "
                              f"chọn một trong {', '.join(PLACEHOLDERS)}")
    return errors


def _as_list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list) else [value]


def _check(policy: Mapping[str, Any]) -> list[str]:
    """Hai lớp kiểm của bản chạy, cộng năm thứ chúng không kiểm nhưng runtime thì có.

    Ba lớp theo thứ tự, mỗi lớp chỉ chạy khi lớp trước sạch, vì lớp sau **giả định** tham chiếu chéo đã đúng: slot của
    câu hỏi và slot trong `when` phải có trong `fact_slots`, nếu không `_rows_reachable` tra `fact_slots[...]` và nổ
    KeyError thay vì báo lỗi tử tế (Codex review vòng 4).
    """
    errors = validate(policy, "family_policy")
    if errors:
        return errors
    errors = check_policy(dict(policy))
    if errors:
        return errors
    errors = (_slot_ownership(policy) + _extractable(policy) + _rows_reachable(policy)
              + _params_resolvable(policy))
    for q in policy["questions"]:
        try:
            expected = set(spec(q["tool"], q["query_template"]).params)
        except ToolContractError as exc:
            errors.append(f"{q['id']}: {exc}")
            continue
        if set(q["params"]) != expected:
            errors.append(f"{q['id']}: tham số {sorted(q['params'])} khác đặc tả {sorted(expected)}")
    return errors


# --- 3. Ca test nháp, do code sinh ---------------------------------------------------------------------------------


def _target_row(policy: Mapping[str, Any], rule_id: str, verdicts: Sequence[str]) -> dict[str, Any] | None:
    """Dòng đầu tiên cho verdict muốn nhắm mà rule này **thật sự tới được**.

    Ngoài `when.rule_id`, còn phải bỏ qua dòng mà một slot điều kiện của nó không áp cho rule: slot đó luôn
    UNRESOLVED ở rule này nên dòng không bao giờ khớp, và lấy nó làm đích sẽ sinh ca test khẳng định một giá trị
    runtime không thể sinh ra.
    """
    applicable = set(applicable_slots(policy, rule_id))
    for row in policy["entailment"]:
        if row.get("verdict") not in verdicts:
            continue
        if rule_id not in _row_scope(row, policy["selectors"]["rule_ids"]):
            continue
        if {k for k in row["when"] if k != "rule_id"} <= applicable:
            return row
    return None


def draft_cases(policy: Mapping[str, Any], facts: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Một ca cho mỗi (rule, nhãn dev có thật): slot suy từ dòng entailment tương ứng, verdict lấy từ `evaluate`."""
    cases: list[dict[str, Any]] = []
    plan: tuple[tuple[str, tuple[str, ...], str], ...] = (
        ("MALICIOUS", ("TP",), "tp"),
        ("BENIGN", CLOSING_VERDICTS, "benign"),
    )
    for rule_id in policy["selectors"]["rule_ids"]:
        examples = facts.get(rule_id, {}).get("examples", {})
        for label, verdicts, suffix in plan:
            if label not in examples:
                continue
            slots = dict.fromkeys(applicable_slots(policy, rule_id), UNRESOLVED)
            row = _target_row(policy, rule_id, verdicts)
            intended = "TP" if label == "MALICIOUS" else "đóng (BTP/FP)"
            notes: list[str] = []
            if row is None:
                notes.append(f"bảng không có dòng {'/'.join(verdicts)} nào rule này tới được, nên ca rơi xuống "
                             f"otherwise")
            else:
                for key, cond in row["when"].items():
                    if key != "rule_id":  # `_target_row` đã loại dòng có slot không áp cho rule
                        slots[key] = cond[0] if isinstance(cond, list) else cond
            decision = evaluate(policy, rule_id, slots)
            if row is not None and decision.label != row["verdict"]:
                notes.append(f"CẢNH BÁO: nhắm {intended} nhưng dòng khớp đầu tiên cho {decision.label} "
                             f"(dòng {decision.matched_row}), xem lại thứ tự bảng")
            cases.append({
                "name": f"draft_{rule_id}_{suffix}",
                "description": f"NHÁP, giá trị slot là GIẢ ĐỊNH chưa chạy tool: cụm {label} của dev ở rule {rule_id}, "
                               f"nhắm {intended}." + "".join(f" {n}." for n in notes),
                "rule_id": rule_id,
                "fact_slots": slots,
                "expect": {
                    "label": decision.label,
                    "priority": decision.priority,
                    "matched_row": decision.matched_row,
                    "close_suggestion": decision.close_suggestion_allowed,
                },
                "source": "draft",
                "dev_clusters": list(examples[label]),
            })
    return cases


def missing_cases(policy: Mapping[str, Any], facts: Mapping[str, Any], cases: Iterable[Mapping[str, Any]]) -> list[str]:
    """Rule mà dev CÓ cụm của một nhãn nhưng nháp không sinh được ca cho nhãn đó (chuẩn đầu ra 2b.5)."""
    have = {(c["rule_id"], c["name"].rsplit("_", 1)[1]) for c in cases}
    gaps = []
    for rule_id in policy["selectors"]["rule_ids"]:
        examples = facts.get(rule_id, {}).get("examples", {})
        for label, suffix in (("MALICIOUS", "tp"), ("BENIGN", "benign")):
            if label in examples and (rule_id, suffix) not in have:
                gaps.append(f"rule {rule_id}: dev có cụm {label} nhưng nháp không có ca")
    return gaps


# --- 4. Soạn nháp ------------------------------------------------------------------------------------------------


def _validate_shape(raw: Any) -> list[str]:
    errors = sorted(Draft202012Validator(DRAFT_SCHEMA).iter_errors(raw), key=lambda e: list(e.absolute_path))
    return [f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}" for e in errors]


def draft_policy(
    family: str, rules: Sequence[str], llm: Any, facts: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Gọi LLM một lượt, ép bất biến, kiểm, sinh ca test. Raise `DraftError` nếu nháp không qua kiểm."""
    facts = facts if facts is not None else collect_facts(rules)
    user = (
        load_prompt(USER_PROMPT)
        .replace("{{family}}", family)
        .replace("{{rules}}", ", ".join(rules))
        .replace("{{facts}}", render_facts(facts))
        .replace("{{templates}}", render_templates())
        .replace("{{placeholders}}", "\n".join(f"- `{p}`" for p in PLACEHOLDERS))
    )
    reply = llm(load_prompt(SYSTEM_PROMPT), user, PROVIDER_SCHEMA)
    text = getattr(reply, "text", reply)
    if not text:
        raise DraftError("LLM không trả nội dung")
    try:
        raw = json.loads(text)
    except ValueError as exc:
        raise DraftError(f"LLM trả JSON không hợp lệ: {exc}") from exc
    if isinstance(raw, Mapping):
        # LLM từ chối soạn — hoàn toàn hoặc một phần. Thường là kết luận ĐÚNG về dữ liệu, nên nói thẳng lý do thay vì
        # đổ ra một đống lỗi schema "should be non-empty" khiến người đọc tưởng LLM trả sai định dạng.
        why = f" LLM giải thích: {_flat(raw['description'])}" if raw.get("description") else ""
        if not any(raw.get(k) for k in ("questions", "slots", "entailment")):
            raise DraftError(
                "LLM trả nháp RỖNG (không câu hỏi, không slot, không dòng entailment). Thường nghĩa là dữ kiện dev "
                "không đủ để dựng family này — xem phần 'Dữ kiện trên tập dev': trường nào cũng trống, hoặc không có "
                "cả cụm tấn công lẫn cụm lành tính để phân biệt. Sửa dữ liệu hoặc chọn nhóm rule khác." + why
            )
        if not raw.get("entailment"):
            raise DraftError(
                "LLM soạn được câu hỏi nhưng KHÔNG viết nổi dòng entailment nào, tức không tổ hợp slot nào đủ để kết "
                "luận. Family như vậy không thêm gì so với hiện trạng: mọi cụm vẫn ra NEEDS_EVIDENCE, chỉ tốn thêm "
                "lời gọi tool. Nhóm rule này cần thêm trường dữ liệu hoặc query template trước khi soạn lại." + why
            )
    shape = _validate_shape(raw)
    if shape:
        raise DraftError("LLM trả sai hình dạng:\n  " + "\n  ".join(shape))

    out = _harden(raw, family, rules, closable_rules(facts))
    errors = _check(out["policy"])
    if errors:
        raise DraftError("nháp không qua kiểm policy:\n  " + "\n  ".join(errors))
    out["facts"] = facts
    out["cases"] = draft_cases(out["policy"], facts)
    return out


def _verify_written(path: Path, policy: Mapping[str, Any]) -> None:
    """Nạp lại file nháp bằng chính loader của bản chạy (bỏ kiểm approved_by) và so với policy đã kiểm."""
    from src.agents.triage.policy import PolicyError, load_policy

    try:
        written = load_policy(path, require_approval=False)
    except (PolicyError, yaml.YAMLError, ValueError) as exc:
        # yaml.YAMLError / ValueError: nội dung ngoài code (ký tự lạ trong chú thích) làm chính bộ đọc YAML raise,
        # trước cả khi load_policy kịp kiểm schema.
        path.unlink(missing_ok=True)
        raise DraftError(f"file nháp ghi ra không nạp lại được, đã xoá: {exc}") from exc
    if written != dict(policy):
        path.unlink(missing_ok=True)
        raise DraftError("file nháp ghi ra khác policy đã kiểm, đã xoá; xem lại phần chú thích đầu file")


def _flat(text: Any) -> str:
    """Một dòng, không ký tự điều khiển: dùng cho mọi chuỗi ngoài code đi vào phần chú thích đầu file.

    Gộp khoảng trắng để chú thích đọc được, và bỏ ký tự điều khiển (NUL trong một `rationale` làm PyYAML raise
    `ReaderError` kể cả khi nó nằm trong chú thích, tức file nháp không đọc lại được).
    """
    return " ".join("".join(ch for ch in str(text) if ch.isprintable() or ch.isspace()).split())


def _commented(lines: Iterable[str]) -> str:
    """Đặt dấu `#` lên MỌI dòng vật lý.

    Chuỗi do LLM viết (ví dụ `rationale`) đi vào phần chú thích đầu file. Nếu chỉ comment dòng đầu thì phần sau một
    ký tự xuống dòng rơi xuống cột 0 và trở thành YAML thật, nên file ghi ra khác dict đã validate. Hàm này cắt theo
    dòng vật lý sau khi đã ghép chuỗi, nên không có chuỗi nào thoát ra được; `_flat` lo phần dễ đọc.
    """
    out: list[str] = []
    for raw in lines:
        for line in raw.splitlines() or [""]:
            out.append(f"# {line}".rstrip())
    return "\n".join(out)


def _header(out: Mapping[str, Any]) -> list[str]:
    """Nội dung chú thích đầu file, CHƯA có dấu `#` — `_commented` thêm cho từng dòng vật lý."""
    family = out["policy"]["family"]
    lines = [
        "NHÁP do LLM soạn (prompts/triage/policy_draft.md), CHƯA AI DUYỆT.",
        "File trong policies/drafts/ không bao giờ được nạp: load_policies chỉ đọc gốc policies/, và policy đang",
        "chạy phải có approved_by cho từng câu (2b.2).",
        "",
        "Người vai A, khi duyệt: đọc phần 'vì sao' dưới đây -> sửa -> chuyển file ra policies/<family>.yaml, chuyển",
        f"policies/drafts/tests/{family}/ ra tests/{family}/, rồi điền approved_by và approved_for_rules (R25).",
        "",
        "Giả thuyết và lý do của từng câu (LLM tự viết, PHẢI kiểm lại trên dữ liệu dev):",
    ]
    for qid, (hypothesis, why) in out["hypotheses"].items():
        lines.append(f"  - {_flat(qid)} [{_flat(hypothesis)}]: {_flat(why)}")
    lines += ["",
              "Code đã ép: provenance=llm_draft, approved_by=null, dòng cuối otherwise: NEEDS_EVIDENCE,",
              "priority=HIGH cho dòng TP nào LLM bỏ trống (xem lại), bỏ priority ở dòng FP/BTP."]
    if out["dropped_rows"]:
        lines += ["", "Code ĐÃ BỎ các dòng đóng sau: rule không có cụm BENIGN nào trên dev nên không có căn cứ đóng:"]
        # `_flat` cả dòng JSON: `note` của dòng bị bỏ là chuỗi LLM viết, và một ký tự lạ trong đó làm PyYAML từ chối
        # file (hoặc làm `write_text` lỗi encode trước khi `_verify_written` kịp dọn).
        lines += [f"  - {_flat(json.dumps(row, ensure_ascii=False))} (rule thiếu căn cứ: {', '.join(bad)})"
                  for row, bad in out["dropped_rows"]]
    pairings = _unproven_extractor_pairings(out["policy"])
    if pairings:
        lines += ["", "Cần kiểm tay (code không chứng minh được, nên không chặn):"]
        lines += [f"  - {_flat(note)}" for note in pairings]
    no_attack = [r for r in out["policy"]["selectors"]["rule_ids"]
                 if "MALICIOUS" not in out["facts"].get(r, {}).get("examples", {})]
    if no_attack:
        lines += ["", f"Dev KHÔNG có cụm MALICIOUS nào ở rule {', '.join(no_attack)}, nên không có ca test chiều tấn",
                  "công cho chúng: dòng TP của bảng chưa được kiểm trên dữ liệu thật ở các rule này."]
    lines += ["", "Số liệu dev đã dùng:"]
    lines += [f"  {line}" for line in render_facts(out["facts"]).splitlines()]
    return lines


def write_draft(out: Mapping[str, Any], directory: Path | None = None) -> tuple[Path, list[Path]]:
    """Ghi YAML nháp + ca test nháp, rồi ĐỌC LẠI file để chắc nó đúng bằng policy đã kiểm.

    Trả (đường dẫn policy, danh sách ca đã ghi). Nếu file đọc lại khác, xoá file và raise: thà không có nháp còn hơn
    có một nháp mà nội dung trên đĩa khác nội dung đã validate.
    """
    directory = directory or DRAFTS_DIR
    family = out["policy"]["family"]
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{family}.yaml"
    body = yaml.safe_dump(out["policy"], allow_unicode=True, sort_keys=False, width=120)
    path.write_text(_commented(_header(out)) + "\n" + body, encoding="utf-8", newline="\n")
    _verify_written(path, out["policy"])

    cases_dir = directory / "tests" / family
    cases_dir.mkdir(parents=True, exist_ok=True)
    # Dọn ca của lần soạn trước: soạn lại với ít rule hơn (hoặc dev đổi nhãn) mà để lại file cũ thì thư mục lẫn ca của
    # hai thế hệ policy, và lúc duyệt sẽ mang theo cả kỳ vọng đã lỗi.
    keep = {f"{case['name']}.json" for case in out["cases"]}
    for stale in sorted(cases_dir.glob("draft_*.json")):
        if stale.name not in keep:
            stale.unlink()
    written: list[Path] = []
    for case in out["cases"]:
        case_path = cases_dir / f"{case['name']}.json"
        case_path.write_text(json.dumps(case, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        written.append(case_path)
    return path, written


def _shown(path: Path) -> str:
    """Đường dẫn tương đối với repo khi nằm trong repo, còn lại in nguyên (ví dụ khi test đổi DRAFTS_DIR)."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def main(argv: Sequence[str] | None = None, llm: Any = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--family", required=True, help="tên family, dùng làm tên file nháp")
    ap.add_argument("--rules", required=True, help="danh sách rule id, phân cách bằng dấu phẩy")
    ap.add_argument("--dry-run", action="store_true", help="in nháp ra stdout, không ghi file")
    ap.add_argument("--provider", choices=("anthropic", "openai", "local"),
                    help="nhà cung cấp LLM; mặc định lấy theo cấu hình triage_provider")
    args = ap.parse_args(argv)
    rules = [r.strip() for r in args.rules.split(",") if r.strip()]
    if not rules:
        ap.error("--rules trống")
    if llm is None:  # pragma: no cover - cần khoá API thật
        from src.agents.triage.llm_clients import make_json_llm

        llm = make_json_llm(args.provider)
    try:
        out = draft_policy(args.family, rules, llm)
    except DraftError as exc:
        print(f"không soạn được nháp: {exc}", file=sys.stderr)
        return 1

    for gap in missing_cases(out["policy"], out["facts"], out["cases"]):
        print(f"thiếu ca test: {gap}", file=sys.stderr)
    if args.dry_run:
        print(_commented(_header(out)))
        print(yaml.safe_dump(out["policy"], allow_unicode=True, sort_keys=False, width=120))
        for case in out["cases"]:
            print(f"--- ca {case['name']}: {json.dumps(case['expect'], ensure_ascii=False)}")
        return 0
    path, cases = write_draft(out)
    print(f"đã ghi {_shown(path)} và {len(cases)} ca nháp ở "
          f"{_shown(path.parent / 'tests' / out['policy']['family'])}")
    print("nháp CHƯA được duyệt nên không được nạp; xem chú thích đầu file để biết việc cần làm khi duyệt")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
