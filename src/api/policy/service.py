"""Policy đang chạy = file `policies/*.yaml` hoặc bản Lead đã duyệt trong `policy_versions` (6.8).

- Bản DB `approved` chỉ chạy khi version lớn hơn file, qua cùng các kiểm tra lúc nạp file (schema, `check_policy`,
  `approved_by`) VÀ chỉ khác file hiện tại ở các dòng entailment bị siết. File bằng hoặc mới hơn thì file thắng (`stale`);
  bản DB hỏng hay không còn khớp file thì dùng file và ghi log (`broken`), không sập.
- `sync_policies` chạy trước mọi endpoint đọc policy / triage, nên tiến trình khác và lần khởi động sau cũng theo bản DB.
- Duyệt luôn sinh lại gợi ý từ feedback dưới khoá của family, không tin nội dung client gửi.

Eval (src/evaluation) đọc file, không qua đây: số đo luôn của policy trong repo. Không import FastAPI.
"""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

import yaml

from src.agents.triage.contracts import check_policy, validate
from src.agents.triage.policy import _unapproved, policy_rules
from src.agents.triage.policy_suggest import SuggestionError, apply_suggestion, suggest
from src.api.auth.rbac import Actor
from src.api.policy.repository import PolicyConflictError, PolicyRepository
from src.api.triage.service import TriageService

logger = logging.getLogger("alertsense.policy")

Policies = dict[str, Mapping[str, Any]]


class PolicyNotFoundError(LookupError):
    """Family không có policy đang chạy. API trả 404."""


def _load_row(row: Mapping[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """(policy, None) nếu dòng `policy_versions` chạy được, (None, lý do) nếu hỏng. Không bao giờ ném lỗi."""
    try:
        policy = yaml.safe_load(row["content_yaml"])
        errors = validate(policy, "family_policy") or check_policy(policy) or _unapproved(policy)
        if not errors and (policy["family"], policy["version"]) != (row["family"], row["version"]):
            errors = [f"nội dung là {policy['family']}@{policy['version']}, không khớp dòng policy_versions"]
    except Exception as exc:  # noqa: BLE001  (nội dung DB hỏng kiểu gì cũng không được làm sập API)
        errors = [f"không đọc được: {type(exc).__name__}"]
    return (None, "; ".join(errors[:3])) if errors else (policy, None)


def _row_tightened(old: Mapping[str, Any], new: Mapping[str, Any]) -> bool:
    if old == new:
        return True
    if "otherwise" in old or {k for k in {*old, *new} if old.get(k) != new.get(k)} - {"verdict", "close_suggestion"}:
        return False
    # Đúng hai thay đổi apply_suggestion sinh được: thôi gợi ý đóng, hoặc hạ verdict xuống NEEDS_EVIDENCE.
    return not new.get("close_suggestion") and new.get("verdict") in (old.get("verdict"), "NEEDS_EVIDENCE")


def _only_tightens(file: Mapping[str, Any], db: Mapping[str, Any]) -> bool:
    """Bản DB = file hiện tại, chỉ khác version và các dòng entailment bị siết."""
    ignore = ("version", "entailment")
    rows, db_rows = file["entailment"], db["entailment"]
    return (
        {k: v for k, v in file.items() if k not in ignore} == {k: v for k, v in db.items() if k not in ignore}
        and len(rows) == len(db_rows)
        and all(_row_tightened(a, b) for a, b in zip(rows, db_rows, strict=True))
    )


def resolve(
    file_policies: Mapping[str, Mapping[str, Any]], approved: Iterable[Mapping[str, Any]]
) -> tuple[Policies, dict[str, dict[str, Any]]]:
    """(policy đang chạy theo family, trạng thái bản DB theo family: active | stale | broken)."""
    policies: Policies = dict(file_policies)
    states: dict[str, dict[str, Any]] = {}
    for row in approved:
        family = row["family"]
        if family not in file_policies:
            continue  # family đã gỡ khỏi repo: bản DB không tự dựng lại
        state: dict[str, Any] = {"status": "stale", "version": row["version"], "error": None}
        states[family] = state
        if row["version"] <= file_policies[family]["version"]:
            continue
        policy, error = _load_row(row)
        if policy is not None:
            # Chỉ so version là không đủ: dòng ghi thẳng vào DB có thể nới policy, và file vừa được vá (version vẫn thấp hơn
            # bản DB) sẽ bị bản dựng từ file cũ che mất.
            if not _only_tightens(file_policies[family], policy):
                error = "nội dung khác file hiện tại ngoài các dòng được siết (file đã sửa sau lần duyệt, hoặc bản DB nới policy)"
        if error is None and policy is not None:
            policies[family] = policy
            state["status"] = "active"
        else:
            state.update(status="broken", error=error)
    return policies, states


def sync_policies(service: TriageService, repo: PolicyRepository) -> None:
    """Đưa bản DB đã duyệt vào `service.env`. Rẻ khi không đổi: chỉ đọc lại YAML khi (family, version, sha256) khác.

    Đọc DB nằm TRONG `env_lock`: request đọc trước lúc duyệt không thể ghi đè kết quả của request đọc sau. Khoá này
    không phải khoá triage (giữ 20–30 giây khi dùng LLM). Env được thay bằng bản mới, không sửa tại chỗ, nên lần triage
    đang chạy giữ nguyên bản của nó."""
    with service.env_lock:
        rows = repo.approved()
        signature = tuple(sorted((r["family"], r["version"], r["sha256"]) for r in rows))
        if signature == service.policy_signature:
            return
        policies, states = resolve(service.file_policies, rows)
        for family, state in states.items():
            if state["status"] == "broken":
                logger.error("policy_versions %s@%s hỏng, dùng file: %s", family, state["version"], state["error"])
        service.env = dataclasses.replace(service.env, policies=policies)
        service.policy_signature = signature


def policy_at(service: TriageService, repo: PolicyRepository, family: str, version: int | None) -> Mapping[str, Any] | None:
    """Policy của family đúng `version` (Investigation Summary dựng theo phiên bản verdict đã dùng): bản đang chạy, file,
    rồi tới lịch sử `policy_versions` (kể cả bản đã retired). Không còn bản nào thì None."""
    for policy in (service.env.policies.get(family), service.file_policies.get(family)):
        if policy is not None and policy.get("version") == version:
            return policy
    for row in repo.history():
        if (row["family"], row["version"]) == (family, version):
            policy, error = _load_row(row)
            if error:
                logger.error("policy_versions %s@%s hỏng, không dùng cho summary: %s", family, version, error)
            return policy
    return None


def _usable_feedback(
    feedback: Sequence[Mapping[str, Any]], policy: Mapping[str, Any], source: str, history: Sequence[Mapping[str, Any]]
) -> tuple[list[Mapping[str, Any]], int]:
    """(feedback tính được, số dòng bỏ). File nâng lên đúng số version mà một bản DB từng dùng thì feedback mang số đó
    có thể là của bản DB: chỉ tính các dòng entailment giống hệt nhau ở hai bản."""
    old = next((r for r in history if r["version"] == policy["version"] and r["approved_at"]), None)
    if source == "db" or old is None:
        return list(feedback), 0
    ran, _ = _load_row(old)
    if ran is None:
        return list(feedback), 0  # bản hỏng chưa từng chạy
    rows, old_rows = policy["entailment"], ran["entailment"]
    same = {i for i, (a, b) in enumerate(zip(rows, old_rows, strict=False), start=1) if a == b}
    usable = [fb for fb in feedback if fb["policy_version"] != policy["version"] or fb["matched_row"] in same]
    return usable, len(feedback) - len(usable)


def _of(family: str, rows: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return [r for r in rows if r["family"] == family]


def review(service: TriageService, repo: PolicyRepository) -> list[dict[str, Any]]:
    """Mỗi family: bản đang chạy, gợi ý siết, lịch sử và ô câu × rule (màn duyệt của Lead)."""
    history, feedback = repo.history(), repo.feedback()
    policies, states = resolve(service.file_policies, [r for r in history if r["status"] == "approved"])
    out = []
    for family, policy in policies.items():
        state = states.get(family) or {"status": None, "version": None, "error": None}
        source = "db" if state["status"] == "active" else "file"
        mine = _of(family, history)
        usable, ignored = _usable_feedback(_of(family, feedback), policy, source, mine)
        suggestions = []
        for s in suggest(usable, policy):
            row = s["target"]["row"]
            before = policy["entailment"][row - 1]
            suggestions.append({**{k: s[k] for k in ("suggestion_id", "policy_version", "kind", "override_count", "decisions",
                                                     "evidence_feedback_ids")},
                                "row": row, "before": before, "after": {**before, **s["proposed"]}})  # fmt: skip
        out.append({
            "family": family,
            "description": policy.get("description") or "",
            "version": policy["version"],
            "source": source,
            "file_version": service.file_policies[family]["version"],
            "db_version": state["version"],
            "db_status": state["status"],
            "db_error": state["error"],
            "suggestions": suggestions,
            "ignored_feedback": ignored,
            "questions": [{
                "question_id": q["id"], "text": q["text"],
                "rules": sorted(q.get("applies_to_rule_ids") or policy_rules(policy)),
                "approved_for_rules": q.get("approved_for_rules"), "approved_by": q.get("approved_by"),
            } for q in policy["questions"]],
            "history": mine,
        })  # fmt: skip
    return out


def approve(
    service: TriageService, repo: PolicyRepository, family: str, suggestion_id: str, policy_version: int, actor: Actor
) -> dict[str, Any]:
    """Áp một gợi ý thành phiên bản mới. Mọi kiểm tra chạy sau khi có khoá của family, trên dữ liệu đọc lại."""
    if family not in service.file_policies:
        raise PolicyNotFoundError(family)
    with repo.locked(family, actor):
        history, feedback = _of(family, repo.history()), _of(family, repo.feedback())
        approved = repo.approved()
        policies, states = resolve(service.file_policies, approved)
        policy = policies[family]
        if policy["version"] != policy_version:
            raise PolicyConflictError(f"Policy đang chạy là v{policy['version']}, bạn đang xem v{policy_version}: tải lại")
        source = "db" if states.get(family, {}).get("status") == "active" else "file"
        usable, _ = _usable_feedback(feedback, policy, source, history)
        suggestion = next((s for s in suggest(usable, policy) if s["suggestion_id"] == suggestion_id), None)
        if suggestion is None:
            raise PolicyConflictError("Gợi ý không còn (feedback hoặc policy đã đổi): tải lại")
        try:
            new = apply_suggestion(policy, suggestion)
        except SuggestionError as exc:
            raise PolicyConflictError(f"Gợi ý không áp được: {exc}") from exc
        # Bình thường là +1. Số đã dùng ở DB (khoá chính; ví dụ bản hỏng) hoặc đã có feedback (file từng ở version cao rồi
        # lùi) thì bỏ qua, để một số version không bao giờ chỉ hai nội dung khác nhau.
        seen = [r["version"] for r in history] + [fb["policy_version"] for fb in feedback if fb["policy_version"]]
        new["version"] = max([policy["version"], *seen]) + 1
        content = yaml.safe_dump(new, allow_unicode=True, sort_keys=False, width=120)
        row = {"family": family, "version": new["version"], "content_yaml": content}
        _, after = resolve(service.file_policies, [*(r for r in approved if r["family"] != family), row])
        if after[family]["status"] != "active":
            raise PolicyConflictError(f"Phiên bản mới không chạy được: {after[family]['error']}")
        repo.replace_approved(family, new["version"], content, actor)
    logger.info("duyệt %s: %s v%s -> v%s", suggestion_id, family, policy["version"], new["version"])
    sync_policies(service, repo)  # sau khi commit: triage tiếp theo dùng ngay bản mới
    return {"family": family, "version": new["version"], "previous_version": policy["version"],
            "suggestion_id": suggestion_id}  # fmt: skip
