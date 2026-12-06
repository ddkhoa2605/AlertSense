"""Fact Extractor bằng LLM (MVP 6.8): LLM chọn giá trị slot từ ledger, thay cho các hàm trong `facts.EXTRACTORS`.

LLM chỉ làm một việc hẹp: chọn một giá trị trong `values` của slot và nêu id bằng chứng làm căn cứ. Mọi thứ quanh nó
vẫn là code, nên LLM không thể tự quyết verdict hay tự chế bằng chứng:

- Admissibility giữ nguyên và chạy TRƯỚC LLM: câu hỏi không chạy được, tool ERROR / TIMEOUT, cửa sổ không có log, và
  trạng thái NONE (vắng mặt) không bao giờ đến tay LLM. LLM chỉ thấy slot có bằng chứng FOUND.
- Đầu vào: trường untrusted bọc `<untrusted>` (chặn thẻ đóng giả, cắt độ dài), gộp theo giá trị khác nhau; quá
  `MAX_DISTINCT` giá trị khác nhau thì UNRESOLVED, không đưa mẫu cắt cụt cho LLM đoán.
- Đầu ra ép bằng JSON Schema (`value` là enum, `evidence_ids` là enum các id có thật) rồi code kiểm lại: giá trị ngoài
  `values`, id lạ, id trùng, giá trị khác UNRESOLVED mà không có id, JSON hỏng → slot UNRESOLVED (an toàn: thành
  NEEDS_EVIDENCE, không bao giờ thành BTP vì lỗi LLM).
- Giá trị "vắng mặt" (`absence_values`) bị chặn khi bằng chứng là FOUND: vắng mặt chỉ do tool NONE + cửa sổ có log (D2).
- Chế độ `llm-checked`: so với bộ trích tất định; lệch (kể cả khi bộ tất định không kết luận được) thì UNRESOLVED.
  Chế độ `llm`: tin LLM sau các kiểm tra trên. Cả hai ghi lệch vào `stats.disagreements` để eval đo.

Lỗi: lỗi tạm thời (429, 5xx, mạng) thử lại `MAX_ATTEMPTS` lần rồi slot UNRESOLVED; lỗi cấu hình / xác thực (khoá sai, request
hỏng) và `ABORT_AFTER` lời gọi liên tiếp hỏng kiểu hệ thống (mạng, không ra JSON, max_tokens) thì raise `ExtractorError`,
không để mọi cụm lặng lẽ ra NEEDS_EVIDENCE. `refusal` không tăng cũng không đặt lại bộ đếm đó.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import anthropic
import openai

from src.agents.prompts import load_prompt
from src.agents.triage.entailment import UNRESOLVED
from src.agents.triage.facts import MAX_EVIDENCE_PER_SLOT, Entry, Extractor
from src.agents.triage.llm_clients import TRANSIENT_ERRORS, JsonLLM, LLMReply, make_json_llm, reply_cost
from src.agents.triage.planner import PlannedQuestion
from src.agents.triage.skills import render_skills, skill_hashes, skills_enabled

SYSTEM_PROMPT = "triage/fact_extractor.md"
USER_PROMPT = "triage/fact_extractor_user.md"
MODES = ("deterministic", "llm", "llm-checked")
MAX_ATTEMPTS = 2
ABORT_AFTER = 3  # ngần ấy lời gọi liên tiếp hỏng thì dừng
MAX_DISTINCT = 100  # tool trả tối đa 50 giá trị cho một câu hỏi (cùng tầm nhìn với bộ tất định); vượt thì không đưa
VALUE_MAX_CHARS = 500
MAX_LOGGED = 200  # tối đa số mục giữ trong stats.failures / disagreements

# Cách áp mô tả slot khi bằng chứng có nhiều giá trị. Cùng nội dung với hàm trong `facts.EXTRACTORS` (đổi cùng nhau);
# không sửa mô tả trong policy vì đó là phiên bản policy của A. Slot không có gợi ý thì chỉ dùng mô tả.
SLOT_HINTS: dict[str, str] = {
    "scanner_signature": "dấu vết là User-Agent có tên công cụ nguyên từ (wpscan, nmap) hoặc URL /nmaplowercheck…; "
    "có cả wpscan lẫn nmap thì WPSCAN.",
    "scan_breadth": "đếm số URL khác nhau trong danh sách: từ 4 trở lên là WIDE, ít hơn là NARROW.",
    "session_via": "một phiên có thể kèm tiến trình phụ (ví dụ sshd và systemd cùng xuất hiện). Có su hoặc sudo thì "
    "SU_SUDO; không có nhưng có sshd thì SSH; còn lại thì OTHER.",
    "actor_class": "account_type viết thường (ví dụ local_account); chọn giá trị tương ứng.",
    # 4.4a: privileged_command nằm trong facts.DETERMINISTIC_ONLY nên không bao giờ tới LLM; gợi ý chỉ để hai nơi mô tả cùng một luật.
    "privileged_command": "đọc /etc/shadow hoặc /etc/gshadow là CREDENTIAL_ACCESS; useradd / usermod / passwd... là ACCOUNT_CHANGE; "
    "curl / wget / nc là DOWNLOAD_EXEC; sh / bash / python là ROOT_SHELL; đúng chữ list là LIST; còn lại OTHER (theo thứ tự đó).",
    "host_changes_after": "có nhóm adduser hoặc account_changed thì ACCOUNT_CHANGED; chỉ có syscheck / config_changed thì SYSTEM_CHANGED.",
    # 4.4c: hai slot đọc url, thuộc facts.DETERMINISTIC_ONLY.
    "probe_paths": "có URL là đường dò tìm quen thuộc (/HNAP1, /sdk, /.git, /cgi-bin/, /phpmyadmin, ../...) thì PROBING; không thì NO_PROBE.",
    "request_explained": "mọi URL là request ảnh thu nhỏ Nextcloud (/remote.php/dav/files/<user>/<tệp>?...preview=1) thì APP_BEHAVIOR; còn lại UNEXPLAINED.",
    # 4.4d: thuộc facts.DETERMINISTIC_ONLY.
    "blockers_summary": "(tất định, không qua LLM) OTHER_PRESENT nếu có loại alert chặn không thuộc nhóm nền đã duyệt hoặc không rõ loại; BACKGROUND_ONLY nếu mọi loại đều thuộc nhóm nền.",
    "observed_blockers": "(tất định, không qua LLM) OTHER_PRESENT nếu có loại alert chặn trong phần đã thu thập không thuộc nhóm nền đã duyệt; BACKGROUND_ONLY nếu mọi loại đều là nền.",
    # R42: ba slot của suricata_mixed thuộc facts.DETERMINISTIC_ONLY (không qua LLM).
    "cluster_composition": "(tất định) lớp nặng nhất của các chữ ký trong cụm: OTHER > HAS_SCAN > HAS_PROTOCOL_ANOMALY > HAS_GA > BACKGROUND_CANDIDATE.",
    "dns_in_cluster_explained": "(tất định) còn alert DNS của cụm chưa được giải thích thì NOT_ALL_APPROVED; chỉ còn alert đã giải thích thì ALL_APPROVED.",
    "apt_in_cluster_explained": "(tất định) còn alert APT của cụm chưa được xác nhận mirror thì NOT_ALL_APPROVED; chỉ còn alert đã xác nhận thì ALL_APPROVED.",
    "cluster_signatures": "mọi chữ ký đúng bằng SURICATA TLS invalid handshake message hoặc SURICATA TLS invalid record/traffic thì TLS_INVALID_ONLY; còn lại OTHER.",
}

_UNTRUSTED_TAG = re.compile(r"(?i)</?\s*untrusted")


class ExtractorError(RuntimeError):
    """LLM của Fact Extractor hỏng theo cách không nên bỏ qua (xác thực, cấu hình, hoặc hỏng liên tiếp)."""


class NotJSONError(ValueError):
    """LLM trả text rỗng hoặc không parse được JSON: dấu hiệu hỏng cả hệ, khác với JSON hợp lệ sai khoá / sai nghĩa."""


def untrusted_block(name: str, value: str) -> str:
    """Bọc một giá trị untrusted; chặn chuỗi đóng thẻ giả trong log và cắt độ dài."""
    text = _UNTRUSTED_TAG.sub(lambda m: m.group(0).replace("<", "&lt;"), value)
    note = ""
    if len(text) > VALUE_MAX_CHARS:
        note = f' truncated="{len(text) - VALUE_MAX_CHARS} ký tự bị cắt"'
        text = text[:VALUE_MAX_CHARS]
    return f'<untrusted field="{name}"{note}>{text}</untrusted>'


def output_schema(values: Sequence[str], evidence_ids: Sequence[str]) -> dict[str, Any]:
    """Schema đầu ra cho một lời gọi: giá trị và id đều là enum, nên LLM không có đường nào ra ngoài tập cho phép."""
    return {
        "type": "object",
        "properties": {
            "value": {"type": "string", "enum": [*values, UNRESOLVED]},
            "evidence_ids": {"type": "array", "items": {"type": "string", "enum": list(evidence_ids)}},
        },
        "required": ["value", "evidence_ids"],
        "additionalProperties": False,
    }


@dataclass(frozen=True)
class Group:
    """Các entry FOUND cùng (field, value) gộp một dòng; `evidence_id` là của entry đầu tiên."""

    evidence_id: str
    field: str
    value: Any
    untrusted: bool
    seen: int
    entry: Entry


def group_entries(entries: Sequence[Entry]) -> list[Group]:
    order: dict[tuple[str, str], list[Entry]] = {}
    for e in entries:
        field_name = (e.get("source") or {}).get("field", "")
        order.setdefault((field_name, json.dumps(e.get("value"), sort_keys=True, ensure_ascii=False)), []).append(e)
    return [
        Group(es[0]["evidence_id"], key[0], es[0].get("value"), bool(es[0].get("untrusted")), len(es), es[0])
        for key, es in order.items()
    ]


def _render_group(g: Group) -> str:
    if g.untrusted and isinstance(g.value, str):
        shown = untrusted_block(g.field, g.value)
    else:  # JSON mã hóa xuống dòng và dấu nháy, không cho một giá trị tách thành nhiều dòng giả
        shown = json.dumps(g.value, ensure_ascii=False)[:VALUE_MAX_CHARS]
    return f"- id: {g.evidence_id} | field: {g.field} | seen: {g.seen} | value: {shown}"


def render_user(q: PlannedQuestion, groups: Sequence[Group], slot_name: str, slot: Mapping[str, Any]) -> str:
    counts: dict[str, set[str]] = {}
    for g in groups:
        counts.setdefault(g.field, set()).add(json.dumps(g.value, sort_keys=True, ensure_ascii=False))
    return (
        load_prompt(USER_PROMPT)
        .replace("{{question}}", q.text)
        .replace("{{slot}}", slot_name)
        .replace("{{slot_description}}", str(slot.get("description", "")))
        .replace("{{allowed_values}}", ", ".join(slot["values"]))
        .replace("{{hint}}", SLOT_HINTS.get(slot_name, "không có; chỉ dùng mô tả slot"))
        .replace("{{distinct_counts}}", json.dumps({k: len(v) for k, v in counts.items()}, ensure_ascii=False))
        .replace("{{evidence}}", "\n".join(_render_group(g) for g in groups))
    )


@dataclass
class ExtractorStats:
    calls: int = 0
    failed_calls: int = 0
    llm_unresolved: int = 0  # LLM chủ động trả UNRESOLVED (câu trả lời hợp lệ, không phải lỗi)
    cost_usd: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: int = 0
    model: str | None = None
    llm_slots: list[str] = field(default_factory=list)  # slot (question_id) đã do LLM quyết, theo thứ tự
    failures: list[str] = field(default_factory=list)
    disagreements: list[dict[str, Any]] = field(default_factory=list)  # LLM khác bộ tất định (mọi chế độ), cắt ở MAX_LOGGED
    disagreement_count: int = 0  # đếm đủ, không cắt


@dataclass(frozen=True)
class Snapshot:
    calls: int
    cost_usd: float
    latency_ms: int
    slots: int


class LLMFactExtractor:
    """Gọi `fill_slots(..., llm_extractor=...)` để dùng. Một đối tượng dùng cho một tiến trình, không an toàn đa luồng
    (API đã giữ khoá một triage một lúc)."""

    def __init__(self, llm: JsonLLM, *, checked: bool = False, skills: bool | None = None) -> None:
        self.llm = llm
        self.checked = checked
        self.skills = skills_enabled(skills)  # M7b: chèn prompts/skills/* vào system prompt khi bật
        self.stats = ExtractorStats()
        self._consecutive_failures = 0

    # --- ghi nhận cho pipeline ---------------------------------------------------------------

    def snapshot(self) -> Snapshot:
        s = self.stats
        return Snapshot(s.calls, s.cost_usd, s.latency_ms, len(s.llm_slots))

    def since(self, before: Snapshot) -> tuple[int, float, int, list[str]]:
        """(số lời gọi, USD, ms, slot do LLM quyết) từ `before`."""
        s = self.stats
        return s.calls - before.calls, s.cost_usd - before.cost_usd, s.latency_ms - before.latency_ms, \
            list(s.llm_slots[before.slots:])

    def prompt_hashes(self) -> dict[str, str]:
        hashes = {
            name.rsplit("/", 1)[-1]: hashlib.sha256(load_prompt(name).encode("utf-8")).hexdigest()
            for name in (SYSTEM_PROMPT, USER_PROMPT)
        }
        return {**hashes, **skill_hashes("fact_extractor")} if self.skills else hashes

    def _system(self, slot_name: str) -> str:
        system = load_prompt(SYSTEM_PROMPT)
        extra = render_skills("fact_extractor", slot_name) if self.skills else ""
        return f"{system}\n\n{extra}" if extra else system

    # --- trích ---------------------------------------------------------------------------------

    def extract(
        self, q: PlannedQuestion, entries: Sequence[Entry], slot: Mapping[str, Any], deterministic: Extractor | None
    ) -> tuple[str, Sequence[Entry]] | None:
        """(giá trị, các entry làm căn cứ) hoặc None (UNRESOLVED). `entries` đã qua Admissibility và đều FOUND."""
        if self.checked and deterministic is None:
            raise ValueError(f"slot {q.slot!r} không có hàm trích tất định để đối chiếu (chế độ llm-checked)")
        groups = group_entries(entries)
        if not groups:
            return None
        if len(groups) > MAX_DISTINCT:
            self._fail(q, f"{len(groups)} giá trị khác nhau, quá {MAX_DISTINCT}: không đưa mẫu cắt cụt cho LLM")
            return None
        by_id = {g.evidence_id: g for g in groups}
        answer = self._ask(q, groups, slot)
        if answer is None:
            return None
        value, ids = answer
        self.stats.llm_slots.append(q.question_id)
        det = deterministic(entries) if deterministic is not None else None
        det_value = det[0] if det is not None else None
        if det_value != value:
            self.stats.disagreement_count += 1
            if len(self.stats.disagreements) < MAX_LOGGED:
                self.stats.disagreements.append(
                    {"question_id": q.question_id, "llm": value, "deterministic": det_value}
                )
            if self.checked:
                return None  # lệch bộ tất định: không tin ai, để người xem (NEEDS_EVIDENCE)
        return value, [by_id[i].entry for i in ids]

    def _ask(self, q: PlannedQuestion, groups: Sequence[Group], slot: Mapping[str, Any]) -> tuple[str, list[str]] | None:
        ids = [g.evidence_id for g in groups]
        system, user = self._system(q.slot), render_user(q, groups, q.slot, slot)
        schema = output_schema(slot["values"], ids)
        started = time.perf_counter()
        problems: list[str] = []
        systemic = False  # lỗi hạ tầng (mạng / 429 / 5xx), không phải JSON, max_tokens: dấu hiệu hỏng cả hệ, không riêng câu này
        valid_json = False  # có lần ra JSON hợp lệ (dù sai khoá / sai nghĩa): hệ vẫn khoẻ
        parsed: tuple[str, list[str]] | None = None
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                reply = self.llm(system, user, schema)
            except TRANSIENT_ERRORS as exc:
                problems.append(f"lần {attempt}: {type(exc).__name__}")
                systemic = True
                continue
            except (anthropic.APIError, openai.APIError) as exc:  # xác thực, request hỏng...: thử lại không giúp gì
                raise ExtractorError(f"{q.question_id}: LLM {self.llm.provider} lỗi {type(exc).__name__}: {exc}") from exc
            self._account(reply)
            if reply.stop_reason in ("refusal", "max_tokens"):
                problems.append(f"lần {attempt}: stop_reason={reply.stop_reason}")
                systemic = systemic or reply.stop_reason == "max_tokens"
                continue
            try:
                parsed = parse_answer(reply.text, slot, ids)
                break
            except NotJSONError as exc:
                problems.append(f"lần {attempt}: {exc}"[:300])
                systemic = True
            except ValueError as exc:
                problems.append(f"lần {attempt}: {exc}"[:300])
                valid_json = True
        self.stats.latency_ms += round((time.perf_counter() - started) * 1000)
        if parsed is None:
            # Bộ ngắt chỉ tính lỗi hệ thống (hạ tầng, không ra JSON, max_tokens). JSON hợp lệ nhưng sai nghĩa (thiếu bằng chứng, id lạ,
            # giá trị ngoài tập) đã an toàn vì slot thành UNRESOLVED; dừng cả lượt vì nó làm model nhỏ (local 7–9B) không chạy
            # hết được một tập (28/11). Mọi lỗi vẫn đếm ở stats.failed_calls / failures để báo cáo.
            # Toàn refusal (từ chối theo nội dung): không phải lỗi hệ nhưng cũng không chứng minh hệ khoẻ, giữ nguyên bộ đếm.
            if systemic:
                self._consecutive_failures += 1
            elif valid_json:
                self._consecutive_failures = 0
            self._fail(q, "; ".join(problems))
            if systemic and self._consecutive_failures >= ABORT_AFTER:
                raise ExtractorError(
                    f"{ABORT_AFTER} lời gọi LLM liên tiếp hỏng, dừng (mạng / API / prompt?): {'; '.join(problems)}"
                )
            return None
        self._consecutive_failures = 0
        value, ids_out = parsed
        absent = set(slot.get("absence_values") or ())
        if value in absent:  # vắng mặt chỉ do tool NONE + cửa sổ có log, không do LLM (D2)
            self._fail(q, f"LLM trả giá trị vắng mặt {value!r} trong khi bằng chứng là FOUND")
            return None
        if value == UNRESOLVED:
            self.stats.llm_unresolved += 1
            return None
        return value, ids_out

    def _account(self, reply: LLMReply) -> None:
        s = self.stats
        s.calls += 1
        s.cost_usd += reply_cost(reply, self.llm)
        s.input_tokens += reply.input_tokens + reply.cache_read_input_tokens + reply.cache_creation_input_tokens
        s.output_tokens += reply.output_tokens
        s.model = reply.model or self.llm.model

    def _fail(self, q: PlannedQuestion, why: str) -> None:
        self.stats.failed_calls += 1
        if len(self.stats.failures) < MAX_LOGGED:
            self.stats.failures.append(f"{q.question_id}: {why}")


def parse_answer(text: str | None, slot: Mapping[str, Any], valid_ids: Sequence[str]) -> tuple[str, list[str]]:
    """JSON của LLM → (value, evidence_ids). Không phải JSON: NotJSONError; JSON sai khoá / nghĩa: ValueError. Không sửa hộ."""
    if not text:
        raise NotJSONError("không có khối text")
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:  # ValueError: JSONDecodeError và số nguyên quá dài
        raise NotJSONError(f"JSON không hợp lệ: {exc}") from exc
    if not isinstance(data, dict) or set(data) != {"value", "evidence_ids"}:
        raise ValueError("JSON phải là object có đúng hai khóa value và evidence_ids")
    value, ids = data["value"], data["evidence_ids"]
    if not isinstance(value, str) or (value != UNRESOLVED and value not in slot["values"]):
        raise ValueError(f"value {value!r} ngoài tập cho phép {list(slot['values'])}")
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise ValueError("evidence_ids phải là danh sách chuỗi")
    if len(set(ids)) != len(ids):
        raise ValueError("evidence_ids có id trùng")
    unknown = [i for i in ids if i not in set(valid_ids)]
    if unknown:
        raise ValueError(f"evidence_ids có id không có trong bằng chứng: {unknown[:3]}")
    if value == UNRESOLVED:
        return UNRESOLVED, []
    if not ids:
        raise ValueError(f"value {value!r} không kèm bằng chứng")
    return value, ids[:MAX_EVIDENCE_PER_SLOT]


def build_fact_extractor(
    mode: str | None = None, provider: str | None = None, *, llm: JsonLLM | None = None, skills: bool | None = None
) -> LLMFactExtractor | None:
    """None cho chế độ tất định (mặc định). `llm` để test inject bản giả; không có thì dựng theo `provider`."""
    from src.config import get_settings

    mode = mode or get_settings().triage_extractor
    if mode not in MODES:
        raise ValueError(f"chế độ bộ trích {mode!r} không hợp lệ, chọn một trong {MODES}")
    if mode == "deterministic":
        return None
    return LLMFactExtractor(llm or make_json_llm(provider), checked=(mode == "llm-checked"), skills=skills)
