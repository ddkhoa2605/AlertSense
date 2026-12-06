"""Citation Verifier (A1.7, đặc tả MVP 6.10, quyết định D1 / D2 / D7).

Kiểm mọi trích dẫn của một Verdict (hợp của `evidence_refs`, `fact_slots[*].evidence`,
`answers[*].evidence`) bằng code, không gọi LLM. Một trích dẫn hợp lệ khi:

1. ID nằm trong ledger của **cùng run và cùng cụm** với verdict (D7, `check_citations`).
2. Entry là bằng chứng dùng được:
   - FOUND: `source.doc_id` có thật trong `source.index`, và giá trị ở `source.field` của bản ghi
     trùng `value` của entry (chống trích dẫn bịa hoặc chép sai);
   - NONE ("không có X"): chỉ nhận khi `host_alert_count_in_window` khác 0 (D2). `null` là tool tra bảng
     (asset_lookup, ti_lookup) nên "không có trong bảng" là câu trả lời đầy đủ; `0` là cửa sổ không có log,
     không kết luận được;
   - ERROR / TIMEOUT / SKIPPED_BUDGET: không bao giờ là bằng chứng.

3. Trích dẫn đúng chỗ:
   - bản ghi FOUND thuộc đúng kịch bản và tập của cụm (index `alerts-<split>-<scenario>`), không lấy
     từ kịch bản khác hay tập test;
   - `answers[i].evidence` là entry của chính câu hỏi `answers[i].question_id`;
   - `fact_slots[s].evidence` là entry của câu hỏi trong family của verdict; có `policy` thì câu hỏi đó
     phải điền đúng slot `s`, và nếu câu có `value_map` thì giá trị slot phải khớp `value_map[status]`.

`verifier = pass` khi mọi trích dẫn hợp lệ và, với nhãn TP / FP / BTP, có ít nhất `MIN_CITATIONS`
**sự kiện** khác nhau: trùng ID đếm một lần, và hai ID cùng trỏ một (index, doc_id, field) cũng chỉ là một
sự kiện. NEEDS_EVIDENCE không cần số tối thiểu. Ledger có `evidence_id` trùng trong một run là fail (mơ hồ).
Store lỗi (ví dụ OpenSearch timeout) thì trích dẫn đó không kiểm được, tính là fail, không làm hỏng lần chạy.

Áp kết quả theo cấu hình (D1, `apply_verifier`):
- A, R: không chạy, `verifier = skipped`;
- C: ghi pass / fail, **không** hạ verdict (để so D với C đo được tác dụng của Verifier);
- D: fail và nhãn TP / FP / BTP → hạ xuống NEEDS_EVIDENCE, `downgraded_from` = nhãn cũ (R11), bỏ gợi ý đóng.
"""

from __future__ import annotations

import copy
import gzip
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

from src.agents.triage.contracts import _duplicates, _scenario_split, check_citations, cited_evidence

MIN_CITATIONS = 2
DOWNGRADE_LABELS = ("TP", "FP", "BTP")
Config = Literal["A", "R", "C", "D"]


class RecordStore(Protocol):
    """Nguồn bản ghi để đối chiếu trích dẫn: index OpenSearch, hoặc 'cmdb' / 'ti' (D1.2, D1.3)."""

    def get(self, index: str, doc_id: str) -> Mapping[str, Any] | None: ...


class DictRecordStore:
    """{index: {doc_id: record}}. Dùng cho test và khi tool đã trả sẵn bản ghi."""

    def __init__(self, records: Mapping[str, Mapping[str, Mapping[str, Any]]]) -> None:
        self.records = records

    def get(self, index: str, doc_id: str) -> Mapping[str, Any] | None:
        return self.records.get(index, {}).get(doc_id)


class NormalizedRecordStore:
    """Đọc alert từ data/normalized/<scenario>.jsonl.gz (đầu ra B1.3), không cần OpenSearch.

    Index theo quy ước của ingest: `alerts-<split>-<scenario>`. Index khác (cmdb, ti) trả None: cần store
    của D1.2 / D1.3. Mỗi kịch bản chỉ đọc một lần, khi lần đầu được hỏi.
    """

    def __init__(self, norm_dir: Path | str) -> None:
        self.norm_dir = Path(norm_dir)
        self._cache: dict[str, dict[str, dict[str, Any]]] = {}

    def get(self, index: str, doc_id: str) -> Mapping[str, Any] | None:
        parts = index.split("-")
        if len(parts) != 3 or parts[0] != "alerts":
            return None
        if index not in self._cache:
            path = self.norm_dir / f"{parts[2]}.jsonl.gz"
            records: dict[str, dict[str, Any]] = {}
            if path.exists():
                with gzip.open(path, "rt", encoding="utf-8") as f:
                    for line in f:
                        doc = json.loads(line)
                        if doc.get("split") == parts[1]:
                            records[doc["doc_id"]] = doc
            self._cache[index] = records
        return self._cache[index].get(doc_id)


class CompositeRecordStore:
    """Chọn store theo tiền tố index: {"alerts-": NormalizedRecordStore(...), "cmdb": ..., "ti": ...}.

    Evidence của asset_lookup / ti_lookup có index 'cmdb' / 'ti' (contracts/evidence.json); cắm store của
    D1.2 / D1.3 vào đây. Index không khớp tiền tố nào trả None (trích dẫn fail).
    """

    def __init__(self, routes: Mapping[str, RecordStore]) -> None:
        self.routes = sorted(routes.items(), key=lambda kv: -len(kv[0]))

    def get(self, index: str, doc_id: str) -> Mapping[str, Any] | None:
        for prefix, store in self.routes:
            if index.startswith(prefix):
                return store.get(index, doc_id)
        return None


_MISSING = object()


def field_value(record: Mapping[str, Any], path: str) -> Any:
    """Lấy giá trị theo đường dẫn chấm ('rule.id', 'src_ip'). Thử nguyên khoá trước ('@timestamp', khoá có chấm)."""
    if path in record:
        return record[path]
    cur: Any = record
    for part in path.split("."):
        if not isinstance(cur, Mapping) or part not in cur:
            return _MISSING
        cur = cur[part]
    return cur


def values_match(cited: Any, actual: Any) -> bool:
    """So giá trị trích dẫn với bản ghi: bằng nhau; hoặc cùng là scalar và trùng khi đổi ra chuỗi (31104 với
    "31104"); hoặc bản ghi là list chứa giá trị trích dẫn (rule.groups). Không so gần đúng, không cắt khoảng trắng."""
    if actual is _MISSING:
        return False
    if isinstance(cited, bool) or isinstance(actual, bool):
        return type(cited) is type(actual) and cited == actual  # 1 == True trong Python, ở đây thì không
    if cited == actual:
        return True
    scalar = (str, int, float)
    if isinstance(cited, scalar) and isinstance(actual, scalar) and not isinstance(cited, bool | type(None)):
        return str(cited) == str(actual)
    if isinstance(actual, list) and not isinstance(cited, list):
        return any(values_match(cited, item) for item in actual)
    return False


@dataclass
class VerifierResult:
    status: Literal["pass", "fail"]
    valid: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.status == "pass"


def _expected_index(cluster_id: str) -> str | None:
    """Index alert của kịch bản chứa cụm: cl-<scenario>-<n> -> alerts-<split>-<scenario>."""
    split = _scenario_split(cluster_id)
    return f"alerts-{split}-{cluster_id.split('-')[1]}" if split else None


def _entry_problem(entry: Mapping[str, Any], store: RecordStore) -> str | None:
    """Lý do entry không dùng được làm bằng chứng; None nếu dùng được."""
    status = entry["status"]
    if status == "SKIPPED_BUDGET":
        return "SKIPPED_BUDGET: câu hỏi bị bỏ vì hết ngân sách, không có bằng chứng"
    if status in ("ERROR", "TIMEOUT"):
        return f"tool trả {status}, không phải bằng chứng"
    if status == "NONE":
        if entry.get("host_alert_count_in_window") == 0:
            return "NONE nhưng host_alert_count_in_window = 0: cửa sổ không có log, không kết luận được 'không có' (D2)"
        return None
    source = entry.get("source") or {}
    index = source.get("index", "")
    if index.startswith("alerts-") and index != _expected_index(entry["cluster_id"]):
        return f"bản ghi ở {index!r}, không thuộc kịch bản / tập của cụm {entry['cluster_id']}"
    try:
        record = store.get(index, source.get("doc_id", ""))
    except Exception as exc:  # noqa: BLE001 - store lỗi thì trích dẫn không kiểm được, không làm hỏng lần chạy
        return f"không tra được {index!r} / {source.get('doc_id')!r}: {type(exc).__name__}"
    if record is None:
        return f"doc_id {source.get('doc_id')!r} không có trong {source.get('index')!r}"
    actual = field_value(record, source.get("field", ""))
    if actual is _MISSING:
        return f"bản ghi {source.get('doc_id')!r} không có trường {source.get('field')!r}"
    if not values_match(entry.get("value"), actual):
        return f"giá trị lệch ở {source.get('field')!r}: trích {entry.get('value')!r}, bản ghi {actual!r}"
    return None


def _fact_key(entry: Mapping[str, Any]) -> tuple[Any, ...]:
    """Một sự kiện: FOUND theo (index, doc_id, field); NONE theo (câu hỏi, query)."""
    if entry["status"] == "FOUND":
        s = entry["source"]
        return ("FOUND", s["index"], s["doc_id"], s["field"])
    return ("NONE", entry["question_id"], entry["query_hash"])


def _placement_problems(
    verdict: Mapping[str, Any],
    entry_of: Mapping[str, Mapping[str, Any]],
    policy: Mapping[str, Any] | None,
) -> list[str]:
    """Trích dẫn có đúng câu hỏi / slot không."""
    problems: list[str] = []
    for i, ans in enumerate(verdict.get("answers") or []):
        for ev in ans.get("evidence") or []:
            e = entry_of.get(ev)
            if e is not None and e["question_id"] != ans["question_id"]:
                problems.append(
                    f"answers[{i}]: {ev} là bằng chứng của {e['question_id']}, không phải {ans['question_id']}"
                )
    family = verdict.get("family")
    questions: dict[str, Mapping[str, Any]] = {}
    if policy is not None and family is not None:
        if policy.get("family") != family or policy.get("version") != verdict.get("policy_version"):
            problems.append(
                f"policy {policy.get('family')}@{policy.get('version')} không phải "
                f"{family}@{verdict.get('policy_version')} của verdict"
            )
        else:
            questions = {f"{family}#{q['id']}": q for q in policy.get("questions", [])}
    for slot, fill in (verdict.get("fact_slots") or {}).items():
        expected: set[str] = set()
        for ev in fill.get("evidence") or []:
            e = entry_of.get(ev)
            if e is None:
                continue
            owner = e["question_id"].split("#", 1)[0]
            if family is not None and owner != family:
                problems.append(f"fact_slots.{slot}: {ev} thuộc câu hỏi {e['question_id']}, ngoài family {family}")
                continue
            q = questions.get(e["question_id"])
            if questions and q is None:
                problems.append(f"fact_slots.{slot}: {e['question_id']} không có trong policy")
            elif q is not None and q.get("slot") != slot:
                problems.append(f"fact_slots.{slot}: {ev} là bằng chứng của slot {q.get('slot')}, không phải {slot}")
            elif q is not None and e["status"] in (q.get("value_map") or {}):
                expected.add(q["value_map"][e["status"]])
        if expected and fill["value"] != "UNRESOLVED" and fill["value"] not in expected:
            problems.append(f"fact_slots.{slot} = {fill['value']} trái bằng chứng (value_map cho {sorted(expected)})")
    return problems


def verify(
    verdict: Mapping[str, Any],
    ledger: Iterable[Mapping[str, Any]],
    store: RecordStore,
    *,
    policy: Mapping[str, Any] | None = None,
) -> VerifierResult:
    """Kiểm trích dẫn của một verdict. Không sửa verdict; dùng `apply_verifier` để ghi kết quả.

    `policy`: FamilyPolicy của verdict (path = family) để kiểm slot với câu hỏi và value_map; bỏ qua thì chỉ
    kiểm câu hỏi thuộc đúng family.
    """
    run_ledger = [e for e in ledger if e["run_id"] == verdict["run_id"]]
    problems = list(check_citations(dict(verdict), run_ledger))  # D7: cùng run, cùng cụm
    cited = list(dict.fromkeys(ev for _, ev in cited_evidence(verdict)))  # trùng ID chỉ tính một lần
    dup = set(_duplicates(e["evidence_id"] for e in run_ledger)) & set(cited)
    problems += [f"{ev}: ledger có nhiều entry cùng evidence_id, không biết trích entry nào" for ev in sorted(dup)]
    entry_of = {e["evidence_id"]: e for e in run_ledger if e["evidence_id"] not in dup}
    valid: list[str] = []
    facts: set[tuple[Any, ...]] = set()
    for ev in cited:
        entry = entry_of.get(ev)
        if entry is None or entry["cluster_id"] != verdict["cluster_id"]:
            continue  # check_citations hoặc kiểm trùng ở trên đã ghi lỗi
        problem = _entry_problem(entry, store)
        if problem is None:
            valid.append(ev)
            facts.add(_fact_key(entry))
        else:
            problems.append(f"{ev}: {problem}")
    problems += _placement_problems(verdict, entry_of, policy)
    if verdict["label"] in DOWNGRADE_LABELS and len(facts) < MIN_CITATIONS:
        problems.append(
            f"nhãn {verdict['label']} cần ≥ {MIN_CITATIONS} trích dẫn hợp lệ về sự kiện khác nhau, "
            f"có {len(facts)} (MVP 6.10)"
        )
    return VerifierResult("fail" if problems else "pass", valid, problems)


def apply_verifier(
    verdict: Mapping[str, Any],
    result: VerifierResult | None,
    config: Config,
) -> dict[str, Any]:
    """Trả bản sao verdict đã ghi kết quả Verifier theo cấu hình (D1). Không sửa verdict gốc."""
    out = copy.deepcopy(dict(verdict))
    if config in ("A", "R"):
        out["verifier"] = "skipped"
        return out
    if result is None:
        raise ValueError(f"cấu hình {config} phải chạy Verifier")
    out["verifier"] = result.status
    if result.passed:
        return out
    # R12: gợi ý đóng chỉ hợp lệ khi verifier = pass, nên fail thì bỏ gợi ý đóng ở mọi cấu hình,
    # kể cả C (C giữ nhãn, không hạ — D1).
    out["close_suggestion_allowed"] = False
    if out["recommended_action"]["type"] == "close":
        out["recommended_action"] = {"type": "escalate", "requires_approval": "tier1"}
    if config == "D" and out["label"] in DOWNGRADE_LABELS:
        out["downgraded_from"] = out["label"]
        out["label"] = "NEEDS_EVIDENCE"
        if out["downgraded_from"] != "TP":
            out["priority"] = None  # priority của NEEDS_EVIDENCE = giả thuyết TP còn mở (C3); FP / BTP không có
        out["recommended_action"] = {"type": "escalate", "requires_approval": "tier2"}
        out["ne_reason"] = {"code": "VERIFIER_FAIL", "slots": [], "rounds": 1}  # R36; pipeline._verify_verdict ghi lại số lượt thật
        out["reasoning"] = (f"{out['reasoning']} [Verifier fail: {'; '.join(result.problems)}]")[:4000]
    return out
