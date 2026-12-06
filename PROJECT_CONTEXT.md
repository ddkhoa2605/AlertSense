# PROJECT_CONTEXT.md (C5)

> Inspire team 001 (Memio) — Quick Rehydrate + Current Invariants.
> Đây là file agent đọc ĐẦU TIÊN khi resume session. Giữ < 60 giây để đọc.

## 0. Quick Rehydrate (≤ 60s)

- **Project**: AlertSense — agent triage alert Wazuh: gom cụm, điều tra bằng tool chỉ đọc,
  ra verdict TP / FP / BTP / NEEDS_EVIDENCE kèm trích dẫn kiểm chứng được.
- **Stack**: Python 3.11 (theo CI) / FastAPI / LangGraph / LangChain / Claude (Anthropic) /
  Postgres / OpenSearch / Langfuse / Next.js.
- **Dev**: `uvicorn src.main:app --reload` (backend); frontend: ____.
  Triage: `python -m src.agents.triage run --cluster <id> --config C` (sẽ có từ A1.6).
- **Test**: `make test`. **Eval**: `python eval/run_eval.py`
- **Env**: copy `.env.example` → `.env`, thêm `ANTHROPIC_API_KEY` cho luồng triage
  (optional — mock-first, test inject LLM giả).

## 0.1 Current Invariants (để không drift)

- **Source of truth kỹ thuật**: code trong `src/`. File `.md` chỉ tóm tắt — khi mâu thuẫn,
  **CODE WINS**. Inspire team 011 source-of-truth rule.
- **Agent flow (triage AlertSense)**: `src/agents/triage/` — `plan → investigate → classify → verify`.
  Rule thuộc family: verdict do bảng entailment (code thuần) quyết định, LLM chỉ điền fact slot.
  Rule ngoài family: Classifier ra nhãn, luôn `close_suggestion_allowed = false`.
- **Agent flow (template, không dùng cho triage)**: `src/agents/graph.py` (ReAct) và pipeline
  `safety → retrieve → synthesize → validate`. Đừng thêm node vào đây cho triage.
- **Contracts**: `contracts/*.json` (schema có `schema_version`). Đổi schema sau ngày chốt =
  mở PR, người dùng schema đó duyệt.
- **Policy / template**: `policies/<family>.yaml`, `templates/*.json` — đổi qua PR + CI validation,
  tăng `version`. Không sửa policy / template / prompt sau tag `eval-final` (08/12).
- **Prompts**: `prompts/*.md` (external, `{{placeholder}}`); prompt triage ở `prompts/triage/`,
  load bằng `load_prompt("triage/<tên>.md")`. KHÔNG nhúng prompt dài trong Python.
- **LLM triage**: `get_triage_llm()` (LangChain, cho LangGraph) và `get_triage_client()` (Anthropic SDK, lời gọi
  đơn lẻ như baseline A) ở `src/services/llm.py` — Claude Haiku 5.5. **Không gửi `temperature` / `top_p` / `top_k`**:
  Haiku 5.5 chỉ nhận mặc định và API 2026-10-21 trả 400 (R18). Núm điều chỉnh là `TRIAGE_EFFORT` (mặc định `medium`),
  mọi cấu hình A/C/D dùng chung. Không còn tất định như temperature 0: độ ổn định đo bằng B2.3 (3 lần chạy).
  Sonnet 5.5 (`role="draft"`) chỉ dùng offline, không nằm trong luồng triage.
  `get_llm()` (OpenAI) là của template, giữ nguyên.
- **Chống leakage**: không mở `labels/test/` hay thẻ cụm test; không chạy eval trên test trước 09/12;
  chỉnh policy chỉ dựa trên dev và validation.
- **Safety**: `DANGER_KEYWORDS` ở `nodes/safety_node.py` là keyword của chatbot template, không áp cho
  triage. Với alert, guardrail là Privacy & Injection Guard của Dương; trường `untrusted_fields`
  không bao giờ được đưa vào prompt như chỉ dẫn.

## 0.2 Known Ambiguities / Mismatches (inspire team 011)

Liệt kê chỗ doc-vs-code lệch để agent không tin doc stale:
- CI (`.github/workflows/ci.yml`) chạy Python 3.11; CLAUDE.md đã sửa theo (trước ghi 3.12).
- `get_llm()` mặc định OpenAI (gpt-4o, temperature 0.7); luồng triage phải dùng `get_triage_llm()` / `get_triage_client()`.
- Plan (`plans/plan.md`, `Final_plan/plan.md`) còn ghi "`temperature = 0` cho mọi lời gọi triage": không làm được với Haiku 5.5, theo R18.
- Issue #5 ghi đầu ra `agent/baselines/direct.py`; repo dùng `src/agents/triage/baselines/direct.py` (cấu trúc đã chốt).
- Thư mục kết quả eval: plan ghi `result/<ver>@<sha>/`, repo có `eval/results/<ts>/` — chờ chốt với Hạnh (B).
- CI hiện chỉ chạy `ruff check src/ tests/` + `pytest`; bước validation cho PR đổi policy (B2.2) chưa có.
- `docs/` thuộc CODEOWNERS của book-maintainers; `docs/guide/` là nguồn Technical Book, không đặt
  tài liệu AlertSense vào đó.
- **Giai đoạn demo MVP 19–21/11 (tạm thời, hết sau buổi họp G1 23/11):** chỉ Khoa và Quân code.
  - Tool D1.3 (#29, chủ là Dương): khung `src/tools/base.py` + hợp đồng `contracts/tool_result.json` do Khoa
    soạn (R19); Quân làm `store.py` + `log_search`, Khoa làm `related_alerts` + `asset_lookup/user_profile`.
    Sau 23/11 trả lại cho Dương; Dương là reviewer bắt buộc của mọi PR vào `src/tools/`.
  - Plan ghi tool ở `tools/` và truy vấn OpenSearch; repo dùng `src/tools/` và bản demo đọc file
    `data/normalized/*.jsonl.gz` qua interface `AlertStore`. Bản OpenSearch cài cùng interface, không đổi hợp đồng.
  - `WEB_SCAN_RULE_IDS` và regex chữ ký quét trong `src/tools/base.py` là bản chép selector của policy
    `web_scan`, ảnh hưởng thẳng tới verdict: chỉ Khoa (A) được sửa. Sau demo đổi sang đọc từ `policies/web_scan.yaml`.
  - Demo 21/11 gồm CLI, API và giao diện web (`web/`, Next.js; UI thống nhất với Khoa ngày 19/11): Quân làm API
    (`/api/v1/...`: triage, quyết định C2.2, sự cố, alert gốc, audit), routing C1.4, correlation D2.1 và UI C2.3,
    gọi `run_clusters` của Khoa. Kịch bản: `docs/demo_script_mvp.md` (UI là luồng chính, CLI / Swagger dự phòng).
  - `plans/go2mvp.md` (19/11) ghi UI và Postgres "ngoài phạm vi demo"; code đã làm cả hai, file này và kịch bản demo
    là bản đúng.

## 1. Quyết định kỹ thuật (link ADR)

Xem `WORKLOG.md` mục ADR. Mỗi quyết định lớn ghi theo format:
`[ADR-XXX] Context / Options / Decision / Consequences` (inspire team 010).

## 2. Cập nhật file này

Khi đổi stack/invariant → UPDATE FILE NÀY TRƯỚC, rồi mới sửa code. File này là contract
giữa các session agent.
