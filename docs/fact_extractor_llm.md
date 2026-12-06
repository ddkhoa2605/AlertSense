# Fact Extractor bằng LLM và chọn nhà cung cấp (Haiku / GPT-6 Luna)

Mặc định demo **không gọi LLM**: slot do bộ trích tất định (`src/agents/triage/facts.py`) điền. Tài liệu này mô tả phần
tùy chọn thêm vào (A2.x), tắt theo mặc định. Code: `llm_clients.py`, `llm_facts.py`, prompt `prompts/triage/fact_extractor*.md`.

## 1. Chọn nhà cung cấp

| Biến `.env` | Giá trị | Ghi chú |
| --- | --- | --- |
| `TRIAGE_PROVIDER` | `anthropic` (mặc định) / `openai` | Dùng cho baseline A và Fact Extractor |
| `MODEL_TRIAGE_OPENAI` | `gpt-6-luna` | Tên theo developers.openai.com/api/docs/models/gpt-6-luna (kiểm 19/11/2026); các trang bên thứ ba còn ghi `gpt-5.6-luna`, không dùng |
| `OPENAI_API_KEY` | khoá thật | Thiếu hoặc còn `sk-your-…` thì raise ngay |
| `TRIAGE_EFFORT` | `low` … `max` | Dùng chung cho cả hai nhà cung cấp |

Cả hai nhà cung cấp: cùng prompt, cùng schema, không gửi temperature (R18), giá USD / 1 triệu token: Haiku 5.5 0,10 / 0,50;
GPT-6 Luna 0,10 / 0,50 (bảng giá chính thức, Standard). OpenAI gọi Chat Completions với `response_format = json_schema` (strict)
và `reasoning_effort`. Chưa gọi thử API thật (chưa có khoá); tên tham số kiểm bằng chữ ký SDK và trang model.

```bash
# Baseline A trên GPT-6 Luna, đúng một cụm
python -m src.agents.triage.baselines.direct --split dev --provider openai --cluster cl-shaw-2375
```

## 2. Bộ trích slot

| `--extractor` / `TRIAGE_EXTRACTOR` | Hành vi |
| --- | --- |
| `deterministic` (mặc định) | Regex / đếm trong code, không gọi LLM |
| `llm` | LLM chọn giá trị slot từ ledger; code kiểm lại đầu ra |
| `llm-checked` | Như `llm`, nhưng lệch bộ tất định (kể cả khi bộ tất định không kết luận) thì slot UNRESOLVED |

```bash
python -m src.agents.triage run --cluster cl-russellmitchell-1329 --extractor llm-checked --provider openai
python scripts/demo_run.py --extractor llm-checked --provider openai
```

### Classifier ngoài family (tùy chọn)

Cụm không thuộc family nào nhưng có template chung ra `NEEDS_EVIDENCE` mã `OUT_OF_SCOPE` khi không có LLM cho Classifier.
`--classifier` (hoặc `TRIAGE_CLASSIFIER`) có ba giá trị: `auto` (mặc định, như trước: bộ trích tất định thì không gọi LLM, bộ trích LLM
thì Classifier dùng chung LLM đó), `on` (luôn gọi; dùng LLM của bộ trích nếu có, không thì LLM của `TRIAGE_PROVIDER`), `off` (không bao giờ
gọi, kể cả khi bộ trích LLM đã bật). Mặc định không đổi hành vi nên không ai tốn phí ngoài ý muốn. Classifier chỉ gán nhãn:
`close_suggestion_allowed` luôn false (R22), nhãn lành tính bị hạ về `NEEDS_EVIDENCE` nếu thiếu bằng chứng lành tính. `extractor.json` của
lần chạy ghi `classifier: {mode, enabled, provider, model}`; chi phí từng cụm nằm ở `verdict.cost_usd`.
Khi Classifier bật, `classifier` còn có `calls / failed_calls / cost_usd / seconds` (chỉ lời gọi của Classifier, kể cả khi bộ trích tất định).

**Tên thư mục kết quả theo biến thể** (4.7b, review #198): lần chạy C / D khác mặc định tất định có hậu tố sau tên cấu hình, để
không ghi đè lần chạy tất định cùng sha: model của bộ trích LLM (`luna`, `haiku`, `local`…), `checked` (bộ trích `llm-checked`),
`clf-<model>` (Classifier bật với bộ trích tất định), `noclf` (Classifier tắt với bộ trích LLM), `skills`. Ví dụ `D-luna-val@<sha>`,
`D-clf-luna-dev-all@<sha>`, `D-local-skills-val@<sha>`. Mặc định tất định giữ tên cũ (`D-val-all@<sha>`). `extractor.json` có thêm
`cmdb: {path, records, sha256}` của danh sách host CMDB đã dùng; `compare` cảnh báo (không chặn) khi hai lần chạy khác bộ trích,
Classifier, model hoặc CMDB.

API dùng `TRIAGE_EXTRACTOR` và `TRIAGE_PROVIDER` trong `.env`. `run.model`, `run.effort`, `run.prompt_hashes` và `verdict.model`,
`verdict.cost_usd` (theo từng cụm) được ghi khi bật LLM; chế độ tất định giữ `null` / `0`.

## 3. Cái LLM được và không được làm

LLM chỉ chọn một giá trị trong `values` của slot kèm id bằng chứng. Verdict vẫn do bảng entailment trong code quyết định.

| Rủi ro | Cách chặn | Test |
| --- | --- | --- |
| LLM thấy dữ liệu chưa qua Admissibility | Slot không chạy được, tool ERROR / TIMEOUT, cửa sổ rỗng, NONE (vắng mặt) không bao giờ tới LLM | `test_none_error_timeout…`, `test_empty_window…` |
| Đầu ra sai dạng, giá trị ngoài tập, id bịa / trùng / của câu hỏi khác, thiếu bằng chứng | Schema enum (giá trị và id) + code kiểm lại → UNRESOLVED | `test_malformed_llm_output…` (12 ca), `test_evidence_id_from_another_question…` |
| LLM tự tuyên bố "vắng mặt" khi bằng chứng là FOUND | Chặn `absence_values` | `test_absence_value_from_the_llm…` |
| Prompt injection trong URL / User-Agent / log | Bọc `<untrusted>`, vô hiệu thẻ đóng giả, cắt 500 ký tự, giá trị không untrusted mã hóa JSON; đầu ra ép enum | `test_untrusted_values…`, `test_injection_text…` |
| Mẫu bị cắt cụt đưa cho LLM đoán | Quá `MAX_DISTINCT` giá trị thì UNRESOLVED (tool trả ≤ 50, ngưỡng 100) | `test_too_many_distinct…` |
| Lỗi tạm thời (429, 5xx, mạng) | Thử lại 2 lần, hết thì UNRESOLVED | `test_one_transient_error…`, `test_transient_errors_on_every…` |
| Khoá sai / request hỏng; hỏng liên tiếp 3 lần | `ExtractorError`, không lặng lẽ ra hàng loạt NEEDS_EVIDENCE | `test_authentication_error…`, `test_repeated_failures…` |
| LLM trả giá trị **hợp lệ nhưng sai** | Chỉ `llm-checked` bắt được (lệch bộ tất định → UNRESOLVED); `llm` ghi lệch vào `stats.disagreements` | `test_unchecked_mode_trusts…`, `test_checked_mode_turns…` |

**Rủi ro còn lại của chế độ `llm`:** Verifier không kiểm nội dung slot không có `value_map` (`scanner_signature`, `scan_breadth`,
`session_via`, `actor_class`). LLM đếm sai breadth (6 URL → NARROW) có thể làm một cụm dirb đơn lẻ ra BTP đóng được
(`test_miscounted_breadth_can_close_an_attack_in_unchecked_mode`). Vì vậy khi bật LLM nên dùng `llm-checked`; dùng `llm` chỉ để đo
độ lệch khi eval.

## 4. Đã kiểm trên dữ liệu dev thật (53 cụm của 3 rule)

- LLM giả đọc prompt như người: cả `llm` lẫn `llm-checked` ra báo cáo giống hệt bộ tất định (0 lệch).
- LLM giả có hành vi xấu (luôn UNRESOLVED, luôn giá trị đầu, giá trị cuối, ngẫu nhiên): cả hai chế độ đều không tạo cụm nào sai
  chiều nguy hiểm (BỎ SÓT / BÁO NHẦM); chỉ thêm NEEDS_EVIDENCE. Dev chưa có cụm nào làm lộ lỗi đếm breadth như test ở trên.
- Chưa đo bằng LLM thật: độ ổn định giữa các lần chạy và so Haiku với GPT-6 Luna cần khoá Anthropic và eval (B).

## 5. Lần chạy thật đầu tiên: GPT-6 Luna, 6 cụm demo, `llm-checked` (19/11/2026)

- Lần 1 (prompt chưa có gợi ý): 2 ca BTP của demo ra NEEDS_EVIDENCE vì GPT-6 Luna chọn UNRESOLVED cho `session_via`
  (ledger có cả `sshd` và `systemd`) và `scan_breadth` (2 URL; prompt gọi danh sách là "mẫu"). Không có lệch, không có lỗi API: model
  thận trọng, đúng hướng an toàn. Sửa: quy tắc 5 của prompt (danh sách là toàn bộ giá trị tool tìm thấy) và `SLOT_HINTS`.
- Lần 2: 6 / 6 ca ra đúng verdict của bộ tất định (TP-HIGH, BTP, TP-CRITICAL, BTP, TP-CRITICAL, NEEDS_EVIDENCE), 0 lệch, 0 lỗi,
  10 lời gọi, khoảng 0,0014 USD, 19 giây. Chỉ có 6 cụm, và gợi ý được viết sau khi thấy lỗi, nên chưa nói được gì về cụm khác.
- Baseline A (GPT-6 Luna đọc thẳng cụm, `--provider openai`): cả 2 cụm leo thang đặc quyền (nhãn L1 MALICIOUS) bị gọi BTP
  (`cl-shaw-2375`, `cl-shaw-2377`) và `cl-russellmitchell-1329` ra TP-LOW thay vì TP-HIGH. Pipeline có bằng chứng không mắc các lỗi này.
