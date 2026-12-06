# Investigation Summary v1 (D13): kết quả S1.5 và S3a

Chỉ đọc, tất định, không LLM; không đổi verdict, route, attention. Contract: `contracts/investigation_summary.json`; builder: `src/agents/triage/summary/`; playbook: `playbooks/`.

## S1.5: kiểm khả thi trên dev

Lần chạy R0 dev `run-20261204-093641-dev-D` (git_sha d866627 của pipeline triage), dựng summary bằng `summary-builder-3` ở commit `f2b0a2c` (cây làm việc sạch; `summary.json` ghi `builder_version`, `builder_git_sha`, `builder_tree_dirty`), chạy bằng `python -m src.analysis.summary_feasibility`. Chỉ dev, không đọc nhãn, không đụng val / test. Cụm ngoài family (285) nhận `policy=None` và playbook `generic`; `POLICY_VERSION_MISMATCH` ở bất kỳ cụm nào làm công cụ dừng cả lượt.

| Chỉ số | Kết quả |
|---|---|
| Cụm build được | 4231 / 4231 (0 lỗi) |
| Ref truy hồi được trong dữ liệu chuẩn hoá | 0 ref thiếu |
| Build 2 lần trên mẫu | byte-identical |
| Cụm NE | 4126, cả 4126 có ít nhất một next_check |
| Mã NE | BLOCKING_EVIDENCE 3707, OUT_OF_SCOPE 285, MISSING_EVIDENCE 114, NO_CLOSING_ROW 20 |
| Claim | OBSERVATION 16907, ABSENCE_IN_SCOPE 5300, không có INTERPRETATION |
| Unresolved | DATA_NOT_AVAILABLE 1702, ERROR 647, TRUNCATED 2, REQUIRED_UNANSWERED 0 |
| Kích thước JSON | p50 10 KB, p95 20 KB, max 68 KB |
| Markdown | p50 63 dòng, max 112 |
| Cảnh báo | PLAYBOOK_UNREVIEWED 4231, TIMELINE_TRUNCATED 53, UNTRUSTED_FIELDS_OMITTED 53 |

Số liệu trên là lần chạy lại với `summary-builder-3` (mức và mô tả rule trong `what_happened`, rồi thêm `question_text`, `totals`, `downgraded_from`; xem cuối tài liệu): mọi chỉ số đếm không đổi, chỉ kích thước JSON tăng nhẹ vì mỗi dòng coverage mang câu hỏi đầy đủ (p50 từ 8,9 KB lên 10,2 KB, p95 19,7 KB, max 68,3 KB). Trong 20 mẫu: 132 dòng coverage, 2 dòng `question_text = null` (câu hỏi không thuộc policy / ngoài family), không cụm nào bị cắt hay hạ.

Phát hiện đã xử lý:
- `dns_queries_status = ABSENT` là bình thường với alert không phải DNS; chỉ MALFORMED / TRUNCATED mới là DNS_COVERAGE_GAP.
- 90% NE là BLOCKING_EVIDENCE nên `unresolved` rỗng; next_check khớp theo `ne_reason.code` + slot.
- Ledger thật có hàng trăm FOUND nên claim gom theo (câu hỏi, trường), tối đa 20 evidence.
- Evidence có `source.index` là `cmdb` / `ti` không phải alert: endpoint raw-alert chỉ nhận `doc_id` của index `alerts-<split>-<scenario>` (việc của Quân).
- Giá trị trường chỉ hiện với `rule.id`, `rule.level`, `suricata_signature`, không untrusted, ký tự an toàn, tối đa 5 giá trị.

## S3a: playbook

7 file: `infra_noise`, `privilege_escalation`, `recon_scan`, `suricata_mixed`, `tls_noise`, `web_scan`, `generic`. Mọi file có `reviewed_by: null`, nên builder chưa sinh claim INTERPRETATION (`PLAYBOOK_UNREVIEWED`). Test `tests/test_triage/test_playbooks.py` kiểm slot / value tồn tại trong policy hiện hành.

**Cần Dương review**: từng mapping `supports_attack` / `against_attack` so với mô tả slot trong `policies/<family>.yaml`; sau đó điền `reviewed_by`. Không review thì summary vẫn dùng được (chỉ có quan sát, vắng mặt trong phạm vi, chưa xác định, bước kiểm tra tiếp).

## Gate A (đối chiếu claim với nguồn): còn mở

Chưa làm: người (Khoa + Dương) đọc mẫu `result/summary_feasibility/dev/samples` (20 cụm phân tầng theo family / nhãn / mã NE, cố định theo seed) và đối chiếu từng claim với alert gốc. Review bằng máy không thay bước này; chưa điền `reviewed_by` của playbook trước khi xong. Mẫu đổi so với lần chạy đầu vì `sample_ids` nay duyệt tầng theo khoá đã sắp xếp (không còn phụ thuộc thứ tự dòng của `verdicts.jsonl`); chưa ai đối chiếu mẫu cũ nên không mất công.

Còn tồn tại (không chặn): link tự động trong Markdown, sắp theo `evidence_id` dạng chuỗi, `check_playbook` còn có thể raise với YAML sai kiểu, câu `what_happened` có thể ghi "từ None đến None", danh sách từ cấm đóng cụm còn ngắn, một số ràng buộc `scope` / `sources` theo `claim_type`.

Các `next_check` theo lý do chung (`TIMEOUT`, `ERROR`, `SKIPPED_BUDGET`, `MISSING_EVIDENCE`, `REQUIRED_UNANSWERED`, `BUDGET_EXHAUSTED`) viết thành việc báo người vận hành chạy lại, vì analyst trên UI không chạy lại điều tra được. Dương xem lại câu chữ khi review mapping.

## "Điều gì đã xảy ra": mức và mô tả rule (summary-builder-2)

`what_happened` nay ghi `rule.level` và `rule.description` của luật gây cụm, ví dụ "Cụm gồm 3 alert rule 31101 (mức 5, “Web server 400 error code.”) từ … đến …". Lấy từ alert đại diện của cụm (rồi tới alert khác cùng rule) trong tham số `alerts` của `build_summary`.

- Chạy lại S1.5 trên dev (4231 cụm, cùng R0): rule 86601 là rule duy nhất có `description` đổi theo alert (17 mô tả, dạng "Suricata: Alert - <chữ ký>"); 23 rule còn lại có một mô tả cố định, dài tối đa 56 ký tự, không có ký tự lạ. Vì vậy cụm có `suricata_signatures` chỉ ghi mức rule và liệt kê chữ ký của cả cụm, không ghi mô tả (tránh lặp và tránh coi chữ ký của một alert là của cả cụm). 20 mẫu: mọi cụm có mức; các cụm không phải Suricata có mô tả.
- `alerts[doc_id]["rule"]` phải có `id`, `level`, `description`. `load_alerts` của `summary_feasibility` và API của Quân đều phải truyền đủ ba trường này; thiếu thì câu quay về dạng cũ, không đoán.
- `rule.description` là văn bản của ruleset Wazuh, không nằm trong `untrusted_fields`; vẫn cắt 100 ký tự và thay ký tự điều khiển. `level` ngoài 0–16 hoặc không phải số nguyên thì bỏ.
- Không đổi schema (`what_happened` vẫn là text có ref); ví dụ sinh lại vì `builder_version` và `inputs_hash` đổi. Cần chạy lại S1.5 để số liệu kích thước và mẫu review phản ánh câu mới.
- Chưa đưa host, nguồn, user, URL vào summary: các giá trị đó cần giả danh và có thể do kẻ tấn công kiểm soát. UI ghép từ `GET /clusters/{id}` và `/blast-radius`.

## Ba trường thêm theo góp ý của Quân (summary-builder-3)

- `coverage.questions[].question_text`: câu hỏi đầy đủ từ policy / template đã duyệt (gộp khoảng trắng, tối đa 400 ký tự); null khi `policy=None` hoặc câu hỏi không thuộc policy. Không nằm trong kiểm rò untrusted: chuỗi chỉ lấy từ policy, và policy `web_scan` nêu sẵn đường dò (`/sdk`, `/HNAP1`) mà kẻ quét cũng dò. Lần chạy S1.5 đầu với kiểm cả trường này báo 9 cụm lỗi giả (4222/4231); bỏ ra khỏi kiểm thì 4231/4231.
- `totals` (top-level): số mục trước khi cắt của ba nhóm claim, `unresolved` và `coverage_questions`; total lớn hơn số mục khi và chỉ khi có `CLAIMS_TRUNCATED`. Trên dev không cụm nào bị cắt; nhánh này chỉ được kiểm bằng test (hạ giới hạn bằng monkeypatch).
- `verdict_snapshot.downgraded_from`: bản sao từ verdict, chỉ khác null khi label là NEEDS_EVIDENCE. Trong 20 mẫu không có cụm bị hạ.
- Markdown: ghi "hạ từ X xuống NEEDS_EVIDENCE", thêm cột "Nội dung" ở bảng coverage, và dòng "đã cắt theo giới hạn" khi có cắt.
