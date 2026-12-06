# Quyết định của analyst (C2.2)

Sau khi agent triage một cụm, analyst chấp nhận, sửa verdict hoặc escalate (MVP mục 4, "Luồng thao tác"). Mọi thao
tác lưu làm feedback (MVP 6.11): cụm, verdict agent, nhãn người, lý do, dòng policy đã khớp.

| | |
| --- | --- |
| Endpoint | `POST /api/v1/clusters/{cluster_id}/decision` với `{run_id, action, label?, priority?, reason?}`; `GET /api/v1/feedback/stats` (override rate theo family / rule, quyền `eval:read`) |
| Code | `src/api/review/rules.py` (luật, hàm thuần), `src/api/review/router.py`, `PostgresTriageRepository.decide` |
| DB | Bảng `feedback` (có sẵn từ 0001) + `clusters.queue_status`; không thêm migration |
| Test | `tests/test_api/test_review_rules.py`, `tests/test_api/test_review.py`, `tests/test_db/test_review_persist.py` |

## Thao tác

| `action` | Ai | Điều kiện | Kết quả |
| --- | --- | --- | --- |
| `accept` | Người có quyền với hàng đợi của cụm | Verdict là TP / FP / BTP (NEEDS_EVIDENCE không có nhãn để chấp nhận); TP phải có priority | Feedback mang nhãn và priority của agent; `queue_status = closed`. Đóng một click là `accept` trên cụm `close_suggestion` |
| `override` | Như trên | `label` TP / FP / BTP, **bắt buộc `reason`**; TP cần priority, FP / BTP không có priority; khác verdict agent | Feedback mang nhãn người + lý do; `closed` |
| `escalate` | Có quyền `escalate`, cụm đang ở hàng đợi Tier-1 | `reason` tùy chọn | `queue_status = escalated`: cụm sang hàng đợi Tier-2 |

Hàng đợi hiệu lực (`queue` trong API): `tier2` nếu đã escalate, ngược lại theo `routing.route`. Lọc
`GET /clusters?route=` và `?status=open|closed` theo trạng thái này.

## Quyết định

| # | Vấn đề | Chọn | Lý do |
| --- | --- | --- | --- |
| V1 | Analyst quyết định trên verdict cũ trong khi có người vừa triage lại | Client gửi `run_id` đang xem; khác run mới nhất thì 409 | Không ghi feedback cho verdict người dùng chưa đọc |
| V2 | Hai người bấm cùng lúc | `UPDATE … WHERE queue_status = <trạng thái lúc đọc>`; không khớp thì 409, feedback không được ghi | Không cần khoá hàng; một transaction |
| V3 | Tier-1 trên cụm Tier-2 | 403. Cụm Tier-2 (routing hoặc đã escalate) cần `verdict:review_high` | Bảng vai trò MVP 4: Tier-2 duyệt severity cao, NEEDS_EVIDENCE, sự cố đa alert |
| V4 | Escalate có sửa `routing_decisions` không | Không: routing là quyết định của engine (bất biến); escalate chỉ đổi `queue_status` | Giữ được tỉ lệ escalate so với routing để hiệu chỉnh ngưỡng |
| V5 | `rule_id`, `family`, `matched_row` của feedback lấy từ đâu | Trigger 0002 chép từ verdict; API không gửi | Thống kê override theo family không thể bị client làm sai |
| V6 | Chấp nhận verdict TP | Đóng cụm (`closed`), feedback ghi TP + priority | MVP chỉ ghi nhận; xử lý sự cố sau khi xác nhận nằm ngoài phạm vi |

## Giới hạn

- Triage lại một cụm đã `closed` không mở lại cụm; quyết định cũ vẫn hiện (gắn `run_id` của verdict đã quyết định).

## Duyệt hành động chặn / khoá (C6.3)

| | |
| --- | --- |
| Endpoint | `GET /api/v1/approvals?status=pending\|approved\|rejected` (mặc định `pending`, quyền `queue:read`); `POST /api/v1/approvals/{id}/decision` với `{decision: approve\|reject, reason?}` |
| Code | `src/api/approvals/` (router, schemas, repository); tạo approval trong `PostgresTriageRepository.save` |
| Test | `tests/test_api/test_approvals.py`, `tests/test_db/test_approvals_persist.py` |

| # | Vấn đề | Chọn | Lý do |
| --- | --- | --- | --- |
| A1 | Khi nào có approval | Lưu triage mà verdict đề xuất `block_ip` / `lock_account`: một dòng `pending`, `required_tier = tier2`, `requested_by` null (agent), cùng transaction với verdict | Verdict và approval cùng có hoặc cùng không |
| A2 | `target` | Token giả danh từ khoá cụm: `src_ip` cho `block_ip`; `lock_account` để null (khoá cụm không có user) | Không bao giờ lưu giá trị gốc |
| A3 | Ai quyết định | `required_tier = tier2` cần `action:approve` (Tier-2); Tier-1 và admin nhận 403. Approval `tier1` cần `verdict:review` | Bảng quyền `docs/api_auth.md`; admin không duyệt (tách nhiệm vụ) |
| A4 | Hai người quyết định cùng lúc | `UPDATE … WHERE status = 'pending'`; không khớp thì 409 | Như V2 |
| A5 | Từ chối | Bắt buộc `reason` (khác rỗng), thiếu thì 422 | Lý do từ chối là feedback cho policy |
| A6 | Duyệt có chặn / khoá thật không | Không: chỉ ghi quyết định + audit (`trg_approvals_audit`), chưa nối SOAR | Ngoài phạm vi MVP |

Hiện pipeline family và baseline A chỉ đề xuất `close` / `none` / `escalate`: chưa có nguồn nào sinh `block_ip` /
`lock_account`, nên luồng này mới được kiểm bằng test (verdict ví dụ hợp đồng), chưa xuất hiện khi triage dữ liệu thật.

## Duyệt gợi ý policy (6.8)

| | |
| --- | --- |
| Endpoint | `GET /api/v1/policies/review`; `POST /api/v1/policies/{family}/suggestions/{suggestion_id}/approve` với `{policy_version}` (cả hai cần `policy:approve`) |
| Code | `src/api/policy/`, trang `web/src/app/(app)/policy/page.tsx` |
| Test | `tests/test_api/test_policy_review.py`, `tests/test_db/test_policy_review_persist.py` |

| # | Vấn đề | Chọn | Lý do |
| --- | --- | --- | --- |
| P1 | Bản nào chạy | Bản DB `approved` chỉ chạy khi version > version của file, qua schema, `check_policy`, `approved_by`, và chỉ khác file hiện tại ở các dòng entailment bị siết. File bằng hoặc mới hơn thì file thắng; bản DB hỏng hoặc không còn khớp file thì dùng file, ghi log, màn duyệt nêu lý do | File trong repo là gốc do Khoa duyệt: bản DB cũ không che bản vá của file, ghi thẳng vào DB không nới được policy; DB hỏng không làm sập API |
| P2 | Gợi ý lấy từ đâu lúc duyệt | Sinh lại từ feedback dưới khoá advisory theo family; lệch version hoặc gợi ý không còn thì 409 | Không tin client; hai Lead bấm cùng lúc chỉ ra một phiên bản |
| P3 | Số phiên bản mới | +1; số đã có trong `policy_versions` hoặc trong feedback của family thì bỏ qua | Khoá chính (family, version); một số version không chỉ hai nội dung khác nhau |
| P4 | File nâng lên đúng số mà DB từng dùng, nội dung khác | Feedback mang số đó chỉ tính cho dòng entailment giống hệt ở hai bản; UI nêu số dòng bị bỏ | Feedback chỉ ghi số version, không biết thuộc bản nào |
| P5 | Triage đang chạy lúc duyệt | `TriageService.triage` chụp env một lần cho cả routing và pipeline; duyệt thay env, không sửa tại chỗ | Verdict gắn đúng một phiên bản |
| P6 | Nhiều tiến trình, khởi động lại | Mọi endpoint đọc policy / triage gọi `sync_policies` trước | Không cần khởi động lại để dùng bản mới |
| P8 | Duyệt một gợi ý khi family còn gợi ý khác | Gợi ý còn lại cần feedback mới trên phiên bản mới | `suggest()` chỉ tính feedback của đúng version; chuyển feedback sang version khác cần Khoa quyết |
| P7 | Từ chối gợi ý | Chưa có: gợi ý ở lại danh sách | Chưa có bảng lưu |

Eval (`src/evaluation`) vẫn đọc file `policies/`. Duyệt không ghi file: muốn số eval phản ánh bản mới thì Khoa đưa thay đổi
vào file (sửa file thì bản DB dựng từ file cũ tự nghỉ; màn duyệt hiện cả hai số).
