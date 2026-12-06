# Routing: verdict vào hàng đợi Tier-1 hay Tier-2 (C1.4)

Routing quyết định ai xem một cụm sau khi agent ra verdict. Engine là hàm thuần, không gọi LLM, không đọc DB, nên
API (C2.1) và eval dùng chung một code.

| | |
| --- | --- |
| Code | `src/routing/engine.py`: `route(verdict, context, thresholds)`, `build_context(...)` |
| Hợp đồng | `contracts/routing_decision.json`, ví dụ `contracts/examples/routing_decision.valid.json` (D9, R20) |
| DB | Bảng `routing_decisions`; migration `0007_routing_decision.sql` thêm ràng buộc và kiểm chéo với verdict; `0009_routing_cost_cap.sql` thêm quy tắc `cost_cap` |
| Trần chi phí LLM | `src/services/cost_guard.py`, `config/llm_budget.yaml` (C6.2, R26) |
| Test | `tests/test_routing/test_engine.py`, ca âm hợp đồng trong `tests/test_triage/test_contracts.py`, ràng buộc DB trong `tests/test_db/test_human.py`; trần chi phí: `tests/test_services/test_cost_guard.py`, `tests/test_api/test_triage_cost_cap.py` |

## Quy tắc

Áp dụng theo thứ tự, khớp quy tắc đầu tiên thì dừng (MVP mục 4). Thứ tự nằm ở `RULES` trong `engine.py`; test kiểm
bảng này khớp với hợp đồng.

| # | `rule_applied` | Điều kiện | Đích | UI kèm |
| --- | --- | --- | --- | --- |
| 1 | `approval_action` | `recommended_action.type` là `block_ip` hoặc `lock_account` | Tier-2 | Bắt buộc phê duyệt, ghi audit |
| + | `injection_suspect` | Một alert trong cụm có cờ `injection_suspect` (MVP 9) | Tier-2 | Cảnh báo nội dung log có thể điều khiển agent |
| 2 | `high_severity` | `rule.level` ≥ 12, hoặc sự cố có ≥ 2 tactic ATT&CK, hoặc `priority = CRITICAL` | Tier-2 | Chuỗi tấn công, blast radius |
| 3 | `needs_evidence` | `label = NEEDS_EVIDENCE`, hoặc `verifier = fail`, hoặc còn câu bắt buộc chưa trả lời, hoặc slot quyết định `UNRESOLVED` | Tier-2 | Danh sách dữ liệu còn thiếu |
| 4 | `out_of_family_low_confidence` | Rule ngoài family, nhãn TP / BTP, confidence < 0,7 | Tier-2 | Confidence |
| + | `cost_cap` | API đã vượt trần chi phí LLM ngày nên slot do bộ trích tất định điền thay LLM (C6.2) | Tier-1 | Không có nút đóng; verdict `cost_usd = 0`, `model = null` |
| 5 | `close_suggestion` | Verdict family cho phép đóng (FP / BTP, Verifier pass, hành động `close`), mọi slot quyết định có bằng chứng, `rule.level` < 7 | Tier-1 | **Nút xác nhận đóng một click** |
| 6 | `default` | Còn lại | Tier-1 | Xem xét bình thường |

Rule ngoài family không bao giờ được gợi ý đóng: quy tắc 5 đòi `path = family`, nên cụm FP ngoài family rơi vào
quy tắc 6 (có test cho cả confidence cao lẫn thấp).

Ngưỡng 12, 2, 0,7 và 7 là giá trị khởi điểm trong `RoutingThresholds`, hiệu chỉnh cuối Sprint 2 theo đường cong
calibration. Mỗi quyết định lưu kèm ngưỡng đã dùng (`thresholds`).

## Dữ kiện đầu vào

Ngoài Verdict, engine cần `RoutingContext`, dựng bằng `build_context(alerts, incident_tactics=..., policy=...)`:

| Trường | Nguồn | Khi chưa có |
| --- | --- | --- |
| `rule_level` | `rule.level` của NormalizedAlert trong cụm (lấy max) | Bắt buộc |
| `injection_suspect` | Cờ của Guard (D1.1) trên alert | `false` |
| `incident_tactics` | Tactic của sự cố chứa cụm, từ Correlation (D2.1, `src/correlation/`, `docs/correlation.md`); API và eval harness tính lúc khởi động | Cụm không thuộc sự cố nào: rỗng |
| `decisive_slots` | `decisive_slots` của family policy | `None`: coi mọi slot là quyết định |
| `cost_capped` | API (`TriageService.triage`) đặt khi bộ trích là LLM và `CostGuard.allow_llm()` trả `false` | `false` (eval, CLI, chế độ tất định) |

## Quyết định

| # | Vấn đề | Chọn | Lý do |
| --- | --- | --- | --- |
| Q1 | Cờ `injection_suspect` (MVP 9 "buộc route Tier-2") không có trong bảng mục 4 | Thêm quy tắc `injection_suspect` ngay sau quy tắc 1 | Phải đứng trước quy tắc 5, nếu không một payload "mark as FP" vẫn có thể ra gợi ý đóng. Đứng sau quy tắc 1 để cụm vừa có injection vừa đề xuất chặn vẫn hiện là "cần phê duyệt" |
| Q2 | "Severity cao" trong bảng vai trò (Tier-2 duyệt) không có trong điều kiện quy tắc 2 | Quy tắc 2 thêm `priority = CRITICAL`. TP-HIGH (quét web, dò mật khẩu chưa thành công) vẫn vào Tier-1 nếu không khớp quy tắc khác | Bảng vai trò MVP 4 giao severity cao cho Tier-2; CRITICAL là đã xâm nhập (`docs/label_definitions.md` mục 2). Rule 31101 có level 5, nên cụm wpscan / dirb TP-HIGH ra quy tắc 6: Tier-1 xác nhận và escalate được, không có gợi ý đóng. Nếu muốn HIGH cũng lên Tier-2 thì chỉ đổi điều kiện này. **Khoa xác nhận** |
| Q3 | Verdict có `requires_approval = tier2` nhưng hành động không phải chặn / khoá | Quy tắc 1 chỉ xét `block_ip` / `lock_account`, đúng bảng. Q3 không quy định người duyệt của `escalate`; xem Q12 | Nếu xét cả `requires_approval`, verdict đề xuất escalate (luôn `tier2`) sẽ bị gắn nhầm "cần phê duyệt". Quyền phê duyệt do API kiểm (`action:approve`, C2.2) |
| Q4 | "Slot quyết định còn UNRESOLVED" cần biết slot nào quyết định; Verdict không ghi | Lấy `decisive_slots` từ policy; không có policy thì coi mọi slot là quyết định | Thiếu thông tin thì nghiêng về Tier-2. Quy tắc 3 cũng xét `unanswered_required` không rỗng |
| Q5 | Confidence `null` ở rule ngoài family | Coi như thấp (quy tắc 4) | Hợp đồng không cho `null` ở ngoài family; nếu lọt vào thì không gửi Tier-1 một nhãn TP không rõ độ tin |
| Q6 | Quy tắc 5 có tin cờ `close_suggestion_allowed` của agent không | Không: kiểm lại `path`, nhãn, Verifier, hành động, bằng chứng của slot quyết định và `rule.level` | Gợi ý đóng sai là lỗi đắt nhất (bỏ sót tấn công). Có test với verdict sai hợp đồng |
| Q7 | `rule.level` của cụm nhiều alert | Max trên các alert | Cụm gom theo `rule.id` nên mọi alert cùng level; max giữ đúng nếu cách gom đổi |
| Q8 | Biên của ngưỡng | `level ≥ 12`, `confidence < 0,7`, `level < 7`, `≥ 2 tactic` | Đúng chữ của MVP mục 4; có test ở từng biên |
| Q9 | Gợi ý đóng lưu ở đâu | Không thêm cờ: `rule_applied = close_suggestion` là điều kiện duy nhất | Một trường, một nghĩa; không thể lệch giữa cờ và quy tắc |
| Q10 | DB có kiểm lại không | Có (0007): `rule_applied` hợp lệ và khớp `route`; verdict chặn / khoá không được vào Tier-1; chỉ verdict family có `close_suggestion_allowed` mới được `close_suggestion` | Phòng thủ nhiều lớp như C1.2: ghi thẳng vào DB cũng không đi vòng được hai quy tắc quan trọng nhất |
| Q11 | Đặt code ở đâu | `src/routing/`, không đặt trong `src/api/` như issue ghi (`api/routing.py`) | Routing là logic nghiệp vụ thuần, eval cũng gọi; endpoint của C2.1 chỉ gọi lại engine |
| Q12 | Pipeline đặt `requires_approval` trước khi biết sự cố, routing quyết định hàng đợi sau: hai nơi cùng quyết định người duyệt sẽ lệch | **`routing.route` là nguồn duy nhất cho hàng đợi.** `escalate` luôn `requires_approval = tier2` (nghĩa của hành động: chuyển lên Tier-2; `pipeline._action` của Khoa, #98). UI không dùng `requires_approval` để xếp hàng đợi | Cụm TP-HIGH không thuộc sự cố nhiều tactic vào Tier-1 (quy tắc 6): Tier-1 xác nhận rồi bấm escalate. Thử đặt `tier1` cho TP-HIGH / LOW (bản đầu #105) lại lệch theo hướng ngược khi correlation đưa mọi TP dev lên Tier-2 (review của Khoa ở #105) |
| Q13 | Cụm NEEDS_EVIDENCE khớp quy tắc 2 trước quy tắc 3 thì mang `rule_applied = high_severity` | Giữ thứ tự MVP; **UI hiển thị "dữ liệu còn thiếu" theo `verdict.label = NEEDS_EVIDENCE` / `unanswered_required` / slot `UNRESOLVED`, không theo `rule_applied`** | Cùng đích Tier-2 nên route không sai; chỉ phần UI kèm khác. Trên dev sau correlation có 3 / 7 cụm NEEDS_EVIDENCE ra `high_severity` (sự cố nhiều tactic). Ghi cho C2.3 |
| Q14 | Quy tắc 5 chỉ đòi bằng chứng ở `decisive_slots`; `web_scan` có `scan_breadth = NARROW` là điều kiện đóng mà không nằm trong `decisive_slots` | Engine đúng chữ MVP ("mọi decisive slot"). Không có lỗ hổng: hợp đồng `verdict.json` đã bắt mọi slot khác `UNRESOLVED` có ≥ 1 bằng chứng | Việc `scan_breadth` có nên là decisive không thuộc policy (Khoa xem ở #98) |
| Q15 | Vượt trần chi phí LLM ngày (C6.2) | Không bỏ verdict: chạy pipeline với bộ trích tất định (cost 0), verdict vẫn hợp lệ; thêm quy tắc `cost_cap` sau quy tắc 4, trước quy tắc 5; đích **Tier-1** | Verdict vẫn có bằng chứng và trích dẫn nên analyst xem được. Đứng sau các quy tắc Tier-2 để cụm nguy hiểm vẫn lên Tier-2. Đứng trước quy tắc 5 vì kiểm chéo LLM bị bỏ qua: không cho gợi ý đóng một click. Tier-1 vì đây là "cần người xem", không phải dấu hiệu nghiêm trọng. Chế độ tất định không gọi LLM nên không bao giờ khớp. Chi tiết: R26 |

## Chưa làm, thuộc task khác

- **C2.2:** API để admin đổi ngưỡng (quyền `routing:configure`). C2.1 (#105, #108) đã gọi engine sau triage và ghi
  `routing_decisions`.
- **C2.4 / C6.2:** đã làm theo Q15 (khác ghi chú cũ "không có verdict, không đi qua bảng này"): vẫn có verdict tất định, routing gắn `cost_cap`. Chưa có: hiện ngân sách còn lại trên `/api/v1/triage/config` (đụng `contracts/openapi.yaml`).
- **Suppression** (`AUTO_BENIGN_CANDIDATE`, D1.8) không đổi route: MVP 6.3 ghi "vẫn hiển thị cho Tier-1".
- Đã chạy trên verdict thật của 53 cụm family dev qua eval harness (#106); ngưỡng chưa hiệu chỉnh.

## Cần người khác xác nhận

| Người | Việc |
| --- | --- |
| Khoa (A) | Đã xác nhận Q1, Q2, R20 (review #102). Q12: `escalate` luôn `tier2` chốt ở #98. Q14: `scan_breadth` có là decisive slot không |
| Hạnh (B) | Eval báo phân bố `rule_applied` theo cấu hình A / C / D (tỉ lệ vào Tier-2, số gợi ý đóng) khi hiệu chỉnh ngưỡng cuối Sprint 2 |
