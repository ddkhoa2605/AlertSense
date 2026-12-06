# Policy v3: báo cáo (task 2.2c, 26/11)

Chủ: Khoa (policy, extractor). Dựng trên hai query template của task 2.2b (PR #142, Dương viết thân hàm) và trên policy v2 (PR #125). Nguồn thiết kế: `report/de_xuat_template_va_entailment.md` (25/11, chưa vào repo). Số liệu dưới đây là số **đo lại** bằng pipeline thật trên dev (`clusters/dev.jsonl`, 89 cụm trong family, config D, Verifier bật), không chép từ đề xuất. Không dùng validation hay test.

**Trạng thái: bản nháp để Khoa xác nhận (PR draft).** Các ô câu × rule mới (mục 4) do Claude soạn (`provenance: llm_draft`) và chưa được Khoa xác nhận; `approved_by: khoa` ghi người chịu trách nhiệm, không phải người đã bấm duyệt. Không merge trước khi Khoa xác nhận và #142 vào main.

## 1. Thay đổi

| | `web_scan` v2 → v3 | `privilege_escalation` v2 → v3 |
|---|---|---|
| Câu mới | **q5** `related_alerts/hosts_touched_by_source` (nguồn chạm bao nhiêu host trong ±10 phút), slot `source_host_breadth` (BROAD ≥ 3 host / NARROW) | **q4** `related_alerts/auth_failures_before_on_host` (đăng nhập thất bại 60 phút trước), slot `auth_failures_before_session` (FOUND / NONE) |
| Dòng mới | 3 dòng TP **trước** dòng BTP (dòng 6–8): WPScan + BROAD → HIGH; Nmap + BROAD → LOW; 86601 + BROAD → LOW | **Không có.** q4 chỉ để analyst đọc (mục 5) |
| Dòng đổi | Dòng BTP của 31101 thêm `source_host_breadth: NARROW` | Không |
| `required` | false: tool lỗi thì các dòng TP cũ vẫn chạy; chỉ dòng đóng bị chặn | false |

Extractor `_source_host_breadth` (`src/agents/triage/facts.py`, ngưỡng `BROAD_HOST_THRESHOLD = 3`) và `YES_VALUES` cho cả hai slot. Slot `source_host_breadth` thuộc `DETERMINISTIC_ONLY`: **luôn do code đếm**, kể cả khi chạy `--extractor llm`, vì một giá trị NARROW sai kèm id hợp lệ vượt Verifier (kiểm trích dẫn, không kiểm phép đếm) và mở dòng đóng 31101 cho nguồn quét nhiều host (Codex review 26/11, đã tái hiện).

**Không đổi hợp đồng** (`contracts/`): slot mới nằm trong policy YAML, template mới nằm ở code tool (#142).

## 2. Đo trên dev

| | v2 (23/11) | v3 |
|---|---|---|
| Tấn công (39 cụm) | 34 TP + 5 NEEDS_EVIDENCE | **39 TP**, 0 NEEDS_EVIDENCE |
| Benign (50 cụm) | 32 BTP + 18 NEEDS_EVIDENCE | 32 BTP + 18 NEEDS_EVIDENCE (không đổi) |
| NEEDS_EVIDENCE trong family | 23 / 89 (26%) | **18 / 89 (20,2%)** |
| Cụm tấn công bị đóng (BTP / FP) | 0 | **0** |
| Verifier | pass 89 / 89 | pass 89 / 89 |
| CRITICAL giữ CRITICAL | 9 / 9 | 9 / 9 |

18/89 = 20,2% **nhỉnh hơn một chút** ngưỡng 5–20% của G2. Đề xuất ban đầu đạt 14/89 (16%) nhờ dòng đóng 5501 (−4 benign); dòng đó đã được gỡ lại sau review (mục 5). Tập đo cho tiêu chí G2 ("chỉ family hay mọi cụm không suppression") cũng chưa chốt (task 4.3, Hạnh).

Cụm cụ thể:

- 5 cụm Nmap đang NEEDS_EVIDENCE → **TP LOW**: `cl-russellmitchell-1330`, `1349`, `1350` (31101; q1 NMAP, q2 NONE) và `1334`, `1335` (86601; q2 NONE); cả 5 chạm 6 host.
- 32 cụm 31101 benign (shaw) vẫn BTP (đều NARROW). `cl-shaw-2339` (WPScan, chạm 2 host) vẫn TP HIGH nhờ q2: **BROAD chỉ nâng TP, không đóng**.
- 9 cụm benign 5501 giữ NEEDS_EVIDENCE (q4: 4 NONE có log, 4 cửa sổ trống, 1 FOUND `cl-russellmitchell-1145`).

Phân bố `source_host_breadth` theo rule và nhãn (đo 26/11): 31101 tấn công 7 BROAD / 1 NARROW, benign 32 NARROW; 31151 3/4 BROAD; 31104, 31122, 31516 mỗi rule 1/2; 30305 3/4; 30306 1/2; 86601 6/6 BROAD; không rule nào ngoài 31101 có cụm benign trong family.

**Giới hạn**: cụm BROAD đều thuộc russellmitchell (các cụm tấn công của shaw chỉ chạm 1–2 host), và ngưỡng 3 được chọn sau khi nhìn đúng dữ liệu này. "0 cụm tấn công bị đóng" là số đo trên dữ liệu đã dùng để thiết kế, không phải bằng chứng tổng quát hoá. Đo trên validation là task 4.3 (Hạnh), **một lần**, sau khi chốt.

## 3. Bất biến an toàn (có test)

- BROAD hoặc UNRESOLVED ở `source_host_breadth` thì dòng đóng của 31101 **không bao giờ** khớp (kiểm vét cạn mọi tổ hợp slot).
- Slot `source_host_breadth` do code đếm kể cả ở chế độ LLM (test: LLM sẽ trả NARROW cho 3 host nhưng không được hỏi, verdict không đóng).
- BROAD một mình (không dấu vết công cụ) **không** nâng TP cho 31104 / 30305 / 30306: dev chỉ có 1–3 cụm tấn công mỗi rule, chưa đủ căn cứ.
- `privilege_escalation` **không có dòng đóng nào**; q4 không nằm trong `decisive_slots` hay `when` của dòng nào (test).
- Fixture dev khai báo slot mới đúng với pipeline thật trên từng cụm được viện dẫn (34 cặp fixture-cụm).

## 4. Ô câu × rule mới cần Khoa xác nhận (R25)

| Câu | Rule | Căn cứ (dev, đo 26/11) | Rủi ro |
|---|---|---|---|
| web_scan q5 | 31101 | 8 cụm tấn công: 7 BROAD, 1 NARROW; 32 cụm benign: 32 NARROW | Máy giám sát / quét lỗ hổng được phép chạm nhiều host: ra TP LOW, tăng tải analyst, không đóng nhầm |
| web_scan q5 | 31151, 31104, 31122, 31516 | 10 cụm tấn công: 6 BROAD, 4 NARROW; 0 cụm benign | như trên; chỉ WPScan / Nmap kèm BROAD mới nâng |
| web_scan q5 | 30305, 30306 | 30305: 3/4 BROAD; 30306: 1/2; 0 cụm benign | slot hỏi nhưng không có dòng riêng (BROAD một mình không nâng) |
| web_scan q5 | 86601 (chữ ký Nmap) | 6/6 cụm Nmap BROAD (6 host); 0 cụm benign | `host` của alert Suricata là **cảm biến**: "số host" gồm cả cảm biến lẫn máy; ngưỡng 3 đo trên dev (10–11 host / kịch bản), môi trường nhỏ hơn cần chỉnh |
| privilege_escalation q4 | 5501 | 9 cụm benign: NONE 4, UNRESOLVED 4, FOUND 1; 2 cụm tấn công (su / sudo) NONE | Chỉ thông tin cho analyst, không quyết định verdict. Dev **và santos** không có alert sshd 5710 / 5712 / 5716 / 5720: nhóm `authentication_failed` của chúng chỉ đối chiếu với ruleset Wazuh v4.9.2 |

## 5. Quyết định cần Khoa và việc cho Dương

**Dòng đóng 5501 chưa quay lại (khác đề xuất 25/11).** Codex review 26/11 tái hiện hai đường đóng nhầm bằng log tổng hợp qua pipeline thật (cùng loại lý do D4b gỡ dòng này hôm 23/11):

1. q4 chỉ xét `[first_ts − 60m, first_ts)`. Một cụm có thể chứa nhiều phiên (gom theo rule, host, src_ip, khoảng lặng 30 phút): chuỗi `log 09:50 → phiên SSH 10:00 → thất bại 5716 lúc 10:09 → phiên SSH 10:10` thuộc cùng một cụm nhưng q4 ra NONE có log; thất bại đúng bằng `first_ts` cũng bị loại (biên trên loại trừ).
2. `is_auth_failure` chỉ đọc `rule.groups`. Alert thiếu `groups` (normalize mặc định `[]`) vẫn được tính là "log có mặt", nên thất bại thiếu metadata ra NONE.

Cả hai nằm ở template `related_alerts/auth_failures_before_on_host` (#142). **Đã xử lý ở #142 (682e447, 85801e5; Codex APPROVE)**: (b) alert thiếu / rỗng `rule.groups` giờ ra ERROR (slot UNRESOLVED), có test; (a) là giới hạn tích hợp phía bên gọi (tool đúng theo tham số), đã ghi vào docstring và có test mô tả chuỗi phiên → thất bại → phiên. **Còn lại cho policy** (Khoa / Dương): (a) bên gọi phải phủ cả cụm: kiểm từng phiên, hoặc `before` lớn hơn `last_ts` (biên trên loại trừ) với `window` đủ dài; hiện policy truyền `$cluster.first_ts` nên chưa đủ để đóng cụm; (c) test xuyên log → slot → verdict cho chuỗi `phiên 10:00 → thất bại 10:09 → phiên 10:10` ở tầng pipeline. Khi xong, thêm lại đúng một dòng `{rule_id: "5501", session_via: SSH, host_recently_attacked: NONE, auth_failures_before_session: NONE}` → BTP có `close_suggestion`; dev: 4 cụm benign đóng được (`cl-russellmitchell-113`, `172`, `1155`, `cl-shaw-1067`), NEEDS_EVIDENCE về 14/89 (16%).

Cần Khoa quyết:

1. **Có làm (a)–(c) trước G2 (02/12) không**, và ai làm (template thuộc Dương, nhưng thân hàm #142 do Khoa viết hộ). Không làm thì NEEDS_EVIDENCE giữ 20,2%, sát ngưỡng G2.
2. **Phương án A hay B cho 5502** khi dòng đóng quay lại (A: chỉ 5501, đóng 4/18 benign; B: thêm 5502, đóng 9/18, NEEDS_EVIDENCE còn 9/89 nhưng 5502 đóng không có ngữ cảnh phiên mở).
3. **Xác nhận 8 ô web_scan q5 + 1 ô privilege_escalation q4 × 5501** (mục 4).
4. **Trình tự merge**: PR này xếp chồng lên #142; #142 còn review `CHANGES_REQUESTED` của Dương (đã trả lời, chờ duyệt lại).

## 5b. Rủi ro có từ trước, ngoài phạm vi PR này (Codex review lần 2)

`scan_breadth` (đếm URL khác nhau) vẫn do LLM chọn giá trị ở chế độ `--extractor llm`: một giá trị NARROW sai kèm id hợp lệ (nguồn một host, 4 URL, UA trình duyệt, q1 / q2 NONE, q5 NARROW) cho BTP có gợi ý đóng, và Verifier pass vì không kiểm phép đếm. Chế độ `llm-checked` bắt được (UNRESOLVED). Rủi ro này đã ghi ở `docs/fact_extractor_llm.md` ("khi bật LLM nên dùng `llm-checked`") và có test cố ý (`test_miscounted_breadth_can_close_an_attack_in_unchecked_mode`). **Không sửa trong PR này**: đưa `scan_breadth` vào `DETERMINISTIC_ONLY` thì không còn đo được độ khớp slot đếm của LLM ở 7b.2 / 7b.3. Khoa quyết: giữ như tài liệu (chỉ chạy `llm-checked` khi có LLM trong vòng đo thật), hoặc cho `scan_breadth` chạy tất định như `source_host_breadth`.

## 6. Việc cho người khác

| Ai | Việc |
|---|---|
| Dương | #142: duyệt lại; sửa template `auth_failures_before_on_host` theo mục 5 (a)–(c); xác nhận `authentication_failed` của sshd 5710 / 5712 / 5716 / 5720 trên log thật ngoài dev / validation. |
| Hạnh | Task 2.7: sweep dev + eval dev trên nhánh này, đối chiếu NEEDS_EVIDENCE (18/89), số BTP / TP từng dòng, không có cụm sai chiều. Task 4.3: chạy lại baseline với policy v3 (số v2 không so được). |
| Quân | Task 6.5: UI chi tiết cụm hiện slot `source_host_breadth` và `auth_failures_before_session`; ô R25 mới hiển thị đúng. |
