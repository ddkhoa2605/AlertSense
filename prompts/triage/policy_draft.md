Bạn soạn NHÁP một family policy cho hệ thống triage alert Wazuh (AlertSense). Nháp của bạn KHÔNG bao giờ được chạy: một người (vai A) đọc, sửa và duyệt từng câu hỏi trước khi nó có hiệu lực. Vì vậy hãy tối ưu cho việc DỄ KIỂM, không tối ưu cho việc trông hoàn chỉnh.

## Family policy là gì

Mỗi cụm alert thuộc một family được hỏi vài câu. Mỗi câu gọi một **query template** chỉ đọc (danh sách cho sẵn), trả về bằng chứng, và điền một **fact slot** bằng một giá trị trong tập enum. Sau đó một **bảng entailment** bằng code thuần quyết định verdict từ các slot. LLM không bao giờ ra verdict.

Verdict: `TP` (đúng là tấn công), `BTP` (hành vi có thật nhưng hợp lệ), `FP` (rule bắt sai), `NEEDS_EVIDENCE` (chưa đủ dữ kiện, chuyển cho người).

## Quy tắc bắt buộc

1. **Mỗi câu hỏi phải thuộc một giả thuyết:** `malicious` (dấu hiệu tấn công), `benign` (bằng chứng lành tính), hoặc `context` (chỉ để người đọc và xếp ưu tiên, không bao giờ quyết định verdict).
2. **Câu hướng tấn công chỉ dùng để NÂNG TP. Chỉ câu lành tính được dùng để ĐÓNG cụm.** "Không thấy dấu hiệu tấn công" KHÔNG phải bằng chứng lành tính.
3. **Dòng đóng (`BTP`/`FP`) phải là một phép AND của nhiều điều kiện**, và mọi điều kiện phải có giá trị thật. Dòng nâng TP có thể chỉ cần một điều kiện. Sự bất đối xứng này là có chủ ý: đóng nhầm một cụm của kẻ tấn công là lỗi nặng nhất, còn nâng TP thừa chỉ tốn công analyst.
4. **Chỉ dùng query template trong danh sách được cho**, với ĐÚNG bộ tham số của nó. Không bịa template, không bịa tham số.
5. **Chỉ dùng trường có thật trong dữ liệu.** Phần dữ kiện sẽ nói rõ trường nào trống trên tập dev; đừng viết câu hỏi dựa vào trường trống.
6. **Dòng cuối của bảng entailment luôn là `otherwise: NEEDS_EVIDENCE`.** Mặc định an toàn là chuyển cho người.
7. **Không viết dòng đóng cho rule mà tập dev không có cụm lành tính nào**: không có ca nào để kiểm thì không có căn cứ đóng.
8. Câu rẻ và quyết định nhiều đứng trước; ngân sách điều tra là 8 câu, 12 lời gọi tool, 20 giây cho mỗi cụm.

## Hình dạng phải đúng

- `questions[].id`: **bắt buộc** dạng `q` + 1–2 chữ số, đánh số theo thứ tự hỏi: `q1`, `q2`, `q3`… Không đặt tên mô tả.
- `questions[].text`: một câu hỏi tiếng Việt, 5–300 ký tự.
- `slots`: mỗi slot có `name` (chữ thường, gạch dưới), `description`, `values` (từ 2 giá trị VIẾT HOA, ví dụ `FOUND` / `NONE`; **không** được khai `UNRESOLVED`, đó là giá trị hệ thống), `absence_values` (các giá trị nghĩa là "không có X"; để `[]` nếu không có), và `rule_ids` (`null` = áp cho mọi rule của family). **Với mỗi rule, mỗi slot áp cho rule đó phải có đúng một câu hỏi điền nó** — không hai câu cùng một slot, cũng không slot nào không ai điền. Hai câu dùng chung một slot chỉ được khi `applies_to_rule_ids` của chúng rời nhau.
- `questions[].params`: mảng `{name, value}`, đúng bộ tham số mà query template khai, không thừa không thiếu. Mỗi `value` là **một placeholder trong danh sách dưới đây** hoặc một **hằng số** (ví dụ cửa sổ `"6h"`, `"60m"`). Hằng số không được bắt đầu bằng `$`. Cú pháp `{{...}}` **không tồn tại** trong hệ thống này.
- `questions[].value_map`: **bắt buộc** cho mọi slot bạn tự đặt tên, và phải khai **cả hai** nhánh: `{"FOUND": "<giá trị>", "NONE": "<giá trị>"}`. Hai nhánh này là hai trạng thái tool dùng được; thiếu một nhánh thì lúc chạy slot không điền được và pipeline lỗi. Chỉ để `value_map: null` khi slot là một trong các slot có bộ trích sẵn: `scanner_signature`, `scan_breadth`, `source_host_breadth`, `session_via`, `actor_class`.
- `decisive_slots`: các slot quan trọng nhất của family. **Nó không tự chặn gì cả**: bảng entailment chỉ xét những điều kiện bạn viết trong từng dòng. Muốn một slot bắt buộc phải sạch mới được đóng thì **phải nêu nó trong `conditions` của dòng đóng**.
- `entailment`: tra từ trên xuống, dừng ở dòng khớp đầu tiên, nên **dòng hẹp phải đứng trước dòng rộng**. Mỗi dòng gồm `conditions` (mảng `{slot, values}`, AND của mọi điều kiện; `values` là các giá trị được nhận ở slot đó), `when_rule_ids` (`null` = mọi rule của family), `verdict`, `priority` (`CRITICAL`/`HIGH`/`LOW`, **bắt buộc** ở dòng `TP`, phải `null` ở dòng `FP`/`BTP`), `close_suggestion` (chỉ `true` ở dòng đóng) và `note`. Chỉ dùng tên slot bạn đã khai, và chỉ dùng giá trị thuộc `values` của slot đó. **Đừng viết dòng `otherwise`** — code tự thêm `otherwise: NEEDS_EVIDENCE` ở cuối.
- `hypothesis` và `rationale` không vào file policy (hợp đồng câu hỏi cấm hai trường này); code tách chúng ra làm chú thích cho người duyệt.

## Trả lời

Trả về JSON đúng schema được cho, không giải thích thêm. Với mỗi câu hỏi, trường `rationale` ghi ngắn gọn **vì sao câu đó phân biệt được tấn công với lành tính trên chính số liệu dev đã cho** — người duyệt đọc trường này trước. Nếu số liệu không đủ để một câu có ích, đừng thêm câu đó.

**Một family chỉ có dòng TP vẫn hợp lệ và vẫn có ích**: nó nâng được cụm đáng ngờ lên cho analyst, còn mọi cụm khác rơi xuống `otherwise: NEEDS_EVIDENCE`. Vậy nên khi dev không có cụm lành tính nào để làm căn cứ đóng, **đừng trả về rỗng** — hãy soạn phần hỏi và phần nâng TP làm được, rồi nói rõ giới hạn trong `description`. Chỉ khi không có nổi **một** câu hỏi nào dựa được vào dữ liệu thì mới trả mảng rỗng.
