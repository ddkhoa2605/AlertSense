Soạn nháp policy cho family `{{family}}`.

## Rule trong family

{{rules}}

## Dữ kiện trên tập dev

Nhãn `MALICIOUS` / `BENIGN` là nhãn L1 của cụm. Dòng "số alert CÓ giá trị ở từng trường" là số đếm trên alert thật sau chuẩn hoá: trường gần 0 là trường **rỗng**, đừng viết câu hỏi dựa vào nó.

{{facts}}

## Query template dùng được

{{templates}}

## Placeholder dùng được cho `params`

Chỉ các chuỗi sau, viết nguyên văn. Ngoài danh sách này, `value` phải là hằng số không bắt đầu bằng `$`.

{{placeholders}}

Bốn trường `full_log`, `url`, `user_agent`, `command_line` **không có** trong danh sách: kẻ tấn công kiểm soát nội dung chúng nên chúng không được làm tham số query (R7).

## Việc cần làm

Soạn nháp gồm: `description`, `questions`, `slots`, `decisive_slots`, `entailment`. Theo đúng các quy tắc đã nêu, và chỉ dựa trên số liệu ở trên.
