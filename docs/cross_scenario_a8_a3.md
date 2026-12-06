# A8 và A3: witness TP cho privilege / suricata_mixed, và bỏ suy luận host-only — số đo (04/12)

Cả hai mục chỉ đo. **Policy chưa đổi**; A3 chờ người dùng duyệt.

## A8: dữ liệu có witness không

| Nhóm ca attack dev | Số cụm | Số phiên tấn công | Kết luận |
|---|---:|---:|---|
| privilege_escalation (đang ra TP CRITICAL) | 9 | 2 (mỗi scenario một) | không có trường nối với hoạt động tấn công xác lập độc lập |
| suricata_mixed (đang NE) | 6, đều `service_scan` | | chỉ có `src_ip`, `flow_id`; không có user, session, process |

Chuỗi 9 cụm privilege ở cả hai scenario: `su` từ tài khoản dịch vụ web (uid 33) trên pts, rồi `sudo` từ thư mục upload
của ứng dụng web (liệt kê quyền, đọc `/etc/shadow`).

| Tín hiệu | Có trong normalized | Cụm attack dev có | Cụm benign dev có |
|---|---|---:|---:|
| `su` từ tài khoản dịch vụ web (5304) | có (`src_user`) | 2 | 0 |
| `sudo` chạy từ thư mục upload của web (5402 / 5403, trường `pwd`) | chỉ trong `full_log` (`PWD=`, `TTY=` giữ nguyên ở cả 5 alert dev), chưa tách thành trường | 3 | 0 |
| Request web của kẻ tấn công nối được với shell đó | không có pid / session; russellmitchell còn một alert 31101 tới một tệp `.php` trong thư mục upload 40 phút trước, shaw không có | | |

- Không đạt điều kiện của plan: không có evidence nối hành vi với hoạt động tấn công xác lập độc lập.
- Hai tín hiệu hành vi không xuất hiện ở cụm benign, nhưng dev **không có cụm benign nào** thuộc 5304 / 5402 / 5403,
  nên khả năng phân biệt chưa đo được. Support là 2 phiên.
- Không xem val để tìm witness.

## A3: bỏ dòng `host_recently_attacked: FOUND → TP CRITICAL` (nhánh mặc định)

Đo trên bản chép tạm (privilege_escalation chỉ còn dòng NE, `decisive_slots` rỗng), so với bản sau A4b.

| | dev trước | dev sau | val trước | val sau |
|---|---:|---:|---:|---:|
| Recall TP trên attack | 48 / 56 | 39 / 56 | 20 / 25 | 15 / 25 |
| TP của privilege_escalation trên attack | 9 / 9 | 0 / 9 | 5 / 5 | 0 / 5 |
| TP trên benign (mọi family) | 0 | 0 | 0 | 0 |
| NEEDS_EVIDENCE | 81,9% | 82,1% | 49 / 75 | 54 / 75 |
| Attack bị gợi ý đóng | 0 | 0 | 0 | 0 |

- Chỉ 9 cụm dev và 5 cụm val đổi, đều MALICIOUS, từ TP CRITICAL sang NE tier 2, không còn priority.
- Trên dữ liệu có nhãn, dòng host-only **không tạo TP sai nào**. Lý do bỏ nó là suy luận không đứng được ở môi trường
  khác, và dev / val hiện không có ca nào chứng minh điều đó bằng số.

## Cần người dùng quyết

| Phương án | Được | Mất |
|---|---|---|
| Giữ dòng host-only, ghi vào risk accepted | giữ 14 TP | admin sudo sau khi nguồn khác quét host vẫn ra TP CRITICAL |
| A3 nhánh mặc định | không còn suy luận host-only | recall TP: dev 85,7% → 69,6%, val 80% → 60% |
| A3 kèm witness hành vi "`su` từ tài khoản dịch vụ web trên pts" | có thể giữ một phần TP | luật đặt theo đúng 2 phiên dev, không có phản ví dụ benign; trái nguyên tắc 7 của plan nếu dùng một mình |

Đề xuất: không merge A3 trước freeze; ghi vào risk accepted và làm witness ở đợt B (cần tách `pwd`, `tty` từ `full_log` thành trường).
