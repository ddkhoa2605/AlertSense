# A4: tắt suppression 52507 / 80730 — số đo (04/12)

Chỉ đo trên bản chép tạm; **`config/suppression.yaml` và `NOISE_RULE_IDS` chưa đổi**. Mốc so sánh là bản sau A4b.
Tắt suppression được mô phỏng bằng cách bỏ dấu `suppression` trên các cụm đã gom.

## Bước 1: tắt hai rule suppression

| | dev trước | dev sau | val trước | val sau |
|---|---:|---:|---:|---:|
| NEEDS_EVIDENCE trên cụm có nhãn | 4.126 / 5.039 (81,9%) | 4.934 / 5.039 (97,9%) | 49 / 75 | 55 / 75 |
| Gợi ý đóng trên benign (gồm suppression) | 864 | 56 | 6 | 0 |
| Recall TP trên attack | 48 / 56 | 48 / 56 | 20 / 25 | 20 / 25 |
| Attack bị đóng | 0 | 0 | 0 | 0 |
| Benign ra TP | 0 | 0 | 0 | 0 |

| Cụm đổi | dev | val |
|---|---:|---:|
| 52507: FP suppression → NE tier 2 | 801 (benign) | 273 (5 benign, 268 không nhãn) |
| 80730: FP suppression → NE tier 2 | 7 (benign) | 1 (benign) |

Các cụm này đi nhánh template chung, ra NE, không có priority.

## Bước 2: bỏ thêm `NOISE_RULE_IDS` khỏi `is_known_noise`

0 cụm đổi verdict, route hay slot. Alert 52507 / 80730 không có `src_ip` / `dst_ip` (dev 2.095 alert, val 764), nên
các câu hỏi theo IP hiện có không bao giờ thấy chúng. Thay đổi chỉ có tác dụng khi có truy hồi theo host.

## Bước 3: tổng hợp

- Hàng đợi tier 2 tăng 808 cụm trên dev (+20% so với 4.175 cụm tier 2 hiện tại) và 274 cụm trên val.
- Không đổi khả năng phát hiện attack; trên nhãn hiện có suppression không đóng cụm attack nào.
- Mức attention chưa đo được (harness chưa ghi, A1b).

## Cần người dùng quyết

| Phương án | Được | Mất |
|---|---|---|
| Giữ nguyên, ghi vào risk accepted (đề xuất) | giữ 808 cụm dev không vào hàng đợi | suppression vẫn chọn theo rule ID, chưa kiểm nội dung từng alert |
| Merge A4 | không còn đóng theo rule ID | NE dev lên 97,9%, đóng benign dev còn 56 |

Chủ A4 theo plan là Quân; bật lại bằng predicate theo nội dung là việc đợt B.
