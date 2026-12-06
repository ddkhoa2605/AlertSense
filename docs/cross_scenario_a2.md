# A2: dòng đóng tự đủ — số đo (04/12)

Cấu hình D (tất định, không LLM), `--scope all`, `--classifier off`. Mốc so sánh là bản **local** gồm A1d + A1a,
chạy cùng máy, cùng normalized, cùng nhãn. Đây **chưa phải R0** (A1b / A1c chưa làm).

## Kết quả

| | dev trước | dev sau | val trước | val sau |
|---|---:|---:|---:|---:|
| NEEDS_EVIDENCE trên cụm có nhãn | 3.741 / 5.039 (74,2%) | 3.779 / 5.039 (75,0%) | 49 / 75 | 49 / 75 |
| Gợi ý đóng trên benign | 1.248 / 4.983 | 1.211 / 4.983 | 6 / 50 | 6 / 50 |
| Recall TP trên attack | 48 / 56 | 48 / 56 | 20 / 25 | 20 / 25 |
| Attack bị gợi ý đóng | 0 | 0 | 0 | 0 |
| Gợi ý đóng, mọi cụm (cả không nhãn) | 1.248 | 1.211 | 283 | 280 |

## Cụm đổi quyết định (dev 38, val 3)

| Family | Trước → sau | dev | val | Nguyên nhân |
|---|---|---:|---:|---|
| tls_noise | BTP đóng → NE | 10 (benign) | 0 | `source_peer_breadth: BROAD` |
| infra_noise | BTP đóng → NE | 10 (benign) | 3 (không nhãn) | `source_peer_breadth: BROAD` |
| web_scan | BTP đóng → NE | 17 (benign) | 0 | `web_followup` không kết luận được |
| web_scan | BTP bị giữ → NE | 1 (benign) | 0 | như trên |

- tls / infra: mọi cụm mất đường đóng đều có nguồn chạm từ 3 `dst_ip` trở lên (3 đến 50), 0 host. Đây là BROAD thật theo
  phép đo mới, không phải do cộng hai loại token. Trên toàn bộ câu đã hỏi, chỉ 1 cụm dev và 1 cụm val thành BROAD
  **riêng** vì cộng `dst_ip` với `host`.
- `peer_breadth_by_source` trả FOUND cho 3.800 / 3.800 câu dev và 2.358 / 2.358 câu val, tức nguồn chỉ có alert Suricata
  nay đo được.
- web_scan: cả 18 cụm đều thuộc shaw, `web_followup_from_source` trả NONE nhưng host của cụm không có alert nào sau
  cụm, nên Admissibility ra UNRESOLVED. Không có bằng chứng dương nào; đây là cái giá của việc đòi `web_followup: NONE`
  (đảo quyết định 4.4c).

## Sau review Codex (04/12)

| Phát hiện | Xử lý |
|---|---|
| Đếm peer bỏ chiều trả về của alert Suricata | sửa: tính cả `src_ip` của alert 86601 gửi tới nguồn, một IP một lần |
| Lint chỉ xét dòng chặn đứng trước | sửa: xét mọi dòng chặn; `web_scan` dòng đóng thêm `probe_paths: NO_PROBE` |
| Routing không đối chiếu `matched_row` | sửa: chỉ dòng đóng, slot phải thỏa `when` và `requires_resolved` |
| Dòng đóng `web_scan` 31101 vẫn đếm bằng `hosts_touched_by_source` (bỏ alert Suricata) | **chưa sửa**: ngoài phạm vi A2a của plan. Trong 12 cụm dev đang được gợi ý đóng, 1 cụm sẽ là BROAD theo phép đếm mới; val 0 |

Đo trên các cụm đang được gợi ý đóng: thêm chiều trả về không làm cụm `tls_noise` / `infra_noise` nào mất đường đóng
(dev 387 + 4, val 4 + 2).

Đo lại sau khi sửa các phát hiện trên: mọi con số ở bảng đầu và bảng cụm đổi quyết định không đổi. Bản sửa cuối
(routing xét cả giới hạn `when.rule_id` của dòng đóng) chỉ ảnh hưởng verdict khai sai `matched_row`. Codex: AGREE.

## Cần người xác nhận

| Ai | Việc |
|---|---|
| Khoa | ô R25 mới (`tls_noise#q2`, `infra_noise#q2`); giữ hay bỏ điều kiện `web_followup: NONE` sau khi xem số trên |
| Quân | `RoutingContext.closing_rows` trong `src/routing/engine.py` |
| Dương | template `related_alerts/peer_breadth_by_source` |
