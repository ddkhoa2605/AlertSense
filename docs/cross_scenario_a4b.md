# A4b: context chưa phê duyệt không tham gia quyết định đóng — số đo (04/12)

Cấu hình D (tất định, không LLM), `--scope all`, `--classifier off`. Mốc so sánh là bản **local** sau A2, cùng máy,
cùng normalized, cùng nhãn. Đây **chưa phải R0**.

## Thay đổi

| Chỗ | Trước | Sau |
|---|---|---|
| `config/allowlist.yaml` | mọi mục đều được tin | mỗi mục có `assurance` (OBSERVED, INFERRED, AUTHORIZED) và `provenance`; chỉ AUTHORIZED (bắt buộc có `provenance`) được dùng để loại blocker. Cả ba mục hiện có là INFERRED |
| Mirror APT | khớp Host + `dst_ip` là nhiễu | `allowlisted_mirror` chỉ trả mục AUTHORIZED; `matching_mirror` chỉ để đọc / đo |
| Miền DNS | mục trong file là được duyệt | `approved_dns_domains` chỉ trả mục AUTHORIZED |
| Resolver | vai trò suy từ tên host là đủ | cần dòng CMDB `assurance=AUTHORIZED`, `authorized_role=dns_resolver`, có `provenance`. Vai trò suy từ tên cho ra "không biết" |

Không thêm tín hiệu attention. Alert APT chưa phê duyệt trong cụm vẫn cho `cluster_unverified_noise=FOUND` /
`apt_in_cluster_explained=NOT_ALL_APPROVED`.

## Kết quả

| | dev trước | dev sau | val trước | val sau |
|---|---:|---:|---:|---:|
| NEEDS_EVIDENCE trên cụm có nhãn | 3.779 / 5.039 (75,0%) | 4.126 / 5.039 (81,9%) | 49 / 75 | 49 / 75 |
| Gợi ý đóng trên benign | 1.211 / 4.983 | 864 / 4.983 | 6 / 50 | 6 / 50 |
| Recall TP trên attack | 48 / 56 | 48 / 56 | 20 / 25 | 20 / 25 |
| Attack bị gợi ý đóng | 0 | 0 | 0 | 0 |
| Gợi ý đóng, mọi cụm | 1.211 | 864 | 280 | 278 |

## Cụm đổi quyết định

| Family | Trước → sau | dev | val | Nguyên nhân |
|---|---|---:|---:|---|
| tls_noise | BTP đóng → NE | 343 (benign) | 0 | alert APT quanh cụm thành blocker (`related_ip_activity: FOUND`, loại BACKGROUND_ONLY) |
| infra_noise | BTP đóng → NE | 4 (benign) | 2 (không nhãn) | APT trong và quanh cụm chưa được phê duyệt |

- Còn lại 44 cụm `tls_noise` và 12 cụm `web_scan` được gợi ý đóng trên dev; `infra_noise` mất toàn bộ đường đóng.
- Không cụm nào đổi nhãn theo hướng khác; hàng suppression và TP không đổi.
- Không đo được thay đổi mức attention: harness chưa ghi trường này (A1b, Hạnh).

## Phần resolver và miền DNS

Các lần đo ở trên bỏ qua `data/private/cmdb_hosts_dev.csv` vì file local còn thẻ `context-v1`. Đo lại A2 và A4b với
danh sách host dựng mới (`context-v2`, dev): kết quả từng cụm so sánh giống bảng trên (dev đổi 347, val 2), và A2 có
hay không có danh sách này cho kết quả như nhau. Trên dev / val, thay đổi ở resolver và miền DNS không đổi cụm nào.

## Rủi ro còn lại

`NOISE_SIGNATURE_PATTERNS` (hai chữ ký TLS invalid) vẫn loại alert khỏi blocker chỉ theo chữ ký. Đợt A không đổi.

## Cần người xác nhận

| Ai | Việc |
|---|---|
| Khoa | có mục nào đủ căn cứ để nâng lên AUTHORIZED không (ai phê duyệt, ghi vào `provenance`); hiện không mục nào được nâng |
| Quân | `config/allowlist.yaml`: trường mới `assurance`, `provenance` |
| Dương | `allowlisted_mirror` / `matching_mirror`, ba cột CMDB tuỳ chọn trong `src/context/cmdb.py` |

## Sau review Codex (04/12)

| Phát hiện | Xử lý |
|---|---|
| `load_mirrors` đệm theo đường dẫn nên thu hồi phê duyệt không có hiệu lực | sửa: đọc mỗi lần gọi, đệm theo nội dung; không đọc được thì rỗng |
| Khóa YAML hay cột CSV lặp: giá trị sau đè giá trị trước, `AUTHORIZED` mâu thuẫn được nhận | sửa: cả hai ném lỗi |

Đo lại trên bản cuối: dự đoán dev và val không đổi cụm nào. Codex: AGREE.
