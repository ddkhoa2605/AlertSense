# A7: tinh chỉnh detector TLS — kết quả bước 1, độ phủ ánh xạ host ↔ IP (04/12)

> A7 thuộc đợt B (chốt 04/12). Code bước 1 (`build_cmdb --scenarios`) không nằm trong PR đợt A; nó ở nhánh `Khoa_A7_step1`.

> **Đính chính 04/12:** kết luận dưới đây chỉ đúng với cách dựng ánh xạ đòi hostname. Phần lớn client santos là
> `agent.ip` của agent chỉ gửi log Suricata. Xem `docs/cross_scenario_ne_audit.md` mục 3.

**Kết luận (theo luật ánh xạ của plan v11): A7 không qua được gate bật cờ.** Không máy client nào của cụm TLS trên santos
(và shaw) ánh xạ được sang host, nên số ứng viên được đánh giá trên val bằng 0. Plan quy định gate rỗng không được
tính là đạt. Phần còn lại của A7 (hồ sơ TLS, record suy diễn, verifier, `blocker_relation`, row gợi ý đóng) **chưa làm**.

## Độ phủ

Ánh xạ dựng bằng `python -m src.context.build_cmdb --raw-dir data/ait_ads --scenarios russellmitchell shaw santos`:
`agent.ip` của alert không phải Suricata, host từ `predecoder` / `agent_ip_map`, bỏ tên chung và IP nhiều chủ.
sha256 bản đã đo: `2411890986d926891257858bdf3ffabc100ba3f8481633b9f710bda3b9ca3546` (file ở `data/private/`, không commit; token phụ thuộc key).

Cụm TLS-only (mọi alert mang hai chữ ký TLS invalid), đầu client là phía không ở cổng 443:

| Scenario | Host có IP | Cụm có client ánh xạ được | Cụm không ánh xạ được | Vai không xác định | Client phân biệt (ánh xạ được) |
|---|---:|---:|---:|---:|---:|
| russellmitchell | 10 / 10 | 332 | 843 | 8 | 3 (2) |
| shaw | 6 / 6 | 0 | 2.525 | 7 | 2 (0) |
| santos | 7 / 7 | 0 | 2.324 | 15 | 3 (0) |

Mọi host trong inventory đều có IP, nhưng phần lớn kết nối TLS đi từ một giao diện mạng khác với `agent.ip`. AIT-ADS
không có trường nào trong alert nối giao diện đó với host. Suy ra từ tên hay từ hành vi là context INFERRED, không được
dùng để đóng (nguyên tắc 3 của plan).

## Waterfall dev (mô phỏng chỉ đọc, chưa qua pipeline)

Cụm khớp hồ sơ TLS (cổng 443, có SNI, JA3 tương thích 1.3, `version=UNDETERMINED`), mỗi cụm một dòng, xét từ trên xuống:

| Bước chặn | russellmitchell | shaw | Cụm attack |
|---|---:|---:|---:|
| Tất cả cụm khớp hồ sơ | 1.175 | 2.525 | 0 |
| Nguồn BROAD | 65 | 54 | 0 |
| Có blocker ngoài lớp nền DNS / APT | 453 | 984 | 0 |
| Client không ánh xạ được host | 534 | 1.487 | 0 |
| Có alert Wazuh trên host liên quan trong ±6 giờ | 14 | 0 | 0 |
| **Ứng viên: không blocker** | 8 | 0 | 0 |
| **Ứng viên: chỉ DNS / APT do client gửi tới đầu mút thứ ba** | 101 | 0 | 0 |

Ứng viên dev: **109 cụm** (cận trên, chưa qua verifier và routing), so với cận trên 2.144 trong plan khi chỉ xét blocker
theo IP. Nếu bật được, NE dev sẽ giảm nhiều nhất khoảng 2 điểm phần trăm (từ 81,9% sau A4b).

## Điều gì cần để A7 có tác dụng

| Phương án | Cần | Ghi chú |
|---|---|---|
| Inventory host ↔ mọi giao diện, do người quản trị môi trường xác nhận | nguồn ngoài AIT-ADS | trái quyết định "Chỉ dùng AIT-ADS" |
| Bỏ yêu cầu truy hồi theo host khi client không ánh xạ được | người dùng quyết | mở đường đóng mà không thấy alert không IP trên máy client; plan hiện cấm |
| Giữ cờ tắt, chuyển A7 sang đợt B | không | đề xuất |

## Cần người xác nhận

| Ai | Việc |
|---|---|
| Khoa | chọn phương án; rà `data/private/cmdb_hosts_a7_review.tsv` |
| Dương | `src/context/build_cmdb.py`: tham số scenario dev / val, bỏ tên chung và IP nhiều chủ |
