# B-Relation v1: định nghĩa chốt trước khi audit (R1)

Ngày chốt: 04/12/2026, trước freeze (08/12) và trước khi mở test (09/12). Người viết: Khoa. **Chờ Dương review** (mục 9).

Tài liệu này chỉ chốt định nghĩa. Không đổi code, policy, câu hỏi hay verdict. Chưa có số đo nào của R1.

## 1. Bài toán và nguyên tắc

Slot `related_ip_activity` hỏi: mọi IP của cụm có alert nào ngoài nhiễu đã biết trong ±6 giờ không. Một giá trị `FOUND` gộp cùng flow, cùng endpoint, máy dùng chung và trùng IP tình cờ.

B-Relation giữ ±6 giờ để lấy bối cảnh và phân loại từng alert chặn (blocker).

**Bỏ một blocker không liên quan không chứng minh cụm benign.** "Không thấy liên kết trực tiếp" chỉ nói về các khóa hiện có.

Phạm vi: audit trên 3 family có slot này (`tls_noise`, `infra_noise`, `suricata_mixed`); gate và đường đóng nếu có chỉ cho `tls_noise`. Mọi chỗ đối chiếu theo tên slot, không theo số câu hỏi.

## 2. Phơi nhiễm dữ liệu

| Split | Đã dùng để viết tài liệu này |
|---|---|
| dev (`russellmitchell`, `shaw`) | danh sách rule và chữ ký, số alert theo trường, mô phỏng blocker theo IP |
| val (`santos`) | một số thống kê đã xem trong đợt A; vì vậy val không phải holdout độc lập cho B-Relation |
| test | không mở |

## 3. Chuẩn hóa khóa

| Khóa | Định nghĩa |
|---|---|
| Flow | `(scenario, host, flow_id)`, chỉ khi cả hai phía có `flow_id` khác null và khác rỗng; với alert Suricata, `host` là cảm biến. Cả hai alert nằm trong cửa sổ truy hồi. Normalized không có thời điểm đầu / cuối flow nên không tách được `flow_id` bị dùng lại; gộp nhầm chỉ làm giữ NE |
| Session | `(scenario, host, auth_session)`, chỉ khi cả hai phía có giá trị. Giá trị null không tách, không nối |
| Vai server | cổng dịch vụ là cổng ≤ 1023 hoặc thuộc {3306, 3389, 5432, 8080, 8443}. Đúng một trong `src_port` / `dst_port` thỏa thì phía đó là server (alert ghi chiều ngược được đảo lại). Cả hai hoặc không cổng nào thỏa, hoặc thiếu cổng: không xác định |

Chưa có `proto` và `community_id` trong normalized. Thêm `proto` là đổi hợp đồng R46, không làm trong R1.

## 4. Quan hệ giữa blocker và cụm

Tính cho từng blocker, xét theo thứ tự. Không nối bắc cầu, không gộp blocker. "Cụm" là tập alert của chính cụm.

| Quan hệ | Điều kiện |
|---|---|
| `SAME_FLOW` | trùng khóa flow với ít nhất một alert của cụm |
| `SAME_SESSION` | trùng khóa session với ít nhất một alert của cụm |
| `UNRESOLVED` | blocker, hoặc **bất kỳ** alert nào của cụm, thiếu IP một đầu hay không xác định được vai server; hoặc ánh xạ host↔IP (nếu phải dùng) mơ hồ |
| `SAME_ENDPOINT_CONTEXT` | cùng cặp IP với một alert của cụm; hoặc cùng client và cùng server; hoặc cổng dịch vụ của blocker có trong tập cổng dịch vụ của cụm; hoặc chung cả hai đầu với tập IP của cụm |
| `NO_DIRECT_LINK_OBSERVED` | còn lại: đủ IP và vai ở cả hai phía, chỉ chung một đầu với cụm, đầu kia không thuộc tập IP của cụm, cổng dịch vụ khác mọi cổng dịch vụ của cụm |

Đầu chung có vai trò hạ tầng được ghi thêm `shared_infra` kèm mức assurance, chỉ để đọc. Vai trò hạ tầng không giải thích hoạt động.

## 5. Lớp hoạt động của blocker

Xét theo thứ tự, độc lập với quan hệ.

| Lớp | Điều kiện |
|---|---|
| `ATTACK_SIGN` | bất kỳ: `is_scan_alert` đúng; `rule.groups` có `attack`, `recon`, `web_scan` hoặc `authentication_failures`; chữ ký Suricata bắt đầu bằng `ET SCAN`, `ET EXPLOIT`, `ET EXPLOIT_KIT`, `ET MALWARE`, `ET TROJAN`, `ET WORM`, `ET ATTACK_RESPONSE`, `ET WEB_SERVER`, `ET WEB_SPECIFIC_APPS` hoặc `ET CURRENT_EVENTS` |
| `SUSPICIOUS_DNS` | alert DNS (chữ ký thuộc `DNS_TLD_SIGNATURES` hoặc `GA_SIGNATURES`) và bất kỳ: (a) có `rrtype` ngoài {A, AAAA}; (b) quanh cụm có > 20 alert DNS chặn hoặc > 6 tên phân biệt; (c) có tên dài > 100 ký tự hoặc nhãn dài > 32 ký tự; (d) chữ ký thuộc `GA_SIGNATURES` (tên chữ ký nói là đáng ngờ) |
| `TELEMETRY_MISSING` | alert DNS có danh sách tên hoặc kiểu bị thiếu hay rỗng, hai list lệch độ dài, tên không phải chuỗi, hoặc `dns_queries_status` khác `COMPLETE` |
| `EXPLAINED` | `allowlisted_mirror` hoặc `explain_dns_blockers` trả giải thích từ nguồn `AUTHORIZED`, dùng đúng hàm hiện có |
| `BACKGROUND` | `blocker_class` = `BACKGROUND` và chưa rơi vào các lớp trên |
| `UNCLASSIFIED` | còn lại |

Tên được chuẩn hóa như `_dns_name` trong `src/tools/allowlist.py` (chữ thường, bỏ đúng một dấu chấm cuối) trước khi đếm tên phân biệt và đo độ dài.

Ngưỡng của (b) và (c) lấy nguyên giá trị đã có trong `src/tools/allowlist.py` (20, 6, 32, 100) nhưng **phạm vi khác**: code áp 6 tên cho từng mục allowlist và đo hình dạng tên theo miền đã duyệt; ở đây áp cho mọi miền quanh cụm. Không chỉnh ngưỡng sau khi thấy số R1. Exfil ít truy vấn, kiểu A / AAAA, tên ngắn vẫn qua được: rủi ro còn lại.

`ATTACK_SIGN` lập theo ngữ nghĩa rule và nhóm rule. N chỉ nhận blocker lớp `BACKGROUND` (DNS TLD, APT). Trên dev, mọi alert 86601 có `rule.groups` = {`ids`, `suricata`} và không chữ ký nền nào khớp tiền tố hay `is_scan_alert`, nên danh sách này chỉ quyết định cụm bị loại được báo ở dòng nào. Điều đó phụ thuộc dữ liệu: audit đếm số alert chữ ký nền bị xếp `ATTACK_SIGN` và dừng nếu khác 0.

## 6. Waterfall

Quần thể: cụm `NEEDS_EVIDENCE` trong R0 (`AIT_ADS_ONLY`) của 3 family. Mỗi cụm thuộc đúng một dòng, xét từ trên xuống. Blocker `EXPLAINED` coi như đã giải quyết ở dòng 3–6 và 8–9.

| # | Điều kiện | Tầng |
|---|---|---|
| 1 | slot `related_ip_activity` không chạy được (cửa sổ, thiếu IP) | T4 telemetry |
| 2 | điều kiện riêng của cụm trong dòng đóng của family không đạt (`tls_noise`: `cluster_unexplained_alerts` NONE, `cluster_signatures` TLS_INVALID_ONLY, `source_peer_breadth` NARROW) | T4 |
| 3 | có blocker `ATTACK_SIGN` | T4 attack |
| 4 | có blocker `SUSPICIOUS_DNS` | T4 DNS đáng ngờ |
| 5 | có blocker `SAME_FLOW` hoặc `SAME_SESSION` | T4 liên kết trực tiếp |
| 6 | có blocker quan hệ `UNRESOLVED` hoặc lớp `TELEMETRY_MISSING` | T4 telemetry |
| 7 | mọi blocker `EXPLAINED` | T1: chạy lại dòng đóng thật của family. `tls_noise` khớp dòng đóng thứ hai thì điều tra vì sao R0 không đóng; hai family kia ghi "cần đổi luật family" |
| 8 | mọi blocker còn lại là `NO_DIRECT_LINK_OBSERVED` và `BACKGROUND` | TR |
| 9 | còn lại | T3, giữ NE |

### Cột phụ `T2_repo` (what-if, chỉ `tls_noise`)

Chốt 04/12 (Khoa), trước khi có bất kỳ số R1 nào.

| Mục | Định nghĩa |
|---|---|
| Ứng viên phê duyệt | chỉ các mirror, miền DNS và resolver **đã khai báo trong `config/allowlist.yaml` của phiên bản baseline R0** mà `assurance` khác `AUTHORIZED` |
| Không được làm | tạo ứng viên mới từ hostname, domain hay IP quan sát trong alert; coi what-if là cấp quyền `AUTHORIZED` |
| Thuộc `T2_repo` | giả định mọi ứng viên trên được duyệt thì một dòng đóng **hiện có** của family khớp |
| Khoá trước khi audit | danh sách ứng viên và sha256 của allowlist ghi ở `docs/b_relation_t2_lock.json`; audit dừng nếu allowlist hoặc danh sách lệch |

Allowlist hiện tại không có mục khai báo resolver, nên tập resolver ứng viên **rỗng**. Dòng đóng qua giải thích DNS đòi resolver được duyệt, vì vậy cụm cần giải thích DNS không thuộc `T2_repo`.

Báo riêng `TR_total`, `T2_repo`, `TR ∩ T2_repo` và `N = |TR \ T2_repo|`; không cộng các số này vào nhau.

Điều kiện dừng: cụm có slot `FOUND` trong R0 mà audit không tìm thấy blocker nào.

## 7. Số đo phải xuất

| Bảng | Nội dung (theo scenario × family) |
|---|---|
| `relation_capability` | blocker có đủ cặp IP; xác định được vai server; so được flow; so được session; ánh xạ host↔IP xác minh / mơ hồ / không có; DNS đủ truy vấn / không |
| waterfall | số cụm mỗi dòng; benign / attack có nhãn (chỉ báo cáo) |
| tiền lọc | số attack có nhãn **đạt** mọi điều kiện riêng của cụm (tức đi qua được dòng 2) của từng family |
| phân bố | quan hệ × lớp; khoảng cách thời gian blocker–cụm theo quan hệ (≤ 10 phút, ≤ 1 giờ, ≤ 6 giờ), không dùng để chọn ngưỡng |
| từng cụm | cluster ID, dòng, source alert ID |

"Truy hồi đủ" (đã đọc hết snapshot) khác "telemetry đủ" (quan sát được hoạt động thực của client). Audit chỉ khẳng định được vế đầu.

## 8. Gate (trên dev, chỉ `tls_noise`)

N = |TR \ T2_repo| trên cụm `tls_noise` NE (mục 6).

| Gate | Điều kiện |
|---|---|
| G1 hiệu quả | N ≥ 250, báo theo từng scenario dev; 50–249 người dùng quyết; < 50 dừng |
| G2 coverage | cụm chỉ vào TR khi mọi blocker đủ trường; nếu quá nửa số cặp (cụm, blocker) của `tls_noise` NE là `UNRESOLVED` thì dừng để đánh giá lại dữ liệu (báo kèm số theo alert phân biệt) |
| G3 an toàn có nhãn | 0 attack có nhãn trong TR; nêu số attack đạt tiền lọc, nếu gần 0 thì nói G3 ít thông tin |
| G4 phản ví dụ | fixture tự dựng: TLS C2 + DNS exfil cùng client; attack khác flow cùng host; attack nhiều bước trong ±6 giờ; blocker thiếu dữ liệu; DNS exfil ít truy vấn. Ghi mỗi ca rơi dòng nào; ca rơi TR là rủi ro còn lại |
| G5 rà tay | 30 cụm TR đầu tiên theo thứ tự `sha256(cluster_id)` (ít hơn thì tất cả), đọc raw evidence |
| G6 sản phẩm | chọn A (đóng đòi giải thích benign độc lập; TR không đóng) hoặc B (`closure_basis: DETECTOR_TUNING`, `tuning_reason: NO_DIRECT_LINK_OBSERVED`, analyst xác nhận, báo tách) |

R2 (shadow) cần G1–G5. Đường đóng mới (R3) cần thêm G6.

Ablation ở R4: C0 slot ±6 giờ hiện tại; C1 cửa sổ ±1 giờ và ±10 phút, vẫn theo IP; C2 quan hệ mục 4, truy hồi ±6 giờ, không consumer; C3 C2 và consumer (nếu duyệt). Blocker mà C1 bỏ mất so với C0 được báo thành số chẩn đoán.

## 9. Cần người khác xác nhận

| Ai | Việc |
|---|---|
| Dương | mục 3 (khóa flow, quy tắc vai server), mục 5 (danh sách `ATTACK_SIGN`, ngưỡng (b) (c)) trước khi chạy val; có thêm `proto` vào normalize không |
| Hạnh | R0 trên dữ liệu đã khoá; `compare` từ chối so khác chế độ context |
| Quân | routing đọc `closure_basis` / `tuning_reason` nếu G6 chọn B |
| Chủ hạ tầng | mirror, miền đã khai báo nào duyệt được (cột `T2_repo`); resolver nào cần khai báo |

Sửa định nghĩa sau khi đã thấy số R1 thì tăng version (`blocker_relation_v2`), ghi lý do và báo cả hai.
