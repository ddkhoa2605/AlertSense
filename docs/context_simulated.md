# CMDB và threat intel giả lập (D1.2, `context-v2`)

Dữ liệu ngữ cảnh cho `asset_lookup`, `blast_radius`, `ti_lookup`. Đây là dữ liệu **giả lập**; báo cáo cuối
phải ghi rõ điều này (đặc tả MVP mục 8, bước 6). Cách dùng: [`context/README.md`](../context/README.md).

So với tag Git `context-v1` (CMDB bảng giả lập và bốn IOC mẫu), v2 dùng quy tắc vai trò host / user
và bổ sung ba IOC từ dev vào snapshot. Chọn v2 để đóng băng bộ ngữ cảnh đã kiểm chứng trên dev;
không coi kết quả đó là kiểm chứng cho validation hoặc test.

## Quyết định

| # | Vấn đề | Chọn | Lý do |
| --- | --- | --- | --- |
| D1 | CMDB giả lập, không mở dữ liệu test | Bảng quy tắc theo mẫu tên host (`context/cmdb_roles.csv`), áp lúc tra cứu lên tên gốc trong mapping store | Quy tắc dùng chung; v2 chỉ kiểm chứng trên host của hai scenario dev. Không khẳng định coverage cho các scenario ngoài dev |
| D2 | `zone` thay cho `subnet` | Vùng giả lập theo vai trò | Không có IP thật của mọi host test; gọi là subnet sẽ gây hiểu sai (review PR #90 mục 6). Zone lấy từ FQDN trong log dev: `intranet.smith…` → `intranet`, `cloud.dmz.smith…` → `dmz` |
| D3 | `blast_radius` đếm gì | Tài sản **khác** cùng zone trong scenario, theo criticality | Không đếm chính host; inventory do tool truyền vào (host phân biệt trong index), không phải danh sách cố định |
| D4 | IOC tấn công và IOC nhiễu, không mở dữ liệu test | Chỉ dùng IOC dev: attack khớp russellmitchell; shaw có IOC nhiễu | TI snapshot là toàn cục, không gắn scenario. Không thể xác nhận yêu cầu 4/8 scenario khi không dùng dữ liệu ngoài dev |
| D5 | Nhãn attack / noise | Giữ trong snapshot để báo cáo, `lookup_ioc` không trả, không đưa vào vector | Agent chỉ thấy `category`, `confidence`, `description` như một feed thật |
| D7 | `asset_lookup(user)` (MVP 6.5) | Bảng quy tắc theo mẫu username (`context/cmdb_user_roles.csv`): `root`, tài khoản dịch vụ, hộp thư `ten.ho`, mặc định là tài khoản cục bộ | Cùng cách với host: chỉnh trên 26 username dev, áp lên tên gốc trong mapping store. Kết quả không trả mẫu quy tắc (mẫu khớp nguyên tên như `root` sẽ làm lộ tên), chỉ có cờ `default_profile` |
| D6 | IP nội bộ trong IOC | Ghi dạng gốc trong file, đổi sang `NET_….x.y` khi nạp bằng key của nhóm | Alert đã qua guard chỉ có IP dạng token; IOC dạng gốc sẽ không bao giờ khớp |

## Resolver DNS giả lập (#181)

Nguồn inventory là `data/private/cmdb_hosts_dev.csv` dựng từ raw dev bằng
`src/context/build_cmdb.py`: liên kết `agent.ip` với hostname qua `predecoder.hostname` / `HostResolver`,
không dùng nhãn hay tần suất DNS. Nguồn vai trò là `context/cmdb_roles.csv` (`*dns*`, `*firewall*`).
Vai trò `network_appliance` được **giả định** là firewall chuyển tiếp DNS theo yêu cầu #181;
chưa kiểm chứng cấu hình DNS của firewall trong tài liệu hạ tầng, nên đây không phải CMDB vận hành.

| Scenario dev | IP token | Kết quả kiểm inventory cục bộ |
| --- | --- | --- |
| russellmitchell | `NET_511B95BF7404.231.254` | `dns_server` → `True` |
| russellmitchell | `NET_780C076D470B.128.1` | `network_appliance` → `True` theo giả định trên |
| shaw | `NET_1BE97790B966.248.1` | Không có bản ghi → `None` |
| shaw | `NET_8507101A3D9D.63.254` | Không có bản ghi → `None` |

Chưa có nguồn độc lập cho hai IP shaw; không suy resolver từ gateway hay lưu lượng DNS. Builder hiện chỉ
đọc dev (phương án b): không có inventory val / test thì `None`, không được lợi từ allowlist.
**Cần Hạnh xác nhận** phương án dữ liệu; không chạy builder trên val / test khi chưa chốt.
Token phụ thuộc key; cần dùng cùng key và mapping khi dựng inventory, ingest và tra cứu.

## IOC trong snapshot

| IOC | Phân loại | Nguồn chọn (dev) |
| --- | --- | --- |
| `192.168.230.122` | attack | Kẻ tấn công russellmitchell: nmap, quét ssh 5706 (`label_definitions.md` ca 1) |
| `172.19.131.174` | attack | Kẻ tấn công russellmitchell: wpscan / dirb, 31101, 31516 |
| `10.70.34.215` | noise | Nguồn đăng nhập sai lành tính ở shaw, nhãn BENIGN (`label_definitions.md` ca 8) |
| 4 IOC TEST-NET / `.example` | 2 attack, 2 noise | Không xuất hiện trong log; mô phỏng phần feed không liên quan môi trường |

## Kiểm chứng (18/11, dev)

Chạy guard trên 69.851 alert dev, nạp snapshot vào Qdrant thật bằng `make context`, tra `src_ip` / `dst_ip`:

| Scenario | Alert khớp IOC attack | Alert khớp IOC noise |
| --- | ---: | ---: |
| russellmitchell | 9.715 | 0 |
| shaw | 0 | 321 |

CMDB: host dev (10 russellmitchell, 11 shaw; có host chung giữa hai scenario) đều khớp một quy tắc cụ thể, không host nào rơi vào dòng
mặc định `*`; 5 host `agent-<ip>` của shaw (chưa phân giải được tên) nhận vai trò `unresolved_agent`.
Nạp lại snapshot giữ nguyên 7 point.

Đối chiếu nhãn L1 (`labels/dev/l1_alerts.csv.gz`): hai IOC attack có mặt trong 7.717 / 7.724 alert tấn công
của russellmitchell (dirb, wpscan, service_scan); IOC noise `10.70.34.215` khớp 321 alert, đều BENIGN.
TI khớp không có nghĩa alert là tấn công: 1.998 alert có IP kẻ tấn công vẫn mang nhãn BENIGN.

Tài khoản: 20 user phân biệt trong `user` / `src_user` / `dst_user` dev đều có hồ sơ (15 `mailbox_user`,
1 `privileged_admin`, 4 tài khoản cục bộ nhận hồ sơ mặc định).

## Giới hạn

- V2 được dựng từ 69.851 alert normalized dev: 27.458 russellmitchell và 42.393 shaw. Hai scenario có
  lần lượt 10 và 11 host; có host chung nên không cộng hai số này thành số host phân biệt.
- NormalizedAlert không giữ `agent.ip`; inventory v2 có HOST token nhưng không có ánh xạ host ↔ IP,
  nên `host_for_ip` chưa được dựng. Cần raw dev để bổ sung phần này.
- Qdrant collection v2 cần được nạp trên máy có Docker/Qdrant đang chạy.
- Validation (santos) không có trên máy dựng, nên chưa có IOC từ santos và chưa đo trên validation.
- Host test có tên khác mọi mẫu dev sẽ nhận hồ sơ mặc định `workstation` / `MEDIUM`; user tương tự
  nhận `local_account` / `HIGH`.
- Normalize tách `www-data:jhall` trong log `su` thành user `www` và `data:jhall` (ghi chú trong
  `src/ingest/normalize.py`), nên `www` nhận hồ sơ tài khoản cục bộ thay vì tài khoản dịch vụ.
- Trên test gần như chắc chắn không có IOC tấn công nào khớp (IP kẻ tấn công khác theo scenario). Báo cáo
  tách có / không có IOC sẽ đo phần "có IOC" trên dev.
- `host_for_ip` cần bản ghi dựng từ raw dev (`build_cmdb`); chưa chạy được vì máy dựng chỉ có normalized dev.
