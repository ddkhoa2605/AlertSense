# Ghi chú dữ liệu AIT-ADS cho người viết policy (B, cập nhật 17/11)

Chủ: Hạnh (B). Nguồn số liệu: `out/ingest_report_*.md` (bảng "host fallback"), `reports/b1.4_clusters_*.md`
và lần khảo sát `src/ingest/inspect_raw.py` ngày 15/11. Không ghi IP hay tên máy thật (quy ước ẩn danh D1.1).

## 1. Host fallback `agent-<ip>` là cảm biến Suricata

`host` lấy theo thứ tự: `predecoder.hostname` → hostname mà alert khác cùng `agent.ip` đã khai báo →
`agent-<agent.ip>`. Sau guard D1.1 mọi host thành token `HOST_xxx`, nên **không nhận ra cảm biến qua tên host**.

Số liệu lần nạp 17/11 (`out/ingest_report_dev.md`, `out/ingest_report_val.md`, sau guard D1.1):

| Kịch bản | Alert dùng fallback | Suricata (`eve.json`, 86601) | Còn lại |
|---|---|---|---|
| russellmitchell (dev) | 0 | 0 | — |
| shaw (dev) | 16.721 | 16.653 | 64 Apache 31101 (`cloud-access.log`, `other_vhosts_access.log`) + 4 audit 80730 |
| santos (val) | 31.162 | 31.161 | 1 Apache 31122 (`cloud-access.log`) |

Kết luận:

- Gần như toàn bộ alert fallback là **cảm biến Suricata**: máy chạy Suricata không gửi syslog nên không có
  `predecoder.hostname`. Đó không phải máy nạn nhân.
- **russellmitchell không có fallback** vì máy chạy cảm biến có gửi syslog, nên tra được tên. Nhưng `host` của
  alert Suricata ở đây vẫn là **máy chạy cảm biến**, không phải máy nạn nhân; hệ quả ở mục 2 vẫn áp dụng.
- **shaw có 68 alert fallback không phải Suricata** (Apache `cloud-access` / `other_vhosts`, audit): đến từ một
  máy web thật không gửi syslog. Host fallback này là **máy nạn nhân thật**, không phải cảm biến.

## 2. Hệ quả khi viết policy

- **Quy tắc theo host (ví dụ C6: alert cùng host trong 1 giờ trước `last_ts`)**: với cụm rule 86601, `host` là
  cảm biến nên "cùng host" = mọi lưu lượng cảm biến đó thấy, không phải cùng máy nạn nhân. Với 86601 nên xét theo
  `src_ip` / `dst_ip` thay vì `host`.
- **Nhận diện cụm Suricata**: dùng `key.rule_id = "86601"` (hoặc `location = /var/log/suricata/eve.json`),
  không dùng tên host. Không suy "host fallback = cảm biến": ở shaw có host fallback là máy web thật.
- **Cụm Suricata lẫn chữ ký**: khoá cụm v1 không có chữ ký; 97% cụm 86601 ở dev có từ 2 chữ ký trở lên
  (`reports/b1.4_clusters_dev.md`). Chọn template / family cho 86601 nên đọc `suricata_signatures` của cụm.
- **Apache qua gateway**: các cụm 31101 lớn nhất có `src_ip` trùng IP của một agent cảm biến, tức request web
  đi qua gateway/NAT. "Cùng `src_ip`" với Apache có thể gộp người dùng thật và kẻ tấn công; nên kết hợp
  `user_agent` (đã parse từ log Apache từ 17/11) để tách máy quét.

## 3. Trường người dùng

`user` = người thực hiện (`src_user`), `dst_user` = tài khoản đích. sudo 5402 / 5403: `src_user` = người chạy,
`dst_user` = root. su 5304: đọc thẳng từ log (`Successful su for <đích> by <người chạy>`), vì decoder Wazuh tách
`www-data` thành `srcuser=www`, `dstuser=data:jhall`.

## 4. Nguồn alert: AlertSource (B1.7)

Phần sau ingest (pre-triage, agent) đọc alert qua `src/sources`, không đọc file hay OpenSearch trực tiếp.

- **Hợp đồng:** mỗi phần tử là một NormalizedAlert (`contracts/normalized_alert.json`) đã qua guard, theo thứ tự
  (`@timestamp`, `doc_id`). Connector Wazuh thật (D3.4) phải tự gọi normalize + guard trước khi trả alert.
- **Replay:** `ReplaySource("shaw")` đọc `data/normalized/shaw.jsonl.gz`; `replay_split("dev")` phát lần lượt
  từng kịch bản (mỗi kịch bản là một testbed riêng, không trộn dòng thời gian). `speed=100` mô phỏng real-time
  (1 giờ dữ liệu ≈ 36 giây), `max_gap=60` bỏ qua quãng im lặng dài; bỏ trống `speed` để phát nhanh nhất (eval).
- **Dùng thử:** `make replay SCENARIO=shaw LIMIT=5` hoặc
  `python -m src.sources.replay --split dev --summary --validate` (đếm và kiểm hợp đồng, không in alert).
- **Mock / test:** `ListSource([...])` nhận danh sách alert trong bộ nhớ.
- **Connector Wazuh (6.7):** `WazuhIndexerSource(url, scenario=..., split=...)` đọc `wazuh-alerts-4.x-*` của Wazuh
  Indexer (phân trang `search_after`, `follow=True` để đọc liên tục); `WazuhFileSource(path, ...)` đọc `alerts.json`
  của manager. Cùng đường normalize + guard + bỏ bản sao như ingest; thời gian `+0000` của Wazuh đổi thành `+00:00`.
  Kiểm bằng Indexer giả (`tests/test_sources_wazuh.py`); chạy trên `data/ait_ads/shaw_wazuh.json` ra đúng 42.393
  alert như ingest. Sửa theo review #183 (Quân, OpenSearch 2.19.1): Indexer sắp theo mili giây nên connector gom và
  sắp lại các alert cùng mili giây; nguồn tĩnh học host một lượt trước (hoặc `host_map`); `follow` đọc lùi `lateness`
  giây (mặc định 60) cho alert đến muộn, muộn hơn thì đếm `late_dropped`; shard lỗi / `timed_out` ném lỗi; lỗi mạng
  tạm thời thử lại; trường thời gian chọn bằng `--timestamp-field` (template Wazuh: `timestamp`; log AIT-ADS nạp
  nguyên trạng: `@timestamp`); pattern không khớp index nào thì cảnh báo. Indexer giả sắp theo mili giây trên toàn bộ
  log dev: 27.458 + 42.393 alert, trùng từng alert với `WazuhFileSource` (thứ tự, host, mọi trường). Đánh đổi của
  `follow`: để giữ thứ tự, alert sống tới tay AlertSense trễ tối thiểu `lateness` + `poll_interval` (mặc định 60 + 10 giây);
  demo live cần nhanh hơn thì giảm `--lateness`, chấp nhận alert đến muộn hơn mức đó bị đếm `late_dropped`. Dùng thử: `python -m src.sources.wazuh --file data/ait_ads/shaw_wazuh.json --scenario shaw
  --split dev --summary --validate`. Hợp đồng hiện chỉ nhận `scenario` / `split` của AIT-ADS: alert Wazuh thật ngoài
  bộ dữ liệu cần mở rộng `contracts/normalized_alert.json` (Khoa).
