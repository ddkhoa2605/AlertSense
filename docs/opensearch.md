# OpenSearch làm nguồn alert

Tool và Verifier đọc alert qua interface `AlertStore` (`src/tools/base.py`). Có hai bản cài, chọn bằng biến môi trường
`ALERTSENSE_ALERT_STORE`:

| Giá trị | Store | Đọc từ | Khi nào dùng |
|---|---|---|---|
| `file` (mặc định) | `NormalizedStore` (`src/tools/store.py`) | `data/normalized/*.jsonl.gz` nạp vào RAM | Test, CI, eval nhanh, không cần Docker |
| `opensearch` | `OpenSearchStore` (`src/tools/opensearch_store.py`) | index `alerts-<split>-<scenario>` trên `OPENSEARCH_URL` | Chạy giống môi trường thật (Wazuh Indexer là OpenSearch), demo |

Cụm (`clusters/<split>.jsonl`) là đầu ra của pre-triage, không phải alert. Pre-triage gom cụm được từ cả hai nguồn
(`--source file | opensearch`); tool và Verifier sau đó đọc file cụm này.

## Luồng khi chạy trên OpenSearch

| Bước | Đọc từ |
|---|---|
| Nạp alert đã qua Guard | `data/normalized` → `alerts-<split>-<scenario>` (`load_opensearch`) |
| Gom cụm | OpenSearch (`python -m src.pretriage.cluster --source opensearch`) |
| Lấy alert của cụm, truy vấn context cho từng câu hỏi | OpenSearch (`OpenSearchStore`, query template cố định: `term` + `range`) |
| Verifier kiểm trích dẫn | OpenSearch (`OpenSearchRecordStore`) |
| CMDB, allowlist, policy | File trong repo |

Triển khai thật có thêm một tầng phía trước: connector Wazuh (#183) đọc `wazuh-alerts-4.x-*` của Wazuh Indexer, chạy normalize +
Guard rồi ghi vào `alerts-*`. Tool không bao giờ truy vấn index gốc của Wazuh (còn tên thật và trường do kẻ tấn công kiểm soát).

## Chạy

```bash
docker compose up -d opensearch opensearch-dashboards    # OpenSearch :9200, Dashboards :5601
python -m src.ingest.load_opensearch --split dev          # nạp data/normalized vào OpenSearch
python -m src.ingest.load_opensearch --split val
python -m src.pretriage.cluster --split dev --source opensearch   # gom cụm từ OpenSearch, ghi clusters/dev.jsonl
python -m src.tools.opensearch_parity --split dev         # kiểm kết quả giống hệt bản file
ALERTSENSE_ALERT_STORE=opensearch python -m src.evaluation run --config D --split dev --scope all
```

Tập test bị từ chối khi nạp và khi đọc, trừ khi có `--allow-test` / `allow_test=True` (chỉ eval cuối).

## Quyết định

| Quyết định | Lý do |
|---|---|
| Nạp từ `data/normalized`, không chạy lại `load_ait` | `load_ait` chuẩn hóa lại từ dữ liệu thô. Token giả danh phải trùng `clusters/<split>.jsonl`, nên nạp đúng bản ghi mà bản file đang dùng. |
| Truy vấn rộng hơn 1 ms rồi lọc lại bằng `parse_ts` | Kiểu `date` của OpenSearch chỉ giữ mili giây, còn `@timestamp` có micro giây. Lọc và sắp `(@timestamp, doc_id)` bằng Python cho đúng biên `[start, end)` như bản file. |
| Phân trang bằng `search_after` | Không bị cắt ở 10.000 kết quả (`index.max_result_window`). Cắt ngầm sẽ làm "không thấy X" sai. |
| Verifier đọc cùng nguồn với tool | `OpenSearchStore.record_store()`: trích dẫn được kiểm trên đúng kho mà tool đã đọc. |
| Dùng chung index template `alerts` của `load_ait` (mapping `strict`) | Trường lạ bị từ chối khi nạp thay vì lọt vào im lặng. Khi #189 thêm `dns_queries` / `dns_rrtypes` thì phải thêm hai trường này vào template. |
| Lỗi kết nối ném `OpenSearchError` | `run()` của tool đổi thành status ERROR, slot UNRESOLVED; Verifier tính trích dẫn là fail. Không bao giờ thành "không có X". |

## Kết quả kiểm (04/12, trên main `59cda51`, `data/normalized` sinh lại sau #189)

- Nạp: dev 69.851 alert (russellmitchell 27.458, shaw 42.393), val 72.520, khớp số dòng file; mapping `strict` nhận đủ các
  trường mới (`dns_queries`, `dns_rrtypes`, `dns_queries_status`, `tls_*`).
- `opensearch_parity`: so `alerts_in_cluster`, `alerts_on_host`, `alerts_from_source`, `alerts_to_destination` trên mọi cụm với
  cửa sổ ±10 phút, ±60 phút, ±6 giờ và một cửa sổ cắt giữa cụm, cùng `collected_window`. Dev: 5.039 cụm, 116.413 phép so,
  0 lệch. Val: 2.878 cụm, 68.279 phép so, 0 lệch.
- Gom cụm `--source opensearch`: `clusters/dev.jsonl` (5.039 cụm) và `clusters/val.jsonl` (2.878 cụm) giống từng byte với file
  trong repo.
- Pipeline D trên mọi cụm dev (`--scope all --classifier off`, bộ trích tất định): 5.039 / 5.039 prediction giống hệt bản file
  (nhãn, priority, gợi ý đóng, route, Verifier, slot).
- Tốc độ: cả lượt 352 giây so với 48 giây của bản file; latency mỗi cụm p95 135 ms (ngưỡng 30 giây). Chậm hơn vì mỗi tool
  call là một request HTTP; eval lặp nhiều lần vẫn nên dùng bản file.

## Giao diện

OpenSearch Dashboards ở http://localhost:5601. Lần đầu tạo index pattern `alerts-*`, trường thời gian `@timestamp`.
Discover dùng để lọc alert theo `src_ip`, `rule.id`, `host`; Dev Tools để thử Query DSL. Đây là công cụ cho kỹ sư, không thay
giao diện web AlertSense.
