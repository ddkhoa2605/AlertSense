# AlertSense Privacy & Injection Guard — D1.1

Guard nhận `dict` theo contract `NormalizedAlert` v1.0.0 và trả về `GuardResult`. Không gọi LLM, không truy cập mạng.

## Cài đặt

```powershell
pip install -r requirements.txt
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Dùng cùng một Fernet key trong tất cả môi trường cần tạo cùng pseudonym cho cùng identity; không commit key hoặc gửi qua kênh không an toàn:

```powershell
$env:ALERTSENSE_PSEUDONYM_KEY = "<FERNET_KEY>"
$env:ALERTSENSE_PSEUDONYM_MAP = "data/private/pseudonym_map.enc"
python -m src.ingest.load_ait --split dev --no-opensearch
```

Mapping được mã hóa bằng Fernet, file tạo quyền owner-only trên POSIX. Pseudonym được tạo bằng HMAC-SHA256 từ cùng key, độc lập thứ tự phát hiện và nội dung file mapping; file vẫn cần để Tier-2 tra ngược. Cần backup key an toàn; mất key sẽ không giải mã được mapping. Triển khai production nên đặt key trong secret manager/KMS và mapping trên storage có kiểm soát truy cập.

## Sử dụng

```python
from src.agents.triage.guard import EncryptedMappingStore, PrivacyInjectionGuard

store = EncryptedMappingStore()
guard = PrivacyInjectionGuard(store)
result = guard.process(normalized_alert_dict)
guarded_alert = result.alert
if guarded_alert["injection_suspect"]:
    # Route to Tier-2; do not pass untrusted content as instructions.
    ...
```

`doc_id` và schema v1.0.0 được giữ nguyên. `untrusted_fields` là metadata đánh dấu dữ liệu không tin cậy; khi dựng prompt downstream, phải delimit/quote các field này như dữ liệu, không phải chỉ dẫn. Injection findings chỉ trả rule name và đoạn match rút gọn; không log alert gốc.

Tier-2 reveal:

```python
original = store.reveal("USER_0123456789AB", role="TIER2")
```

Quyền phải được xác thực ở API/service backend; không nhận `role` từ request body không đáng tin cậy. `reveal` là primitive kiểm soát bổ sung, không thay thế RBAC thực tế.

## B1.3, phạm vi và lưu ý

- B1.3 gọi guard sau normalize, trước khi ghi JSONL hoặc gửi vào OpenSearch. Mọi thành viên cần dùng cùng `ALERTSENSE_PSEUDONYM_KEY` để token ổn định; file mapping có thể riêng từng máy và chỉ cần cho Tier-2 tra ngược. Không đặt key trong mã nguồn hoặc log.
- Presidio PatternRecognizer tùy biến cho email, số điện thoại Việt Nam, hostname nội bộ (suffix `internal/local/corp/lan/intra`), hostname syslog ở ngay sau timestamp và username dạng `user=`/`username=`. Giá trị `host` và `user` có cấu trúc cũng được thay nhất quán trong mọi field text. Dùng NLP engine no-op nên không cần tải language model; regex là fallback xác định nếu Presidio chưa cài.
- Token dạng `<KIND>_<12 hex>` (HMAC-SHA256 rút gọn còn 48 bit, `TOKEN_HEX_LEN` trong `mapping_store.py`), không phụ thuộc thứ tự ingest. 12 hex đủ cho quy mô AIT (10 nghìn định danh: xác suất va chạm ~2e-7; nếu có va chạm thì báo lỗi, không gộp im lặng) và ngắn hơn cho prompt LLM và thẻ gán nhãn. Mapping cũ (token tuần tự hoặc HMAC 24 hex) tự chuyển khi mở bằng phiên bản mới; **phải ingest lại** dữ liệu đã pseudonymize để token trong JSONL/OpenSearch khớp mapping mới, và cả nhóm dùng chung một `ALERTSENSE_PSEUDONYM_KEY`.
- Ghi map: `guard.process` ghi file tối đa một lần cho mỗi alert. Ingest nhiều alert nên bọc cả vòng lặp trong `with store.batch():` để chỉ ghi một lần khi kết thúc; gọi `pseudonymize` lẻ ngoài `batch()` thì ghi ngay. `store.flush()` ghi phần còn treo.
- Username đã biết (từ `user`/`src_user`/`dst_user`) được thay cả khi đứng sát dấu câu (`user jhall.`, `jhall@host`, `jhall(uid=…)`), nhưng không thay khi là một phần của tên dài hơn (`jhall.sutton`, `michael.jhall`).
- IPv4 private được thay cả trong `src_ip`, `dst_ip` lẫn các chuỗi text. `10.1.x.x` thành `NET_A.x.x`; các subnet private khác nhận token ổn định, giữ lại hai octet host để tương quan trong subnet. IP public giữ nguyên để hỗ trợ threat intelligence.
- Injection detector kết hợp heuristic với bộ phân loại nhẹ theo tín hiệu từ khóa có ngưỡng nhiều điều kiện; không gọi LLM/mạng. Đây không phải classifier đã huấn luyện và không thay thế kiểm soát bảo mật khác.
- Các field `url`, `user_agent`, `command_line`, `full_log` luôn là untrusted theo contract. Không đưa nội dung của chúng vào system/developer prompt.
- `process` và `location` cũng được quét PII. `doc_id`, rule metadata và timestamp không bị thay đổi.
- Báo cáo B1.3 chỉ ghi số liệu tổng hợp; không xuất bảng agent IP -> hostname.
- Cần đánh giá lại regex/false positives trên tập alert AIT-ADS gán nhãn trước khi triển khai production.
