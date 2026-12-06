# CMDB giả lập và TI snapshot — `context-v2`

Toàn bộ `context/` là dữ liệu **giả lập** dựng cho testbed AIT-ADS, không phải threat intel vận hành hay
ground truth. Lý do thiết kế và số liệu kiểm chứng: [`docs/context_simulated.md`](../docs/context_simulated.md).

## CMDB: `cmdb_roles.csv`

Bảng quy tắc gán vai trò theo mẫu tên host (glob, không phân biệt hoa thường, `_` coi như `-`). Dòng khớp
đầu tiên thắng, dòng cuối `*` là mặc định. Một quy tắc dùng cho mọi scenario, chỉnh trên tên host dev.

```python
from src.agents.triage.guard import EncryptedMappingStore
from src.context import SimulatedCMDB

cmdb = SimulatedCMDB(EncryptedMappingStore())          # đọc context/cmdb_roles.csv
cmdb.asset_lookup(alert["host"])                        # vai trò, criticality, owner, zone, crown_jewel
cmdb.asset_lookup(alert["user"])                        # account_type, criticality, owner, privileged
cmdb.blast_radius(alert["host"], inventory_hosts)       # tài sản KHÁC cùng zone, theo criticality
```

- Tài khoản dùng `cmdb_user_roles.csv` theo cùng cách (mẫu username, dòng cuối `*`).
- Chỉ nhận HOST / USER token đã qua guard. Quy tắc được áp lên tên gốc ngay trong mapping store
  (`apply_to_original`); kết quả không chứa tên gốc, kể cả mẫu quy tắc (chỉ có cờ `default_profile`).
- `zone` là vùng giả lập gán theo vai trò (`dmz`, `intranet`, `perimeter`, `internal`, `unknown`), không
  phải subnet đo từ mạng. `inventory_hosts` là các HOST token của cùng scenario (ví dụ host phân biệt
  trong index OpenSearch), do tool D1.3 / D3.3 truyền vào.
- Inventory HOST token dựng từ hai file normalized dev allowlist **trước guard** (`pseudonymized: false`).
  Builder kiểm tra `scenario`, `split` và `pseudonymized`; chỉ đọc `russellmitchell.jsonl.gz` và `shaw.jsonl.gz`.
  Không dùng lệnh này với file đã qua guard (`pseudonymized: true`); cần bản trước guard hoặc raw dev.
  NormalizedAlert không giữ
  `agent.ip`, nên inventory này không hỗ trợ `host_for_ip`. Output chứa token phụ thuộc key nên không commit:

```bash
python -m src.context.build_cmdb --normalized-dir data/normalized
```

Nếu có raw Wazuh dev, `--raw-dir data/ait_ads` vẫn dựng được host ↔ IP. Context-v2 chỉ được kiểm chứng
trên hai scenario dev; không tuyên bố đủ 8 scenario hay IOC attack ở 4/8 scenario.

Tra resolver cần nạp `load_host_records` bằng **cùng mapping/key** với alert và truyền `records` vào
`SimulatedCMDB`. Chỉ IP token nội bộ được nhận; IP không có inventory hoặc host không có mapping trả `None`,
không coi là nhiễu. `True` chỉ theo vai trò giả lập `dns_server` / `network_appliance` của đúng scenario;
đây là giả định firewall chuyển tiếp DNS của CMDB giả lập, không phải xác nhận cấu hình hạ tầng thật.
Inventory builder hiện chỉ đọc dev: val / test mặc định không có bản ghi và trả `None`, không sao chép IP
giữa các scenario. Phương án này chờ Hạnh xác nhận; chi tiết nguồn và giới hạn ở
[`docs/context_simulated.md`](../docs/context_simulated.md).

```python
from src.context.cmdb import load_host_records

mapping = EncryptedMappingStore()
records = load_host_records("data/private/cmdb_hosts_dev.csv", mapping)
resolver_cmdb = SimulatedCMDB(mapping, records=records)
resolver_cmdb.is_approved_resolver(alert["scenario"], alert["dst_ip"])  # True / False / None
```

Tool `src.tools.blast_radius.blast_radius(host, scenario=..., store=..., cmdb=...)` lấy inventory từ
`NormalizedStore.scenario_alerts` của đúng scenario. Tool báo lỗi nếu host hoặc một host trong inventory
không có trong mapping CMDB, thay vì âm thầm đếm thiếu. Kết quả vẫn là zone giả lập, không phải subnet thật.

## TI: `ti/snapshot.jsonl`

Một snapshot toàn cục, không có trường `scenario`. Mỗi IOC có `category`, `confidence`, `description`
(agent thấy) và `classification` = `attack` / `noise` (nhãn đáp án, chỉ cho báo cáo eval: `lookup_ioc`
bỏ trường này và nó không nằm trong vector).

- IP nội bộ được ghi dạng gốc trong file và đổi sang dạng đã qua guard (`NET_….x.y`) khi nạp, bằng cùng
  `ALERTSENSE_PSEUDONYM_KEY` với lúc ingest, nên khớp `src_ip` / `dst_ip` của alert.
- Domain chuẩn hoá chữ thường; IP so khớp exact.

## Nạp Qdrant

```bash
docker compose up -d qdrant
python -m src.context.qdrant    # cần ALERTSENSE_PSEUDONYM_KEY trong .env
```

Khởi động Qdrant, chờ sẵn sàng, rồi upsert vào `alertsense-ti-global-context-v2`. ID point ổn định nên
chạy lại không nhân bản. Đổi fixture sau ngày đóng băng thì tăng tag và tên collection.
