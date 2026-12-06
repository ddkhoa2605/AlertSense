# AIT Context Discovery & Feasibility Study (05/12)

Chỉ đọc dev (`russellmitchell`, `shaw`). Chạy từ gốc repo với `PYTHONUTF8=1`. Báo cáo: `docs/ait_context_discovery.md`.

Thư mục làm việc `work/ait_context/` (không commit): `ait_ref/` chứa các file tải từ GitHub (`<scenario>.yaml` của `server_configs`, `ossec.conf`,
`replay_logs.py`, `moz_top500.yml`), `lds_small/`, các file JSON trung gian. Script tải AIT-LDS bằng HTTP range (không tải cả file zip, mỗi script chỉ
đọc đúng các mục nêu trong báo cáo) và chỉ nhận tên scenario dev.

| Script | Việc |
|---|---|
| `zip_list.py` | liệt kê mục của `<scenario>.zip` (AIT-LDS) qua HTTP range |
| `lds_sensors.py` | `stats.log` và `eve.json` của cảm biến Suricata gốc: nhịp hoạt động, số alert theo giờ |
| `lds_small.py`, `lds_facts2.py` | vài file cấu hình nhỏ và `facts.json` của host (không in giá trị bí mật) |
| `ctx_sensor_cmp.py` | so alert của cảm biến gốc (LDS) với alert trong AIT-ADS theo giờ, ngoài và trong cửa sổ replay |
| `ctx_agent.py`, `ctx_sensors.py` | `agent.ip` của Wazuh ↔ host trong `server_configs` |
| `ctx_apt.py`, `ctx_dns.py`, `ctx_domains.py`, `ctx_oc.py` | mirror APT, hạ tầng DNS, miền DNS so với danh sách duyệt web, URL preview ownCloud |
| `ait_lds.py`, `collect_apt_sources.py` | đọc zip AIT-LDS qua HTTP range; thu bằng chứng gói apt (M0), sinh `docs/ait_context_apt_evidence.md` và fixture `tests/fixtures/context_registry/` |
| `ctx_runner.py` | WHAT-IF (dev): giả định context được duyệt và / hoặc coverage đủ, chạy harness D; **không phải phê duyệt**; cần PR #226 (coverage gate) |
| `ctx_analyze.py`, `ctx_attr.py`, `ctx_blockers.py` | so các biến thể what-if, phân loại từng cụm một nhóm, đặc trưng blocker còn lại |
| `counterexamples.py` | phản ví dụ context chạy trên pipeline thật (cần PR #226) |

File `server_configs/<scenario>.yaml` và `gather/<host>/configs` có thể chứa thông tin ground truth (mục `attacker`, chuyển tiếp DNS tới miền của bên tấn công).
Không script nào dùng chúng làm đầu vào; báo cáo không nêu danh tính hay lịch trình tấn công. Giấy phép AIT-LDS: CC BY-NC-SA 4.0.
