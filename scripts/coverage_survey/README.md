# Khảo sát tín hiệu bao phủ dữ liệu (05/12)

Chỉ đọc dev (`russellmitchell`, `shaw`). Chạy từ gốc repo với `PYTHONUTF8=1`. Kết quả và cách đọc: `docs/coverage_survey.md`.

| Script | Đo gì | Đầu vào |
|---|---|---|
| `survey_1.py` | khoảng im của luồng alert theo toàn bộ / Suricata / từng cảm biến / từng host, nhịp tim ClamAV | `data/normalized/<dev>.jsonl.gz` |
| `survey_2.py` | cụm `tls_noise`: cửa sổ vượt dữ liệu, khoảng trống, mất nhịp tim, cảm biến im lặng (cửa sổ ±6 giờ và ±10 phút) | normalized, `clusters/dev.jsonl`, `result/D-dev-all@d866627` |
| `survey_3.py` | phía IP nào của cụm chỉ được Suricata nhìn thấy | như trên, `data/private/cmdb_hosts_dev.csv` |
| `survey_4.py` | cảm biến của cụm đang đóng có phải host có nhịp tim không | như `survey_2.py` |
| `survey_5.py` | chu kỳ ngày và các khoảng im dài của từng cảm biến | normalized |
| `survey_6.py`, `survey_7.py` | so hai bản sao của cùng một nguồn log (eve.json / fast.log, mail.log / mail.info) theo giờ | `data/ait_ads/<dev>_wazuh.json` (raw, thư mục của repo chính) |

Các script chưa được dọn cho CI (không nằm trong phạm vi `ruff check src/ tests/`).
