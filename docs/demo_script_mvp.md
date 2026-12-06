# Kịch bản demo MVP (21/11): log → cụm → câu hỏi family → bằng chứng → verdict → routing

Demo khoảng 5 phút, đi bằng giao diện web (C2.3, đã thống nhất với Khoa ngày 19/11); CLI và Swagger là phương án dự phòng (mục 4). Chỉ dùng dữ liệu dev
(russellmitchell, shaw). Kế hoạch gốc: `plans/go2mvp.md`.

## 1. Chuẩn bị (một lần trên mỗi máy, khoảng 5 phút)

| # | Việc | Lệnh | Kiểm xong khi |
| --- | --- | --- | --- |
| 1 | Khoá giả danh chung của nhóm trong `.env` (xin qua kênh riêng, không dán vào chat / commit) | `ALERTSENSE_PSEUDONYM_KEY=...` | Có dòng trong `.env` |
| 2 | Log gốc AIT-ADS: tải `ait_ads.zip` (Zenodo 8263181, 96 MB, md5 `43db6b1f0996e0024befd617706c50e9`), **chỉ giải nén 3 file dev / val** | `unzip -j ait_ads.zip russellmitchell_wazuh.json shaw_wazuh.json santos_wazuh.json -d data/ait_ads` | 3 file trong `data/ait_ads/` |
| 3 | Chuẩn hóa + guard (khoảng 30 giây) | `python -m src.ingest.load_ait --split dev --no-opensearch` | `data/normalized/{russellmitchell,shaw}.jsonl.gz` |
| 4 | Bản ghi host ↔ IP cho CMDB giả lập | `python -m src.context.build_cmdb --raw-dir data/ait_ads` | `data/private/cmdb_hosts_dev.csv` (16 bản ghi) |
| 5 | Đối chiếu dữ liệu với máy khác | `python -m src.ingest.fingerprint --clusters clusters/dev.jsonl` | Cùng dòng với bảng dưới |
| 6 | Postgres + migration (máy đã có Postgres ở 5432 thì đặt `POSTGRES_PORT=5433` trong `.env` và sửa `DATABASE_URL`) | `make up` rồi `make migrate` | `đã chạy 0007_routing_decision.sql` |
| 7 | Tài khoản demo | `DEMO_PASSWORD=<≥12 ký tự> python scripts/seed_demo_users.py` | 3 tài khoản `tier1@`, `tier2@`, `admin@alertsense.local` |
| 8 | Server (`JWT_SECRET` ≥ 32 byte trong `.env`) | `uvicorn src.main:app --port 8000` | http://localhost:8000/docs mở được |
| 9 | Giao diện (Node 20+) | `cd web && npm ci && npm run dev` (API ở địa chỉ khác thì đặt `API_URL`) | http://localhost:3000 hiện trang giới thiệu |
| 10 | (Tuỳ chọn) Bộ điền slot bằng LLM | `.env`: `OPENAI_API_KEY` thật, `TRIAGE_EXTRACTOR=llm-checked`, `TRIAGE_PROVIDER=openai`; khởi động lại bước 8 | Hàng đợi hiện chip "Điền slot: LLM có kiểm chéo: gpt-6-luna" |

Dấu vân tay đúng (cùng zip, cùng khoá, code `main` từ 19/11):

```
russellmitchell.jsonl.gz           27,458 alert  b5a7c053e0d1911c
shaw.jsonl.gz                      42,393 alert  193192e8b8651410
dev.jsonl                           5,039 cụm    aed34a01aaa286c3
```

Khác số alert thì lệch dữ liệu gốc; cùng số alert mà khác mã thì lệch khoá hoặc phiên bản guard.

## 2. Nhóm tự kiểm trước buổi demo (3 lệnh)

**Ngay trước buổi demo, dùng DB sạch:** quyết định của analyst là cuối cùng (triage lại không mở lại cụm đã đóng),
nên một lần chạy thử sẽ đóng sẵn các cụm demo. `make reset && make up && make migrate`, rồi chạy lại bước 7 (tài
khoản demo). Chạy `demo_api_smoke.py` dưới đây **trước** khi reset, không phải sau.

```bash
python scripts/demo_run.py                                         # CLI: 6 dòng, cột "Đối chiếu" đều ok
python scripts/demo_api_smoke.py --base http://localhost:8000 --password <DEMO_PASSWORD>   # API: "Tất cả đúng"
python scripts/demo_flow_check.py --base http://localhost:8000 --password <DEMO_PASSWORD>  # 7 bước của 3.1, trên DB sạch
```

`demo_flow_check.py` đi đúng 7 bước của 3.1 qua các API mà giao diện gọi (chạy thử ngày 20/11 trên DB sạch: tất cả đúng, 53 cụm triage
tất định 2,8 giây) và ghi quyết định vào DB, nên reset DB sau khi chạy. `demo_api_smoke.py` triage 6 cụm qua API với vai Tier-2, kiểm verdict + routing, rồi kiểm admin bị chặn triage
(403), thiếu token (401), cụm ngoài family (422), hàng đợi lọc `route=tier2`. Thoát 0 khi mọi mục đúng.

**Sau khi reset, triage sẵn trước giờ demo** (đăng nhập `tier2@`, Hàng đợi, tab "Chưa triage", bấm **Triage 53 cụm chưa
chạy**): khoảng 1 phút ở chế độ tất định, khoảng 20 phút với LLM (mỗi cụm 20–30 giây, cả 53 cụm khoảng 0,01 USD).
Trên sân khấu chỉ chạy trực tiếp một lần ("Triage lại" ở bước 4 của 3.1) để khán giả thấy agent làm việc.

## 3. Kịch bản 5 phút

### 3.1 Luồng chính qua giao diện

| Thứ tự | Thao tác | Nói gì |
| --- | --- | --- |
| 1 | Mở http://localhost:3000 (trang giới thiệu), cuộn qua "sáu bước" (20 giây) | Agent điều tra theo rule đã bắn: câu hỏi theo family, bằng chứng từ tool, bảng luật ra verdict, người quyết định |
| 2 | **Đăng nhập** `tier1@alertsense.local`. Hàng đợi, tab Tier-1; chỉ chip "Điền slot" | 69.851 alert dev gom thành 5.039 cụm; demo xét 53 cụm của 2 family có policy. Vai trò lấy từ tài khoản, máy chủ kiểm quyền |
| 3 | Mở `cl-shaw-1910`. Kéo xuống **Alert gốc**: trường `<untrusted>`. Lên **Chuỗi điều tra**: 3 câu hỏi, bằng chứng từng câu (nhãn LLM nếu bật), **Bảng luật** tô dòng R4. Bấm **Đóng BTP theo R4** | Log là dữ liệu, không phải lệnh. LLM (nếu bật) chỉ chọn giá trị slot từ bằng chứng; verdict do bảng luật trong code. Đóng một click ghi feedback và audit |
| 4 | Tab Tier-2, mở `cl-russellmitchell-1329` (wpscan + dirb). Bấm **Triage lại** để thấy agent chạy trực tiếp (dưới 1 giây tất định, khoảng 25 giây LLM) | Bản thân cụm là quét web, nhưng nằm trong một chuỗi tấn công nên vào Tier-2. Tier-1 chỉ xem, không quyết định được |
| 5 | Bấm **Xem sự cố** trên dải sự cố: `inc-russellmitchell-9`, 4 bước Reconnaissance → Initial Access → Privilege Escalation → Discovery trong 41 phút | Correlation nối các cụm cùng host / IP / user trong 2 giờ; một cụm vô hại nằm trong chuỗi vẫn được đưa người cấp cao xem |
| 6 | Đăng xuất, vào `tier2@`. Mở `cl-shaw-2375` (TP-CRITICAL: su / sudo ngay sau quét): **Chấp nhận** hoặc **Sửa verdict** (bắt buộc lý do). Mở `cl-russellmitchell-185`: NEEDS_EVIDENCE với **Dữ liệu còn thiếu** | Thiếu log thì hệ thống nói thiếu, không đoán. Sửa verdict kèm lý do là feedback để chỉnh policy |
| 7 | **Audit log**: thấy lượt triage và quyết định của Tier-1, Tier-2. **Phản hồi analyst**: override rate theo rule, chi phí LLM | Mọi thao tác có dấu vết trong Postgres (trigger, chỉ ghi thêm). Override rate cao cho biết policy nào cần chỉnh |

Quy tắc routing: `docs/routing.md`. Phân quyền: `docs/api_auth.md`. Quyết định của analyst: `docs/review.md`.

### 3.2 Đo bằng số (khoảng 30 giây, nếu còn thời gian)

```bash
python -m src.evaluation run --config R --split dev    # baseline: đoán theo nhãn đa số của rule
python -m src.evaluation run --config D --split dev    # sản phẩm
```

| 53 cụm thuộc family (dev) | R | D |
| --- | --- | --- |
| Cụm tấn công bị gợi ý đóng | 10 / 12 | **0 / 12** |
| Gợi ý đóng đúng | 80,4% | **100%** |
| Cụm benign không phải xem tay | 100% | 85,4% |

Nói: đoán theo rule thì "đóng nhanh" nhưng đóng luôn 10 cụm tấn công; điều tra theo câu hỏi + bằng chứng giữ được
mọi cụm tấn công mà vẫn bớt 85% việc xem tay (2 cụm benign trùng giờ với chuỗi tấn công được đưa lên Tier-2). Số đo trên dev (cũng là dữ liệu viết policy) nên còn lạc quan; số thật
đo trên validation khi có nhãn gán mù.

## 4. Dự phòng

| Sự cố | Cách xử lý |
| --- | --- |
| API trả 503 "Chưa sẵn sàng triage" | Thiếu `data/normalized`, `clusters/dev.jsonl` hoặc khoá; xem log server, chạy lại bước 1–4 |
| API trả 409 | Cụm và alert lệch token (gom cụm bằng khoá khác): chạy lại bước 3 và `python -m src.pretriage.cluster --split dev` |
| Không có Postgres / không đăng nhập được | Luồng CLI dưới đây, chiếu output đã lưu của `demo_api_smoke.py` |
| Giao diện không lên (Node, cổng 3000 bận) | `npx next dev -p 3001` trong `web/`; vẫn lỗi thì Swagger dưới đây |
| LLM chậm hoặc lỗi (503 "LLM của bộ điền slot…") | Khởi động lại API không có `TRIAGE_EXTRACTOR` (tất định); kết quả 6 ca demo giống nhau |

### Luồng dự phòng: CLI và Swagger (khi UI lỗi)

```bash
python -m src.agents.triage run --cluster cl-russellmitchell-1329 --clusters clusters/dev.jsonl --config D
python scripts/demo_run.py          # 6 ca, cột "Đối chiếu" đều ok
```

Swagger http://localhost:8000/docs, **Authorize** bằng token `tier2@` (từ `POST /api/v1/auth/login`):

| Gọi | Kết quả mong đợi |
| --- | --- |
| `POST /api/v1/triage/cl-shaw-2375` | TP-CRITICAL → `tier2` / `high_severity` |
| `POST /api/v1/triage/cl-shaw-1910` | BTP → `tier1` / `close_suggestion` |
| `POST /api/v1/triage/cl-russellmitchell-1329` | TP-HIGH → `tier2` / `high_severity` (trong chuỗi `inc-russellmitchell-9`) |
| `POST /api/v1/triage/cl-russellmitchell-185` | NEEDS_EVIDENCE → `tier2` / `needs_evidence` |
| `GET /api/v1/runs/{run_id}/ledger` | Danh sách evidence |
| Triage với token `admin@` / cụm ngoài family `cl-shaw-1` | 403 / 422 |

Đoạn mở đầu bằng CLI (log thô → chuẩn hoá + guard → gom cụm), nếu cần:

```bash
python -m src.ingest.load_ait --scenario russellmitchell --no-opensearch     # khoảng 6 giây
python -m src.pretriage.cluster --split dev --out-dir out/demo_clusters      # ghi ra out/, không ghi đè clusters/
```

## 5. Giới hạn cần nói thật

- Chỉ 2 family, 3 rule (31101, 5501, 5402), chỉ dữ liệu dev; chưa chạy validation / test. Kết quả eval (`result/`) là trên dev.
- Kết quả triage qua API lưu Postgres (run, ledger, verdict, routing; khởi động lại server vẫn còn hàng đợi). Quyết định của analyst (chấp nhận / sửa / escalate) ghi feedback và `queue_status` (C2.2, `docs/review.md`); duyệt chặn IP / khoá tài khoản chưa làm. Chạy một worker uvicorn.
  Mỗi request mở một kết nối DB riêng, không có pool, và `POST /triage` giữ kết nối suốt lúc chạy pipeline; trang hàng
  đợi đọc kết quả mới nhất của mọi cụm mỗi lần gọi. Đủ cho demo; C2.2 thêm pool và phân trang ở DB trước khi chịu tải.
- Correlation (D2.1) dùng bảng tactic tự soạn (`src/correlation/tactics.py`, `docs/correlation.md`); trên dev, 2 sự cố
  nhiều tactic chính là 2 chuỗi tấn công. Bảng và cửa sổ 2 giờ thiết kế trên dev rồi đo trên dev,
  nên số này lạc quan; chưa kiểm trên validation.
- 3 / 8 cụm tấn công Nmap (31101) còn NEEDS_EVIDENCE: cùng nguồn đang quét host khác (giới hạn của slot, A2.2).
- `POST /triage` chạy đồng bộ trong một khoá toàn tiến trình (mỗi tool tối đa 5 giây): đủ cho vài người demo, chưa
  cho tải thật.
- Bộ điền slot bằng LLM (nhánh của Khoa) mới chạy thật trên 6 cụm demo (khớp bộ tất định, 0 lệch); chưa đo trên toàn
  dev hay validation. Mỗi cụm 20–30 giây khi bật LLM.
- Giao diện chưa có: duyệt chặn IP / khoá tài khoản, gợi ý sửa policy, eval; xem giá trị gốc cần bảng `pseudonym_map`
  trong DB (chưa có lệnh nạp).
- Ledger (`GET /runs/{id}/ledger`) trả nguyên văn chuỗi do kẻ tấn công kiểm soát (`url`, `user_agent`, `full_log`,
  `untrusted: true`). Client (UI C2.3) phải hiển thị như văn bản thuần: không `innerHTML`, không render markdown.
