# AlertSense web (C2.3)

Giao diện cho analyst, dựng trên prototype AS-Prototype (Next.js 15, React 19, Tailwind v4, IBM Plex), nối API FastAPI thật. Không có dữ liệu mock.

## Chạy

Cần API đang chạy (xem `docs/demo_script_mvp.md` mục 1: Postgres, migration, tài khoản demo, `uvicorn`).

```bash
cd web
npm ci
npm run dev                      # http://localhost:3000 (cổng khác: npx next dev -p 3001; 3100 là Langfuse)
API_URL=http://127.0.0.1:8000 npm run dev   # API ở địa chỉ khác (mặc định 127.0.0.1:8000)
```

Trình duyệt chỉ gọi `/api/v1/...` cùng origin; `next.config.ts` chuyển tiếp sang `API_URL`, nên không cần mở CORS.

## Deploy hiện tại (20/11): web trên Vercel, API từ máy qua Cloudflare Tunnel

| Thành phần | Ở đâu |
| --- | --- |
| Web | Vercel, project `alertsense`: https://alertsense.id.vn (dự phòng `alertsense-five.vercel.app`). Repo private của tổ chức nên deploy bằng CLI: `cd web && vercel deploy --prod` |
| API | Máy chạy repo, cổng 8000, ra Internet qua named tunnel `alertsense-api`: https://api.alertsense.id.vn |
| Postgres | Docker trên cùng máy (container `alertsense-demo-pg`, cổng 5433) |
| DNS | Cloudflare: `@` A về Vercel (DNS only), `api` là tunnel (Proxied) |

Bật / tắt / xem (mọi log và PID ở `deploy/run/`):

```bash
deploy/serve-local.sh start     # Postgres (nếu tắt) + API + tunnel, giữ Mac không ngủ
deploy/serve-local.sh status    # PID và health tại máy, qua Internet
deploy/serve-local.sh logs      # log API + tunnel
deploy/serve-local.sh stop
TRIAGE_EXTRACTOR=deterministic deploy/serve-local.sh restart   # không gọi LLM
```

`NEXT_PUBLIC_API_BASE=https://api.alertsense.id.vn` (biến production trên Vercel) cố định, nên sửa web xong chỉ cần
`vercel deploy --prod`; `vercel.json` khai báo framework Next.js (thiếu thì mọi trang 404). Máy chạy API phải bật,
có mạng và Docker; máy tắt thì web vẫn mở được nhưng mọi thao tác báo không kết nối được API.

## Màn hình

| Đường dẫn | Ai | API |
| --- | --- | --- |
| `/` | Mọi người | Trang giới thiệu (luôn tối), không gọi API ngoài kiểm phiên |
| `/login` | Mọi người | `POST /auth/login`, `GET /auth/me` |
| `/queue` | Tier-1, Tier-2 | `GET /clusters?in_family=true`, `POST /triage/{id}`, `POST /clusters/{id}/decision` (đóng một click); tìm theo mã cụm / rule / host / IP / sự cố, lọc family |
| `/clusters/[id]` | Tier-1, Tier-2 | `GET /clusters/{id}`, `GET /policies/{family}`, `GET /runs/{id}/ledger`, `GET /clusters/{id}/alerts` (alert gốc), `POST /triage/{id}` (kèm tiến trình), `POST /clusters/{id}/decision`, `GET /pseudonyms/{token}` (Tier-2) |
| `/incidents`, `/incidents/[id]` | Tier-1, Tier-2 | `GET /incidents`, `GET /incidents/{id}`: chuỗi tactic theo kill-chain, cụm theo từng bước, triage cả sự cố |
| `/audit` | Tier-2 | `GET /audit` (quyền `audit:read`): triage, quyết định, đổi trạng thái, xem giá trị gốc, tài khoản |
| `/feedback` | Tier-2 | `GET /feedback/stats` |
| `/users` | Admin | `GET/POST /users`, `PATCH /users/{id}` |

Sidebar chỉ hiện màn hình người đăng nhập có quyền (theo `permissions` của `/auth/me`); máy chủ vẫn kiểm lại mọi quyền.

## Quyết định

- **Dark mode:** nền than ấm + ánh hổ phách mờ, nhấn xanh của logo; đỏ / hổ phách / xanh lá chỉ dùng cho verdict. Tiêu đề IBM Plex Sans Condensed, thân bài Plex Sans, Plex Mono chỉ cho dữ liệu log.

- **Token** giữ trong `sessionStorage` của tab: đóng tab là đăng xuất; 401 thì về trang đăng nhập.
- **Chuỗi từ log** (`url`, `user_agent`, `full_log`, `command_line`; theo `untrusted_fields` / cờ `untrusted`) hiển thị bằng React dạng văn bản thuần, cắt độ dài, bọc `<untrusted>`; không dùng `innerHTML` hay markdown.
- **Tiến trình triage**: API trả kết quả một lần khi xong, nên UI chỉ hiện thời gian đã trôi và thanh ước tính theo chế độ điền slot, không giả lập bước đã xong.
- **"Dữ liệu còn thiếu"** hiện theo `verdict.label` / `unanswered_required` / slot `UNRESOLVED`, không theo `rule_applied` (`docs/routing.md` Q13).
- **Không có màn hình mô phỏng** của prototype: nó đọc dữ liệu của kịch bản thuộc tập test.

## Bộ điền slot bằng LLM (nhánh của Khoa, `docs/fact_extractor_llm.md`)

Máy chủ chọn bằng `TRIAGE_EXTRACTOR` (`deterministic` mặc định, `llm`, `llm-checked`) và `TRIAGE_PROVIDER`; UI chỉ hiển thị:

- Hàng đợi: chip "Điền slot" cho biết chế độ và model (`GET /api/v1/triage/config`).
- Chi tiết cụm: câu hỏi do LLM điền có nhãn **LLM** (lấy từ câu "Slot do LLM trích" mà pipeline ghi vào `verdict.reasoning`);
  panel verdict hiện model, chi phí, thời gian của lần triage.
- Phản hồi analyst (Tier-2): số lời gọi, chi phí, số lần LLM lệch bộ tất định từ lúc khởi động máy chủ.
- Khoá LLM sai hoặc LLM hỏng liên tiếp: triage trả 503 với thông báo chung (chi tiết chỉ ở log máy chủ).

## Chưa làm

Duyệt chặn IP / khoá tài khoản, gợi ý sửa policy, eval: chưa có API, ẩn khỏi sidebar. Xem giá trị gốc cần bảng `pseudonym_map` trong DB (chưa có lệnh nạp; UI báo rõ khi thiếu).
