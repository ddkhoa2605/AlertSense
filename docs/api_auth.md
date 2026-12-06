# API AlertSense: xác thực và phân quyền (C1.2)

Khung API cho mọi endpoint sau này (C2.1: hàng đợi, verdict, feedback, phê duyệt). Contract:
[`contracts/openapi.yaml`](../contracts/openapi.yaml), sinh từ code bằng `python -m src.api.openapi_export`
(test báo lỗi nếu file lệch code). Code: `src/api/` (bố cục ở mục "Cấu trúc code" bên dưới).

## Vai trò và quyền

Endpoint kiểm **quyền**, không so tên vai trò: thêm endpoint mới thì gắn `Depends(require(Permission.X))`.
Bảng dưới là `ROLE_PERMISSIONS` trong `src/api/auth/rbac.py` (theo đặc tả MVP mục 4).

| Quyền | Tier-1 | Tier-2 / Lead | Admin | Dùng cho |
| --- | :-: | :-: | :-: | --- |
| `queue:read` | ✓ | ✓ | | Hàng đợi, chi tiết điều tra |
| `verdict:review` | ✓ | ✓ | | Xác nhận / sửa verdict severity thấp–trung bình, xác nhận gợi ý đóng |
| `escalate` | ✓ | ✓ | | Đẩy cụm lên Tier-2 |
| `verdict:review_high` | | ✓ | | Severity cao, `NEEDS_EVIDENCE`, sự cố đa alert (routing 2–4) |
| `action:approve` | | ✓ | | Chặn IP / khoá tài khoản (routing 1, bắt buộc duyệt) |
| `policy:approve` | | ✓ | | Question template, family policy (`GET /policies/review`, `POST /policies/{family}/suggestions/{id}/approve`, xem `docs/review.md`), giá trị theo môi trường |
| `suppression:approve` | | ✓ | | Duyệt mẫu benign vào suppression list (D1.8) |
| `pseudonym:reveal` | | ✓ | | Xem giá trị gốc của token |
| `eval:read` | | ✓ | | Eval và chi phí |
| `audit:read` | | ✓ | | Audit log (`GET /audit`): ai triage, ai quyết định, ai xem giá trị gốc. Không cấp Admin để giữ tách nhiệm vụ (Admin và Tier-2 không chung quyền) |
| `users:manage` | | | ✓ | Tạo, đổi vai trò, khoá tài khoản |
| `routing:configure` | | | ✓ | Ngưỡng routing |
| `suppression:manage` | | | ✓ | Bật / tắt, sửa điều kiện suppression |

## Quyết định

| # | Vấn đề | Chọn | Lý do |
| --- | --- | --- | --- |
| Q1 | Admin có quyền Tier-2 không | Không: admin chỉ quản trị hệ thống | Tách nhiệm vụ. Khớp `reveal_pseudonym()` trong DB (0005) chỉ cho `tier2`; người cần cả hai thì dùng hai tài khoản |
| Q2 | Lấy vai trò từ token hay từ DB | Mỗi request đọc lại user từ DB; vai trò trong token phải khớp | Khoá tài khoản hoặc đổi vai trò có hiệu lực ngay, không chờ token hết hạn (60 phút) |
| Q3 | Thuật toán token | JWT HS256, `iss = alertsense`, bắt buộc `exp`, `iat`, `sub`, `role`; cố định thuật toán khi giải mã | Một dịch vụ vừa ký vừa kiểm nên không cần khoá bất đối xứng; cố định thuật toán chặn `alg: none` |
| Q4 | Thiếu `JWT_SECRET` | Đăng nhập trả 503, không có giá trị mặc định; bí mật < 32 byte bị từ chối | Fail closed: không thể vô tình chạy với bí mật yếu |
| Q5 | Băm mật khẩu | argon2id (`argon2-cffi`), mật khẩu ≥ 12 ký tự | Chuẩn hiện hành; email không tồn tại vẫn chạy verify với hash giả để không lộ email qua thời gian phản hồi |
| Q6 | Thông báo lỗi đăng nhập | Một thông báo chung cho email sai, mật khẩu sai, tài khoản bị khoá | Không cho dò email nào có tài khoản |
| Q7 | Audit | Mọi thao tác ghi đặt `app.actor_id`, `app.actor_role`, `app.request_id` (`X-Request-ID` của client hoặc sinh mới) | Trigger audit (0002, 0005) ghi đúng người; xem giá trị gốc ghi dòng `REVEAL` |
| Q8 | Kiểm quyền xem giá trị gốc ở đâu | Cả API (`pseudonym:reveal`) lẫn DB (`reveal_pseudonym()`) | Phòng thủ nhiều lớp: có test gọi thẳng DB bằng actor Tier-1 và bị chặn |
| Q9 | Contract OpenAPI | Sinh từ router AlertSense, không gồm API chat của template | Contract mô tả sản phẩm; test bắt lệch giữa file và code |
| Q10 | Phạm vi `GET /clusters/{id}/alerts/{doc_id}` (raw alert, D13) | `queue:read`; `doc_id` thuộc cụm, hoặc là `source.doc_id` của evidence trong run mới nhất của cụm với `source.index` = index alert của cụm; alert phải cùng split + kịch bản. Ngoài phạm vi trả 404 như nhau; `Cache-Control: no-store` | Repo chưa có tenant nên phạm vi tạm là split + kịch bản. Một mã 404 chung để không dò được doc_id nào tồn tại. Cùng đường giả danh với `/clusters/{id}/alerts`, giữ `untrusted_fields`, không reveal (reveal chỉ qua `/pseudonyms/{token}`) |
| Q11 | `GET /clusters/{id}/investigation-summary` (D13) | Dựng khi đọc từ verdict + routing + ledger của run mới nhất, không lưu. Chưa triage: 404. Body tất định; giờ dựng ở header `X-Generated-At`. Builder báo vi phạm hợp đồng: 500 với thông báo chung, log cluster_id / run_id | Summary không được đổi verdict / route; hai lần gọi trên cùng snapshot phải giống hệt từng byte để so sánh và cache được. Không trả bản dở |

## Cấu trúc code

Chia theo tính năng; mỗi package có cùng kiểu file: `router.py` (endpoint), `schemas.py` (model request /
response), `deps.py` (dependency FastAPI), tầng dữ liệu (`repository.py` / `service.py`, không import FastAPI).

```
src/api/
  router.py            # gộp router các tính năng, gắn dưới /api/v1 (main.py, openapi_export.py)
  openapi_export.py    # sinh contracts/openapi.yaml
  routes.py            # API chat của template, không thuộc contract
  core/                # hạ tầng dùng chung
    db.py              #   kết nối Postgres, actor_transaction (audit)
    deps.py            #   get_connection, request_id
  auth/
    rbac.py            #   Role, Permission, ROLE_PERMISSIONS, Actor
    security.py        #   argon2, JWT, chính sách mật khẩu
    deps.py            #   get_current_user, require(Permission.X)
    router.py          #   /auth/login, /auth/me
  users/
    repository.py      #   kho tài khoản Postgres + bản trong bộ nhớ cho test
    router.py          #   /users (admin)
    cli.py             #   tạo admin đầu tiên
  pseudonyms/
    service.py         #   gọi reveal_pseudonym() và giải mã
    router.py          #   /pseudonyms/{token} (Tier-2)
```

Chiều phụ thuộc: `core` ← `auth.rbac` ← `users` ← `auth.deps` ← các router. `core` không import tính năng
nào. Tính năng mới của C2.1 (hàng đợi, verdict, phê duyệt) thêm một package cùng kiểu rồi `include_router`
trong `src/api/router.py`.

## Chạy

```bash
# .env: DATABASE_URL (user thuộc role alertsense_app, xem db/README.md), JWT_SECRET, ALERTSENSE_PSEUDONYM_KEY
make migrate
python -m src.api.users.cli --email admin@alertsense.local --name Admin --role admin   # admin đầu tiên
uvicorn src.main:app --reload    # http://localhost:8000/docs
```

Sau đó admin tạo tài khoản Tier-1 / Tier-2 qua `POST /api/v1/users`.

## Chưa làm (để sau)

- Giới hạn số lần đăng nhập sai, khoá tạm theo IP: chưa có, cần trước khi deploy ra ngoài máy lab.
- Refresh token, đăng xuất phía server: token sống 60 phút; khoá tài khoản là cách thu hồi ngay.
- Kết nối DB mở mới cho mỗi request; đổi sang pool khi C2.1 có tải thật.
