# db/ — Schema Postgres của AlertSense (C1.1)

Thiết kế đầy đủ: `docs/superpowers/specs/2026-11-17-c1.1-postgres-schema-design.md`.

Alert gốc nằm trong OpenSearch. Postgres chỉ lưu kết quả xử lý (run, cụm, evidence, verdict) và thao tác của người (routing, feedback, phê duyệt, policy, suppression, audit).

## Chạy

```bash
make up            # bật Postgres (cùng hạ tầng B1.1)
make migrate       # chạy các file chưa chạy trong db/migrations/
make migrate-status
```

`scripts/migrate.py` đọc `DATABASE_URL`, mặc định là `postgresql://alertsense:alertsense@localhost:5432/alertsense`.

Nếu cổng 5432 trên máy đã có tiến trình khác giữ:

```bash
POSTGRES_PORT=5433 make up
DATABASE_URL=postgresql://alertsense:alertsense@localhost:5433/alertsense make migrate
```

Test DB (`tests/test_db/`) đọc `TEST_DATABASE_URL`, nếu không có thì đọc `DATABASE_URL`. Mỗi lần chạy, test tạo DB tạm `alertsense_test_*` rồi xoá khi xong, nên không đụng dữ liệu thật. Không kết nối được Postgres thì các test này tự skip.

```bash
TEST_DATABASE_URL=postgresql://alertsense:alertsense@localhost:5433/alertsense pytest tests/test_db -q
```

## Ai kết nối bằng user nào (0005)

- **Migration** chạy bằng user chủ (trong Docker là `alertsense`, superuser). Chỉ dùng user này cho `make migrate` và vận hành.
- **API (C1.2), agent, script nạp dữ liệu** kết nối bằng một user đăng nhập thuộc role `alertsense_app`. Role này không sở hữu bảng: không xoá / sửa được ledger, verdict, audit, không tắt được trigger, không đặt được `session_replication_role`, không đọc được `pseudonym_map.original_encrypted`.

Tạo user đăng nhập một lần cho mỗi môi trường, sau khi đã `make migrate`. Mật khẩu lấy từ `.env`, không commit:

```sql
CREATE ROLE alertsense_api LOGIN PASSWORD '<mật khẩu>' IN ROLE alertsense_app;
```

Sau đó đặt `DATABASE_URL` của API thành `postgresql://alertsense_api:<mật khẩu>@localhost:5432/alertsense`. Bảng mới ở migration sau phải `GRANT` tường minh cho `alertsense_app`; không có DEFAULT PRIVILEGES.

Xem giá trị gốc của một token: `SELECT reveal_pseudonym('USER_001')`. Hàm chỉ chạy khi `app.actor_id` là user `tier2` đang hoạt động, trả bản mã (API giải mã bằng key của guard D1.1) và ghi một dòng audit `REVEAL`.

## Thứ tự nạp dữ liệu (theo khoá ngoại)

`runs` → `clusters` → `evidence` → `verdicts`, sau đó tới `routing_decisions`, `feedback`, `approvals`.

- **runs**: cột phải khớp `payload` (bản ghi `contracts/run.json`). Sau khi tạo chỉ được ghi `finished_at` **một lần**, cập nhật cả cột lẫn payload:
  `UPDATE runs SET finished_at = $1, payload = jsonb_set(payload, '{finished_at}', to_jsonb($1::text)) WHERE run_id = $2`.
  Không xoá được run.
- **clusters**: cột phải khớp `payload` (`contracts/cluster.json`). `split` phải đúng với kịch bản theo bảng `scenario_splits` (khớp `SPLIT_OF` của B1.3). Sau khi nạp chỉ được đổi `queue_status`, `assigned_to`. Mỗi DB chỉ dùng một cấu hình cụm, vì `cluster_id` là khoá chính và tất định theo cấu hình. Đổi cấu hình cụm thì dùng DB mới.
- **evidence**, **verdicts**: run và cụm phải cùng `split` và `cluster_config_version` (R17.1); `question_id` phải thuộc template / policy có trong `run.template_versions` / `run.policy_versions` (R17.5); verdict family dùng đúng `run.policy_versions[family]` (R17.2).
- **verdicts**: chỉ insert cột `payload`, là nguyên bản ghi theo `contracts/verdict.json` (không khoá lạ, `schema_version` major 1). Mọi cột còn lại tự tách ra từ payload. Slot khác `UNRESOLVED` và câu trả lời khác `UNKNOWN` phải có bằng chứng (R12).
- **verdict_evidence**: do trigger ghi. Nếu verdict trích một evidence ID không có trong ledger của cùng run và cùng cụm thì DB từ chối cả verdict.
- **evidence**, **verdicts**, **verdict_evidence**, **audit_log**: chỉ ghi thêm. UPDATE, DELETE và TRUNCATE đều bị chặn. Muốn bỏ dữ liệu thử thì chạy `make reset` hoặc dùng DB riêng.
- **approvals**: approval `close` gắn với verdict chỉ được tạo khi verdict có `close_suggestion_allowed = true`.

Chưa kiểm ở DB: `matched_row` ≤ số dòng entailment của policy (cần đọc YAML). Lớp app kiểm bằng `src/agents/triage/contracts.py:check_run_consistency` (PR #84).

## Audit: API phải đặt danh tính người thao tác

Trong mỗi transaction có thao tác của người, API chạy:

```sql
SELECT set_config('app.actor_id',   '<uuid user>', true);   -- true = SET LOCAL
SELECT set_config('app.actor_role', 'tier1' | 'tier2' | 'admin', true);
SELECT set_config('app.request_id', '<request id>', true);  -- tuỳ chọn
```

Không đặt cả hai thì audit ghi `actor_role = 'system'` (seed, script). Các trường hợp bị từ chối, cả thao tác bị huỷ:

- đặt `app.actor_role` mà không có `app.actor_id`;
- role khai báo khác `users.role` của user đó, hoặc user không tồn tại;
- role lạ (không thuộc `tier1`, `tier2`, `admin`).

## Viết migration mới

- Đặt tên `NNNN_<mô tả>.sql` (4 chữ số, tăng dần) và chỉ viết SQL thuần, không dùng meta-command `\` của psql.
- **Không sửa file đã chạy.** `migrate.py` so sha256 (sau khi đổi CRLF về LF, nên checkout trên Windows vẫn khớp) và sẽ dừng với `ChecksumMismatchError`.
- Hai nhánh cùng thêm file cùng số thì `migrate.py` dừng với `DuplicateVersionError`: đổi số của file từ nhánh merge sau.
- Bảng mới: `GRANT` quyền tối thiểu cho `alertsense_app` ngay trong file đó (xem `0005_roles.sql`).
- Thêm giá trị enum bằng cách `ALTER TABLE ... DROP CONSTRAINT ck_... , ADD CONSTRAINT ck_... CHECK (...)`. Schema không dùng `CREATE TYPE`.
- Mỗi ràng buộc mới đi kèm một test trong `tests/test_db/`, kiểm đúng tên ràng buộc (`EXPECTED_CONSTRAINT`).
