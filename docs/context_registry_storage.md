# Context Registry: lưu trữ Postgres (Q4, migration 0012)

Viết cho: Quân (hiện thực), Khoa và Dương (review ngữ nghĩa bảo mật). Trạng thái: **hướng dẫn hiện thực, chưa có code Postgres**. Căn cứ là code trên `main` (`src/context_registry/`), không phải thiết kế trừu tượng: khi tài liệu này lệch code thì code đúng, và báo Khoa để sửa tài liệu.

Các tên bảng và cột ở mục 4 là **đề xuất**. Các quy tắc ở mục 2 là **bắt buộc**: chúng đã có test, kho Postgres phải qua cùng bộ test đó.

## 1. Phạm vi và phân vai

| Việc | Ai |
|---|---|
| Kho Postgres thay `InMemoryRegistryStore`, migration, quyền DB, test đồng thời trên Postgres thật | Quân |
| Logic nghiệp vụ: `lifecycle.py`, `authority.py`, `contract.py`, `identity.py`, `candidates.py`, `snapshot.py` | Khoa giữ. Cần sửa thì báo Khoa kèm test tái hiện |
| Review bảo mật kho (khóa, audit, quyền) | Dương |
| Chế độ `LEGACY` / `SHADOW` / `ACTIVE` | Khoa. Không bật `ACTIVE` trong Q4 |

**Nguyên tắc chính: không viết lại logic trong SQL.** `materialize()` và `effective_authorization()` (`lifecycle.py`) là hàm thuần trên `(base, events, as_of)`. Kho Postgres chỉ tải `base` và `events` của mục rồi gọi lại đúng hai hàm đó. Như vậy hiệu lực thực, hết hạn, thu hồi, phụ thuộc và phạm vi cho cùng kết quả ở hai kho.

## 2. Hợp đồng bắt buộc (đã có test trên kho in-memory)

| # | Quy tắc | Nơi trong code | Điều cần chú ý ở Postgres |
|---|---|---|---|
| 1 | **Event-sourced.** Trạng thái dựng lại từ sự kiện có `recorded_at <= as_of`; không có cột "trạng thái hiện tại" làm nguồn sự thật | `materialize` | Bảng sự kiện chỉ thêm. Không `UPDATE` mục để đổi trạng thái |
| 2 | **Hết hạn tính lúc đọc**, không cần worker. `EXPIRY_RECORDED` chỉ để hậu kiểm | `effective_authorization` | Không viết job đặt `status='EXPIRED'` rồi dựa vào nó |
| 3 | **`seq` cấp trong khóa theo đúng thứ tự commit**, liền mạch, không có lỗ | `_emit` | Xem mục 5: dùng chuỗi `seq` do ứng dụng cấp dưới khóa, **không** dùng `SERIAL` / `IDENTITY` (sequence Postgres không đảm bảo liền mạch theo thứ tự commit) |
| 4 | **`recorded_at` do kho gán**, đơn điệu, không nhận từ client; đồng hồ không chạy lùi | `_now` | Gán trong khóa: `max(recorded_at của sự kiện cuối, now())` |
| 5 | **Audit hash chain**: mỗi sự kiện có `prev_hash` và `hash`; sửa bất kỳ trường nào bị `verify_audit_chain` phát hiện | `_event_hash`, `verify_audit_chain` | Tính hash **trong Python** bằng đúng hàm `_event_hash`, không tính trong SQL (xem mục 6) |
| 6 | **Duyệt gắn `content_hash`**; lệch thì `ConflictError` (409) | `approve` | `content_hash(item)` tính từ mục đã dựng lại, đọc trong cùng giao dịch |
| 7 | **Không tự duyệt** (`approved_by` trùng `proposed_by`, sau chuẩn hóa `principal`) | `approve` | Chuẩn hóa chỗ duy nhất, không so chuỗi thô trong SQL |
| 8 | **Duyệt kiểm hết trước khi ghi**: mọi phiên bản bị thay được kiểm quyền và version trước khi ghi bất kỳ sự kiện nào | `approve` | Toàn bộ `approve` (kiểm, `APPROVED`, các `SUPERSEDED`) trong **một giao dịch**; lỗi thì không để lại gì |
| 9 | **Quyền theo `(environment, kind, hosts)`** cho cả đọc lẫn ghi | `AuthorityTable` | Xem mục 7 |
| 10 | **`read_authorized`: id không tồn tại và id không được phép trả cùng một lỗi** | `read_authorized` | Không viết truy vấn lộ sự tồn tại (ví dụ trả 403 cho id có thật, 404 cho id không có). API trả 404 cho cả hai |
| 11 | **`commit_if_valid` nguyên tử**: kiểm hiệu lực và ghi verdict trong cùng một khóa; nếu có sự kiện nhạy cảm sau `started_seq` thì hạ gợi ý đóng về `NEEDS_EVIDENCE` | `commit_if_valid` | Xem mục 5. TP không có gợi ý đóng thì **không bị chặn** |
| 12 | **Mục đã duyệt không sửa tại chỗ**: `EVIDENCE_UPDATED` chỉ cho `CANDIDATE`, `UNDER_REVIEW`, `NEEDS_REVIEW`; đã duyệt phải tạo phiên bản mới | `update_candidate_evidence` | Đừng thêm đường `UPDATE evidence` trực tiếp |
| 13 | **Admin không duyệt, không tự cấp quyền nghiệp vụ**, không cấp `context:approve` cho Admin | `AuthorityTable.grant` | Giữ nguyên các kiểm tra, xem mục 7 |
| 14 | **Vô hiệu hóa khi `config_fingerprint` đổi**; kiểm và ghi trong cùng một khóa; mục bị thu hồi giữa chừng thì trả `False`, không ném | `invalidate_if_fingerprint_changed` | Một giao dịch, khóa cùng mức với `approve` |
| 15 | **Hàng đọc nội bộ** (`get`, `item_ids`, `effective`) không kiểm quyền; **API phải đi qua `read_authorized`** | `store.py` | Handler không gọi thẳng `get` |

## 3. Giao diện cần hiện thực

`RegistryStore` (Protocol trong `store.py`) chỉ là phần tối thiểu. Lõi và test còn dùng các phương thức sau của `InMemoryRegistryStore`, nên `PostgresRegistryStore` phải có đủ cùng chữ ký:

`propose`, `submit`, `approve`, `reject`, `revoke(..., emergency)`, `invalidate`, `invalidate_if_fingerprint_changed`, `correct_evidence`, `update_candidate_evidence`, `get`, `item_ids`, `all_item_ids`, `read_authorized`, `effective`, `commit_if_valid`, `read_verdict_suggestion`, `events_for`, `verify_audit_chain`, `log_snapshot`, `registry_seq`, `current_time`, và hook `on_stale`.

Lỗi giữ nguyên kiểu để API ánh xạ mã HTTP: `ConflictError` (409), `ValidationFailedError` (422, có `errors`), `LifecycleError` (chuyển trạng thái không hợp lệ; mã HTTP theo bảng lỗi trong `docs/context_registry_api.md`), `PermissionDeniedError` (403 hoặc 404 khi đọc). Khóa chính trùng (`id` đã có) phải thành `ConflictError("id đã tồn tại")`, không để lọt `IntegrityError` ra API.

**Cách kiểm tra đúng:** biến fixture `world` trong `tests/test_context_registry/test_store.py` thành fixture có tham số (in-memory, Postgres), để **cùng một bộ test** chạy trên cả hai kho. Kho Postgres chưa xong khi chưa qua toàn bộ bộ này. Thêm test đồng thời riêng cho Postgres (mục 8).

## 4. Lược đồ đề xuất (0012)

Quy ước migration của repo (`db/README.md`, `scripts/migrate.py`): file `NNNN_mô_tả.sql`, chạy theo thứ tự trong một giao dịch, sửa file đã chạy thì lỗi checksum, bảng mới phải `GRANT` tường minh cho `alertsense_app` (0005, không dùng DEFAULT PRIVILEGES), enum kiểm bằng `CHECK` (không `CREATE TYPE`). Kiểm số thứ tự lúc làm: `0011` là số cao nhất trên `main` khi viết tài liệu này; `migrate.py` báo `DuplicateVersionError` nếu hai nhánh cùng số.

**`context_item`** (bản gốc của từng phiên bản; **bất biến sau khi ghi**)

| Cột | Ghi chú |
|---|---|
| `id text PK` | trùng thì `ConflictError` |
| `lineage_id text NOT NULL`, `version int NOT NULL` | chỉ mục `(lineage_id, version)` |
| `kind`, `environment`, `provenance_class` | `CHECK` theo `contracts/context_item.json` |
| `proposed_by text NOT NULL`, `recorded_at timestamptz NOT NULL` | `proposed_by` đã chuẩn hóa bằng `principal` |
| `doc jsonb NOT NULL` | **toàn bộ** mục như dict mà `materialize` nhận (gồm `claim`, `scope`, `evidence`, `requires`, `config_fingerprint`). Đây là nguồn để dựng lại; các cột trên chỉ để lọc, sinh từ `doc` hoặc kiểm khớp |

Gợi ý: sinh các cột lọc bằng `GENERATED ALWAYS AS (doc ->> '...') STORED`, theo cách bảng `verdicts` trong 0001. Chỉ mục GIN cho `doc` khi cần lọc theo `scope.hosts`. `UNIQUE (lineage_id, version)` là tùy chọn: kho in-memory hiện **không** chặn ở `propose` (chỉ chặn lúc `approve`), nên thêm ràng buộc này đổi chỗ lỗi xuất hiện: cần thống nhất với Khoa.

**`context_event`** (sổ sự kiện, chỉ thêm)

| Cột | Ghi chú |
|---|---|
| `seq bigint PK` | cấp bởi ứng dụng dưới khóa, liền mạch từ 1 |
| `item_id text NOT NULL REFERENCES context_item(id)`, `lineage_id text NOT NULL` | chỉ mục `(item_id, seq)` để `events_for` |
| `type text NOT NULL` | `CHECK` trong `PROPOSED, SUBMITTED, APPROVED, REJECTED, REVOKED, INVALIDATED, SUPERSEDED, EVIDENCE_UPDATED, EVIDENCE_CORRECTED, EXPIRY_RECORDED` |
| `actor text NOT NULL` | dạng `principal` (ví dụ `user:...`, `extractor:apt_sources@1`, `system:invalidation`) |
| `recorded_at timestamptz NOT NULL` | |
| `payload jsonb NOT NULL` | |
| `prev_hash text NOT NULL`, `hash text NOT NULL UNIQUE` | `hash` là 64 ký tự hex |

Dùng lại `forbid_change()` của 0002: trigger `BEFORE UPDATE OR DELETE` và `BEFORE TRUNCATE` như `evidence` và `verdicts`. `alertsense_app` chỉ có `SELECT, INSERT` trên hai bảng này.

**`context_chain_head`** (một dòng): `id int PK CHECK (id = 1)`, `last_seq bigint`, `last_hash text`, `last_recorded_at timestamptz`. Dòng này là điểm khóa của mục 5. Khởi tạo bằng `INSERT ... (1, 0, '', ...)` trong chính migration.

**Authority** (mục 7): `context_grant` và `context_authority_audit`.

**Ngoài 0012**, dùng cùng quy ước và nên tách file để review nhỏ:

| Bảng | Thay cho | Ghi chú |
|---|---|---|
| `context_dep`, `context_queue`, `context_decision` | `DependencyDb` (SQLite, `dependencies.py`) | `UNIQUE(event_id, cluster_id)` giữ nguyên chống trùng; `lease` dùng `SELECT ... FOR UPDATE SKIP LOCKED` thay cho `BEGIN IMMEDIATE`; `context_decision` chỉ thêm (quyết định mới, không sửa cũ); lease hết hạn quá `max_attempts` vào `DEAD` |
| `context_snapshot` | `build_snapshot` | `context_snapshot_id` là băm của manifest; chỉ thêm, bất biến |
| `context_cutover_mode`, `context_cutover_audit` | `CutoverFlags` | chuyển chế độ có điều kiện nghiệm thu (`ACCEPTANCE_GATES`), thứ tự phụ thuộc (`DEPENDS_ON`), audit |

Bản ghi verdict dùng bảng `verdicts` hiện có (0001, chỉ thêm, `payload jsonb`). **Không đổi schema `verdicts`** khi chưa thống nhất với Khoa; ở kho in-memory, `commit_if_valid` thêm `committed_seq`, `stale`, `stale_reasons` ngay vào dict verdict (xem mục 9 về chỗ lưu chúng ở Postgres).

## 5. Khóa và giao dịch

Hiện tại **một** `RLock` bao mọi thao tác, nên mọi bất biến ở mục 2 đúng nhờ tuần tự hóa toàn cục. Comment trong code nói "advisory lock theo `lineage_id`", nhưng **khóa theo `lineage_id` một mình là chưa đủ**: `seq` và chuỗi `prev_hash` là toàn cục (`len(self._log)`), nên mọi thao tác ghi sự kiện phải được tuần tự hóa trên chuỗi đó.

Đề xuất hai tầng khóa, luôn lấy **theo đúng thứ tự này** để tránh deadlock:

1. `pg_advisory_xact_lock(hashtextextended(lineage_id, 0))`: tuần tự hóa các thao tác trên cùng lineage (`approve` đọc mọi phiên bản của lineage để kiểm và thay thế; hai người duyệt hai phiên bản cùng lineage không được chạy đồng thời).
2. `SELECT ... FROM context_chain_head WHERE id = 1 FOR UPDATE`: tuần tự hóa việc cấp `seq`, `prev_hash`, `recorded_at`. Mọi `INSERT` vào `context_event` thực hiện trong khi giữ khóa này, nên `seq` đúng thứ tự commit.

| Thao tác | Khóa |
|---|---|
| `propose`, `submit`, `reject`, `revoke`, `invalidate*`, `correct_evidence`, `update_candidate_evidence`, `approve` | (1) lineage của mục, rồi (2) `FOR UPDATE` |
| `commit_if_valid` | chỉ (2) ở chế độ **`FOR SHARE`**, giữ tới hết giao dịch ghi verdict |

`FOR SHARE` xung đột với `FOR UPDATE`: trong lúc `commit_if_valid` kiểm hiệu lực rồi ghi verdict thì không sự kiện nhạy cảm nào chen vào được (đó chính là tính nguyên tử mà bộ test "race thu hồi vs commit" kiểm). Nhiều `commit_if_valid` chạy song song được với nhau. `commit_if_valid` đọc nhật ký từ `started_seq`, kiểm các sự kiện `REVOKED`, `INVALIDATED`, `SUPERSEDED`, `EVIDENCE_CORRECTED` của các `refs`, rồi tính lại hiệu lực thực của từng ref.

Hệ quả: ghi sự kiện bị tuần tự hóa toàn cục. Chấp nhận được vì ghi chỉ do thao tác của người (đề xuất, duyệt, thu hồi) và import; **đọc không khóa**, nên đường triage không bị chặn. Nếu sau này cần chuỗi theo từng lineage thì đổi ngữ nghĩa `registry_seq` và `verify_audit_chain`: phải thống nhất với Khoa trước, đừng tự đổi.

Mức cô lập: `READ COMMITTED` đủ khi giữ khóa như trên. Không dùng `SERIALIZABLE` để thay cho khóa.

## 6. Audit hash chain

- Hash tính trong Python bằng đúng `_event_hash` (`store.py`): SHA-256 của JSON `sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str`, bỏ khóa `hash`. Đừng viết lại bằng `digest()` trong SQL: khác một dấu cách hay thứ tự khóa là chuỗi hỏng.
- Dùng cùng hàm định dạng thời gian `_iso()` cho `recorded_at` khi băm. Postgres lưu microsecond và `datetime` của Python cũng microsecond, nhưng **phải có test khứ hồi** (ghi, đọc lại, `verify_audit_chain` vẫn đúng), kể cả mili giây `.000` và múi giờ.
- Trong khóa (2): đọc `last_seq`, `last_hash`, tính sự kiện mới (`seq = last_seq + 1`, `prev_hash = last_hash`), `INSERT`, rồi `UPDATE context_chain_head`.
- `verify_audit_chain` đọc theo `seq`, kiểm `seq` liền mạch, `prev_hash` nối đúng và hash tính lại khớp. Cần một đường quét theo lô cho chuỗi lớn.
- Giới hạn đã biết (reviewer đã nêu): chuỗi **chưa có neo bên ngoài**, nên cắt đuôi chuỗi không bị phát hiện. Ngoài phạm vi Q4; nếu muốn, định kỳ xuất `(last_seq, last_hash)` ra nơi tách biệt (ghi vào `audit_log` bằng user khác, hoặc ra tệp ký). Ghi thành việc riêng, đừng làm lặng lẽ.

## 7. Authority

`AuthorityTable` giữ danh sách `Grant(user, permission, environment, kinds, hosts)` và một `audit` list (hiện **không** có hash chain). Trên Postgres:

- `context_grant`: `user text`, `permission text` (`CHECK` trong `PERMISSIONS` của `authority.py`), `environment text`, `kinds text[]` (rỗng = mọi kind), `hosts text[]` (rỗng = mọi host), `granted_by`, `granted_at`, `revoked_at`. Thu hồi grant là **thêm** `revoked_at`, không xóa dòng.
- `context_authority_audit`: chỉ thêm, ghi `GRANT` / `REVOKE_GRANT` với `by`, `user`, `permission`, `environment`, `kinds`, `hosts`.
- Giữ nguyên bốn ràng buộc ở `grant()` và thêm test: chỉ Admin cấp; Admin không tự cấp quyền nghiệp vụ cho mình (trừ `context:settings`); không cấp `context:approve` cho Admin; `context:revoke_emergency` chỉ cấp cho Admin.
- `Grant.covers`: grant có `hosts` giới hạn thì mục **không có host** không nằm trong grant, và tập host của mục phải là tập con. Cần có test cho đúng ca này vì SQL dễ viết sai chiều bao hàm.
- Danh sách Admin lấy từ `users.role = 'admin'` đang hoạt động, thay cho tập `admins` truyền vào constructor.
- `principal()` chuẩn hóa: trim, chữ thường, thiếu tiền tố thì thêm `user:`. **Cần Khoa chốt dạng khóa của người dùng thật** (ví dụ `user:<users.id>`), vì nó đi vào `proposed_by`, `approved_by`, audit và so sánh tự duyệt. Chưa chốt thì đừng lưu tên hiển thị hay email làm khóa.

Quyền theo vai trò (RBAC, `src/api/auth/rbac.py`) là điều kiện cần; authority này là điều kiện đủ, kiểm ở handler cho cả đọc lẫn ghi. Thu hồi khẩn: quyền riêng `context:revoke_emergency` (Admin), `post_review_required: true` trong payload.

## 8. Kế hoạch triển khai và kiểm thử

Thứ tự đề xuất, mỗi bước một PR nhỏ:

1. Migration 0012 (`context_item`, `context_event`, `context_chain_head`, `context_grant`, `context_authority_audit`), `GRANT`, trigger chỉ thêm, test migration (theo mẫu `tests/test_db/`, tự skip khi không có Postgres).
2. `PostgresRegistryStore` cho `propose`, `get`, `events_for`, `item_ids`, `read_authorized`, `effective` (đọc và dựng lại). Chạy bộ test chung ở chế độ đọc.
3. Các thao tác ghi và khóa của mục 5, rồi `commit_if_valid`.
4. Hàng đợi, dependency, quyết định, snapshot, cutover (file migration riêng).
5. Nối API (handler của Q1-Q3) sang kho Postgres qua cấu hình; mặc định vẫn in-memory cho test.

Test bắt buộc trên Postgres thật (ngoài bộ test chung):

| Ca | Kỳ vọng |
|---|---|
| Hai người duyệt cùng mục đồng thời | đúng một bên thành công, bên kia `ConflictError`; `seq` liền mạch, chuỗi hash hợp lệ |
| `approve` của hai phiên bản cùng lineage đồng thời | không có hai phiên bản cùng `APPROVED` |
| `commit_if_valid` chạy song song với `revoke` của một ref | kết quả là verdict bị hạ về `NEEDS_EVIDENCE` **hoặc** `revoke` đến sau khi verdict đã commit; không có trạng thái lửng. Test **không rỗng**: phải ép được cả hai thứ tự |
| `approve` lỗi giữa chừng (ví dụ người duyệt thiếu quyền trên phiên bản bị thay) | không ghi sự kiện nào, `seq` không nhảy |
| Sửa trực tiếp một dòng `context_event` bằng user chủ | `verify_audit_chain` trả `False` |
| `UPDATE` / `DELETE` / `TRUNCATE` `context_event` bằng `alertsense_app` | bị từ chối |
| Khứ hồi thời gian | hash khớp sau khi ghi và đọc lại, kể cả `recorded_at` có phần lẻ giây bằng 0 |
| Đồng hồ máy chạy lùi | `recorded_at` vẫn không giảm |
| Đọc id không tồn tại và id ngoài phạm vi | cùng một lỗi |
| Admin cấp `context:approve` cho Admin / tự cấp quyền | bị từ chối, có test cho từng nhánh |

**Quay lui (rollback).** `migrate.py` **chỉ chạy tiến** (file `NNNN_*.sql`, không có "down"); sửa schema bằng file migration mới. Vì vậy "có đường lùi" nghĩa là: đặt script gỡ ở thư mục **không** nằm trong `db/migrations/` (ví dụ `db/rollback/0012_context_registry_down.sql`, chạy tay có xác nhận), thử trên bản sao dữ liệu, và ghi vào runbook. Đừng đặt file down vào `db/migrations/`: `migrate.py` sẽ chạy nó như một migration tiến.

**Vận hành:** `LEGACY` vẫn là mặc định; Postgres chỉ thay nơi lưu, không đổi chế độ. Bảng `assets` và `allowlist` (0010) vẫn là nguồn của đường legacy cho tới khi cutover từng kind, **không xóa** trong Q4.

## 9. Điểm cần thống nhất với Khoa trước khi code

1. **Khóa và chuỗi toàn cục** (mục 5): đồng ý ghi tuần tự hóa toàn cục bằng `context_chain_head`, hay đổi sang chuỗi theo lineage (đổi ngữ nghĩa `registry_seq`).
2. **Dạng khóa người dùng** (`principal`, mục 7).
3. **Metadata `commit_if_valid` trong `verdicts`**: giữ trong `payload` hay thêm bảng phụ (ví dụ `context_verdict_commit`).
4. **`UNIQUE (lineage_id, version)`** ở `propose` (mục 4).
5. **Coverage store** (`GET /coverage`): hiện coverage khai báo nằm ở `config/coverage.yaml` (PR #226) và thiết kế nói coverage operational/data có kho riêng append-only. Q5 sẽ cần quyết định nguồn; **không** đưa vào 0012 nếu chưa thống nhất.
6. **Neo ngoài cho audit chain** (mục 6): có làm không, và khi nào.

## 10. Không làm trong Q4

Bật `ACTIVE`, xóa đường legacy, đổi hợp đồng API hay `contracts/*.json`, đổi logic trong `lifecycle.py` / `authority.py` / `contract.py`, đổi schema `verdicts`, nối `dns_resolver` và `known_application_behavior` vào pipeline. Thấy cần thì mở issue và báo Khoa.
