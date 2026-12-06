# Context Registry: hợp đồng API và UI (cho Quân)

Trạng thái: **hợp đồng đã chốt, handler chưa hiện thực** (`src/api/context_registry/router.py` trả 501). Nguồn sự thật: `contracts/openapi.yaml` (sinh từ router, test kiểm đồng bộ) và các JSON Schema trong `contracts/` (`context_item.json`, `context_candidate.json`, `observation_evidence.json`...). Thiết kế: `docs/context_registry.md`. Lõi nghiệp vụ đã có ở `src/context_registry/` (kho in-memory, hiệu lực thực, quyền, snapshot); Quân hiện thực handler bằng cách gọi lõi, phiên bản Postgres thay kho in-memory sau (migration 0012).

## Nguyên tắc (không đổi khi hiện thực)

1. **`status` khác hiệu lực thực.** `status` là trạng thái ghi; hiệu lực thực (`effective_authorization`) tính tại `as_of` cho một yêu cầu cụ thể (host, điểm quan sát, path). Hết hạn tự có hiệu lực theo thời gian, không cần worker.
2. **Quyền kiểm ở cả đọc và ghi theo `(environment, kind, scope)`.** Quyền theo vai trò (`context:*`) chỉ là điều kiện cần; điều kiện đủ là bản ghi authority. Id không tồn tại và id không được phép đọc trả **cùng một lỗi** (404), không lộ sự tồn tại.
3. **Không tự duyệt**; Admin **không duyệt**, không tự cấp quyền cho mình. Thu hồi khẩn là quyền riêng `context:revoke_emergency` (Admin), không kèm approve, hậu kiểm bắt buộc.
4. **Duyệt gắn với `content_hash`** (băm của claim, scope, evidence, requires, config_fingerprint). Client gửi lại băm đã xem; lệch thì 409. `content_hash` cũng là ETag của mục; mọi ghi gửi `If-Match`.
5. **Mục đã duyệt không sửa tại chỗ.** Muốn đổi claim/scope/evidence: `POST /context/items` với `lineage_id` cũ và `version` lớn hơn, rồi duyệt lại.
6. **Không có mục nào AUTHORIZED chỉ vì "quan sát được"**: ứng viên (`CANDIDATE`) luôn chưa có hiệu lực. UI phải gắn nhãn rõ.
7. **Tác động hiển thị là "ước tính, chưa kiểm chứng"** (`fast_estimate.label`); không bao giờ trình bày như kết quả vận hành.
8. Không hiển thị cấu hình thô (raw config) hay bí mật; chỉ `fields_used`, `locator`, `sha256`.

## Quyền

| Quyền | Tier-1 | Tier-2 | Admin | Ghi chú |
|---|---|---|---|---|
| `context:read` | có | có | không | xem danh sách, chi tiết, hàng đợi, ứng viên, audit |
| `context:propose` | có | có | không | đề xuất, gửi duyệt |
| `context:approve` | không | có | **không** | duyệt, từ chối, duyệt theo bó; cần authority |
| `context:revoke` | không | có | không | thu hồi thường; cần authority |
| `context:revoke_emergency` | không | không | có | `POST .../emergency-revoke`; không kèm approve |
| `context:settings` | không | không | có | authority, nguồn, retention, cutover |

Admin không có `context:read`: trang Cài đặt hiển thị authority và cấu hình, không hiển thị nội dung mục. Thu hồi khẩn theo id lấy từ cảnh báo vận hành hoặc runbook (quyết định giữ tách nhiệm `admin ∩ tier2 = ∅` của `tests/test_api/test_rbac.py`; nếu đội muốn Admin xem được mục thì cần một quyền đọc riêng, quyết định của Khoa).

Authority là bản ghi `(user, permission, environment, kinds[], hosts[])`: `kinds` rỗng = mọi kind; `hosts` rỗng = mọi host; có `hosts` thì chỉ mục có `scope.hosts` nằm trong tập đó (mục không có host không khớp). Admin không cấp `context:approve` cho Admin; không tự cấp quyền nghiệp vụ cho chính mình.

## Endpoint

Tất cả dưới `/api/v1/context`. Mô hình request/response: `src/api/context_registry/schemas.py`.

| Phương thức, đường dẫn | Quyền | Mục đích |
|---|---|---|
| `GET /items?environment&kind&status&host&effective_at&cursor&limit` | read | danh sách, chỉ mục người gọi có authority đọc |
| `GET /items/{id}?as_of&host&observation_point&path` | read | chi tiết + `content_hash`; có đủ tham số thì kèm `effective_authorization` (`authorized`, `reasons[]`) |
| `GET /items/{id}/history` | read | sự kiện bất biến của mục |
| `GET /candidates?environment&kind&identity_state` | read | ứng viên do Candidate Generator gom, kèm `fast_estimate` |
| `GET /queue?environment` | read | hàng đợi duyệt theo bó (mục, phụ thuộc, tác động ước tính) |
| `GET /missing?environment&cluster_id` | read | context còn thiếu theo cụm |
| `GET /affected?event_seq` | read | cụm bị ảnh hưởng bởi một sự kiện Registry |
| `GET /identity/resolve?environment&traffic_ip&event_time&observation_point&as_of` | read | `RESOLVED` / `AMBIGUOUS` / `UNKNOWN`; **không nhận `agent_ip`** |
| `GET /coverage?source_id` | read | bằng chứng coverage append-only |
| `GET /snapshots/{id}` | read | manifest snapshot |
| `GET /schemas/{name}` | read | JSON Schema cho form UI |
| `GET /audit?item_id&actor&cursor` | read | nhật ký hash chain |
| `POST /items` | propose | đề xuất mục hoặc phiên bản mới (luôn `CANDIDATE`) |
| `POST /items/{id}/submit` | propose | `CANDIDATE`/`NEEDS_REVIEW` -> `UNDER_REVIEW` |
| `POST /items/{id}/approve` | approve | body `content_hash`, `expires_at`, `reviewed_evidence_ids`; duyệt lại sau vô hiệu hóa kèm `config_fingerprint` mới |
| `POST /items/{id}/reject` | approve | bắt buộc `reason` |
| `POST /items/{id}/revoke` | revoke | thu hồi thường |
| `POST /items/{id}/emergency-revoke` | revoke_emergency | thu hồi khẩn (Admin) |
| `POST /bundles/{bundle_id}/decisions` | approve | quyết định từng mục của bó, duyệt một phần được; **một giao dịch**, audit từng mục |
| `GET /authority?environment` | settings | bản ghi authority |
| `PUT /authority` | settings | cấp authority (có audit) |

Mã lỗi: `403` thiếu quyền vai trò hoặc authority; `404` không có / không được đọc; `409` `content_hash`/ETag lệch hoặc trạng thái đã đổi; `422` vi phạm ràng buộc, body `{"detail", "violations": [...]}` là danh sách quy tắc của `check_context_item`; `501` chưa hiện thực.

## Trần hiệu lực (`expires_at`)

Mặc định 90 ngày kể từ lúc duyệt; `asset_identity`, `dns_resolver`, `sensor_declaration` tối đa 180; `package_repository` là PPA cá nhân (`claim.personal_archive`) tối đa 30. Vượt trần thì 422. Cảnh báo sắp hết hạn trước 14 ngày.

## UI

**P0 (làm trước):** danh sách mục; chi tiết (hiện `scope`, `evidence` với `fields_used`, `provenance_class`, `proposed_by`, `approved_by`, `expires_at`, `effective_authorization` và lý do khi không hiệu lực); ứng viên; hàng đợi duyệt theo bó (quyết định **từng mục**, duyệt một phần, thu hồi một mục không xóa mục khác); trang authority; nút approve / reject / revoke; audit. Duyệt bắt buộc hiển thị đúng nội dung có `content_hash` mà người duyệt sắp duyệt; nếu 409 thì tải lại và hiện phần thay đổi.

**Sau P0:** wizard đề xuất nâng cao, quản lý nguồn nhập liệu, retention, cutover (LEGACY / SHADOW / ACTIVE theo kind).

**Mục "Cài đặt Context Registry"** (Admin). Giai đoạn 1: chọn môi trường và quản lý authority (ai duyệt/thu hồi kind nào, host nào). Giai đoạn 2: nguồn nhập liệu, retention, cutover. Admin không thấy nội dung mục.

## Kiểm thử bắt buộc

- **Đồng thời:** hai người duyệt cùng mục (một thành công, một 409); duyệt với `content_hash` cũ sau khi Candidate Generator cập nhật evidence (409).
- **Giao dịch:** duyệt bó lỗi giữa chừng không để trạng thái lửng; audit ghi cùng giao dịch.
- **Authority:** duyệt ngoài `(environment, kind, hosts)` bị 403; đọc ngoài phạm vi bị 404; tự duyệt bị từ chối cả khi viết khác hoa thường hay thiếu tiền tố `user:`; Admin không duyệt và không tự cấp quyền.
- **Duyệt một phần bó:** duyệt 2 trong 3 mục; dòng verdict chưa đủ điều kiện nên chưa hiệu lực.
- **Thu hồi khẩn** không kèm approve; `422` trả `violations`; audit cho mọi ghi.

## Milestone cho Quân

| Mốc | Nội dung |
|---|---|
| Q1 | đọc: items, chi tiết, candidates, queue, audit (từ lõi `src/context_registry`) + UI danh sách/chi tiết |
| Q2 | ghi: propose, submit, approve, reject, revoke (If-Match, 409/422) + UI duyệt |
| Q3 | bó + authority + Cài đặt giai đoạn 1 |
| Q4 | Postgres (migration 0012) thay kho in-memory |
| Q5 | `missing`, `affected`, `identity/resolve`, `coverage`, impact |
| Q6 | giai đoạn 2 của Cài đặt (nguồn, retention, cutover) |
