# Context Registry: thiết kế (06/12, bản 2)

Viết cho: nhóm AlertSense (Khoa, Dương, Hạnh, Quân). Trạng thái: **thiết kế đang triển khai theo giai đoạn** (06/12: bổ sung hiệu lực thực, thời gian, coverage theo câu hỏi, Candidate Generator, commit nguyên tử, cutover ba trạng thái); chưa bật ACTIVE. Chưa viết production code, API hay UI; chưa tích hợp policy hàng loạt; chưa đổi allowlist, CMDB hay policy. Căn cứ: `docs/ait_context_discovery.md` (PR #227), 10 quyết định của Khoa ngày 05/12 và các điều chỉnh sau review mục 13 (06/12).

Mục tiêu: cơ chế Context Management **tổng quát cho sản phẩm thực**, không tối ưu allowlist riêng cho AIT. Số đo AIT chỉ dùng để rút schema, quy trình và ca kiểm thử.

## 1. Vấn đề và nguyên tắc

Hiện context nằm rải rác: `config/allowlist.yaml` (mirror, miền DNS), cột `assurance` / `authorized_role` của CMDB giả lập, `config/coverage.yaml` (PR #226), hằng số `_APP_BEHAVIOR_URLS` trong code, và hai bảng Postgres `assets`, `allowlist` (migration 0010, chưa được tool đọc). Không nơi nào có đồng thời phạm vi, hạn dùng, người duyệt, bằng chứng và thu hồi riêng từng mục.

| # | Nguyên tắc |
|---|---|
| P1 | **Context là quyết định của người; bằng chứng quan sát là sự kiện do hệ thống đo.** Hai loại tách bảng, vòng đời và quyền |
| P2 | **Không tự cấp AUTHORIZED.** Ứng viên sinh tự động tối đa tới `CONFIG_VERIFIED`; chỉ người có thẩm quyền chuyển sang `APPROVED`. Import từ allowlist hay CMDB luôn là `CANDIDATE` |
| P3 | **Từng mục tự đủ**: scope, evidence, provenance, `approved_by`, `expires_at`, revoke riêng. Bó chỉ để duyệt chung |
| P4 | **Phạm vi hẹp nhất có bằng chứng.** Bằng chứng trên một host không suy rộng |
| P5 | **Fail-safe**: thiếu, hết hạn, thu hồi, mơ hồ, chưa resolve được host đều không giải thích gì; kết quả là NEEDS_EVIDENCE, không phải đóng |
| P6 | **Không dùng ground truth** làm context; bộ trích loại theo cấu trúc và ngữ nghĩa; raw config không vào LLM |
| P7 | Tiềm năng (what-if) luôn báo là cận trên trong giả định đã thử, không phải kết quả vận hành, và **không phải kỳ vọng mặc định của MVP** |
| P8 | **Coverage xét theo từng yêu cầu bằng chứng của dòng verdict**, không phải cổng toàn family. Bằng chứng dương đủ mạnh vẫn dẫn tới TP khi thiếu coverage nguồn khác |
| P9 | **Không có bypass**: sau chuyển đổi, không đường đọc nào quay về allowlist hay CMDB cũ |

Phạm vi MVP: **asset identity, DNS resolver, package repository, declared sensor coverage, known application behavior**. Hoãn authorized scanner và trusted admin (bảng `allowlist` 0010 giữ nguyên, chưa dùng).

## 2. Thuật ngữ

| Thuật ngữ | Nghĩa |
|---|---|
| `context_item` | khẳng định có phạm vi về môi trường, do người duyệt |
| `CANDIDATE` | `context_item` do bộ trích hoặc analyst đề xuất, chưa có người duyệt |
| Bó (`bundle`) | nhóm `context_item` duyệt chung vì chỉ có tác dụng khi đủ bộ |
| `observation_evidence` | kết quả đo của hệ thống: nguồn có hoạt động, dữ liệu có đủ; lưu ở Coverage Store |
| Declared coverage | khai báo nguồn nào cần, đặt ở đâu, giám sát phạm vi nào; là `context_item` |
| Operational / data coverage | bằng chứng do hệ thống đo; không phải `context_item` |
| Yêu cầu coverage (`coverage_requirement`) | điều kiện nằm trong **một dòng verdict**: cho câu hỏi nào, cần nguồn nào, lớp nào, bằng phép đo nào |
| `AUTHORIZED` | `APPROVED`, chưa hết hạn, chưa thu hồi, chưa bị vô hiệu hóa |
| as_of | thời điểm cố định dùng để chọn bản context có hiệu lực |

## 3. Data contract

### 3.1 `context_item`

| Trường | Kiểu | Bắt buộc | Ghi chú |
|---|---|---|---|
| `id` | uuid | có | bất biến; phiên bản mới là dòng mới |
| `lineage_id`, `version` | uuid, int | có | đổi `scope` hay `claim` thì phiên bản mới, phải duyệt lại |
| `kind` | enum | có | MVP: `asset_identity`, `dns_resolver`, `package_repository`, `sensor_declaration`, `known_application_behavior`. Dành sẵn: `dns_domain`, `authorized_scanner`, `trusted_admin` |
| `environment` | text | có | mã môi trường; không trộn |
| `claim` | object | có | theo `kind` (3.3), JSON Schema riêng |
| `scope` | object | có | 3.2. Không được để trống nghĩa "toàn môi trường" |
| `provenance_class` | enum | có | `OBSERVED`, `INFERRED`, `CONFIG_VERIFIED`, `APPROVED` |
| `evidence[]` | array | có | 3.4 |
| `config_fingerprint` | object | có | băm của các đầu vào làm nên mục: cấu hình, ánh xạ, vai trò, phiên bản ứng dụng (dùng cho invalidation, 7) |
| `status` | enum | có | `CANDIDATE`, `UNDER_REVIEW`, `APPROVED`, `NEEDS_REVIEW`, `EXPIRED`, `REVOKED`, `SUPERSEDED`, `REJECTED` |
| `proposed_by` | principal | có | người hoặc `extractor:<tên>@<phiên bản>` |
| `approved_by`, `approved_at` | principal, ts | khi `APPROVED` | đúng vai trò (mục 5); không trùng `proposed_by` |
| `expires_at` | ts | khi `APPROVED` | bắt buộc, không "vô hạn", không vượt trần theo `kind` (bảng dưới) |
| `renewed_from_id` | uuid | khi gia hạn | gia hạn là phiên bản mới, **cần evidence mới** |
| `revoked_by`, `revoked_at`, `revoke_reason` | | khi `REVOKED` | |
| `requires[]` | array | không | yêu cầu **riêng của mục này** (3.6); không có dependency ngầm |
| `bundle_id` | uuid | không | chỉ để duyệt chung |
| `used_by[]` | array | không | dòng verdict dùng mục này; điền từ policy, không do người nhập |

Không bao giờ xóa dòng: `EXPIRED`, `REVOKED`, `SUPERSEDED`, `REJECTED`, `NEEDS_REVIEW` đều còn trong lịch sử, truy vấn được theo `as_of`.

**Trần hạn dùng (`expires_at`, mặc định 90 ngày; người duyệt chỉ rút ngắn):**

| `kind` | Mặc định | Trần |
|---|---:|---:|
| `package_repository` | 90 | 90 (kho cá nhân: 30) |
| `known_application_behavior` | 90 | 90 |
| `dns_resolver` | 90 | 180 |
| `sensor_declaration` | 90 | 180 |
| `asset_identity` | 90 | 180 |

### 3.2 `scope`

| Trường | Quy tắc |
|---|---|
| `hosts[]` | định danh `host_id` của `asset_identity`, không dùng IP thô |
| `observation_points[]` | **bắt buộc với kind dựa trên lưu lượng** (`package_repository`, `dns_resolver`, `known_application_behavior`); có thể trùng host. Với NAT / proxy, cùng một request hiện hai lần với hai địa chỉ |
| `paths[]` | tiền tố đường dẫn / endpoint; bắt buộc với máy chủ nhiều chủ (PPA) |
| `zones[]` | vùng mạng, tùy chọn |

Riêng:
- `sensor_declaration` khai báo **điểm đặt cảm biến và phạm vi giám sát** (3.3), không dùng `observation_points[]` để khai báo thay.
- `asset_identity` **không bắt buộc** `observation_points[]` trên bản ghi asset; nhưng một ánh xạ địa chỉ có thể cần điểm quan sát và khoảng hiệu lực (3.3, 3.6).
- Phạm vi không được rộng hơn vùng mà `evidence[]` bao phủ: bằng chứng trên `monitoring` không cho phép `hosts: [mọi host Ubuntu]`.

**Kiểm tra `scope` theo từng kind** (một ca khớp chỉ khi mọi dòng của kind đó đạt):

| `kind` | Điều kiện khớp |
|---|---|
| `asset_identity` | địa chỉ nằm trong khoảng hiệu lực tại `event_time`; `observation_point` chỉ so khi địa chỉ có `observed_at_points`; một IP khớp đúng một `host_id` |
| `dns_resolver` | `host_id` của resolver `RESOLVED`; điểm quan sát khớp; vai trò (`role`) đúng loại câu hỏi |
| `package_repository` | `host_id` yêu cầu thuộc `scope.hosts`; điểm quan sát khớp; Host header khớp `hostnames`; đích thuộc `networks`; đường dẫn khớp tiền tố `paths` (bắt buộc với máy chủ nhiều chủ) |
| `sensor_declaration` | nguồn có `placement` đúng; `monitored_scope` giao với host hoặc IP đã resolve của cụm; trong khoảng `expected_from` đến `expected_to` |
| `known_application_behavior` | `host_ids` chứa host phục vụ; method, mẫu đường dẫn, tham số bắt buộc, mã trạng thái khớp; điều kiện (vai trò người dùng, User-Agent, tần suất, loại trừ) đạt |

### 3.3 `claim` theo loại

| `kind` | `claim` | Ghi chú |
|---|---|---|
| `asset_identity` | `{host_id, hostnames[], addresses[{ip, interface, role: "internal"\|"nat"\|"public", valid_from, valid_to, observed_at_points[]?}], zone, roles[]}` | địa chỉ có **khoảng hiệu lực**; `observed_at_points` chỉ khi ánh xạ phụ thuộc điểm quan sát (NAT); IP collector (`agent_ip`) tách khỏi IP lưu lượng |
| `dns_resolver` | `{host_id, role: "recursive"\|"forwarder"\|"authoritative", listens_on[], forwards_to[], serves_zones[]}` | vai trò rạch ròi; không lưu chuyển tiếp có điều kiện tới miền bên thứ ba |
| `package_repository` | `{ecosystem: "apt", hostnames[], networks[], paths[], suite, personal_archive: bool}` | thay `mirrors[]`; `personal_archive: true` buộc người duyệt xác nhận riêng |
| `sensor_declaration` | `{sources[{source_id, source_type: "suricata"\|"web_log"\|"auth_log"\|"dns_log"\|..., placement{host_id, interface\|segment}, monitored_scope{zones[], networks[], host_ids[]}, expected_from, expected_to}]}` | **declared coverage**: nguồn nào có, **đặt ở đâu, giám sát phạm vi nào**. Không nói nguồn nào cần cho câu hỏi nào: việc đó thuộc yêu cầu coverage của dòng verdict (9) |
| `known_application_behavior` | `{application, version, host_ids[], endpoint{method, path_pattern, required_params[], status_codes[]}, conditions{user_roles[], user_agents[], max_rate, excludes[]}, rationale}` | tổng quát hóa W7 (issue #228); mỗi mục một ứng dụng, một host, một endpoint |
| `dns_domain` (**dành sẵn, hoãn khỏi MVP**) | `{domains[], owner_evidence, third_party_subdomains: bool, resolver_scope?: {host_ids[]}}` | danh sách miền hiện tại đóng băng. `resolver_scope` tùy chọn: **không có dependency cứng tới `dns_resolver`** (3.7) |

Mã `kind` mới chỉ thêm khi có JSON Schema, ví dụ hợp lệ và ca âm.

### 3.4 `evidence[]`

`{source_type: "gathered_config"|"provisioning"|"alert_observation"|"asset_import"|"human_statement", locator, sha256, retrieved_at, extractor, extractor_version, fields_used[]}`. `fields_used` là danh sách trường bộ trích đã đọc (mục 8). Không lưu nội dung thô có bí mật; lưu băm và vị trí.

### 3.5 `observation_evidence` (Coverage Store)

Bất biến, **chỉ thêm**. Một phép đo sai không bị sửa hay xóa: ghi dòng mới có `supersedes_id`; dòng cũ giữ lại, đánh dấu bị thay.

| Trường | Ý nghĩa |
|---|---|
| `id`, `supersedes_id` | định danh; dòng bị thay (nếu là sửa) |
| `source_id` | khớp `sensor_declaration.sources[].source_id` |
| `layer` | `operational` hoặc `data` |
| `proves[]` | **enum**: `SENSOR_PROCESS_ALIVE`, `SENSOR_CAPTURING`, `SENSOR_VIEW`, `COLLECTOR_DELIVERY`, `COLLECTOR_ORDER`, `REPLICA_AGREEMENT`, `E2E_CANARY`. Phép đo chỉ được khai những gì phương pháp thật sự chứng minh |
| `scope` | `{source_id, observation_point, monitored_scope}` mà phép đo áp dụng; phép đo trên một nguồn không áp cho nguồn khác |
| `interval` | `{from, to}` đã đo |
| `method` | `{name, version}` |
| `config_hash`, `input_hash` | băm cấu hình của method và đầu vào |
| `measurements` | số đo thô (số bản stats, khoảng cách lớn nhất, số khởi động lại, số sự kiện nguồn / nhận theo giờ, số khớp bản sao) |
| `result` | `OK`, `GAP`, `INCONCLUSIVE` |
| `artifact_ref` | `{uri, sha256, retention_class}`: tệp đầu vào hoặc tóm tắt có thể kiểm lại |
| `reproducibility` | `FULL` (còn đủ đầu vào để tái tính) hoặc `HASH_ONLY` (chỉ còn băm) |
| `verifier`, `computed_at` | ai đo, khi nào |

Ba mức khác nhau, không gộp:

| Mức | Nghĩa | Cần gì |
|---|---|---|
| **auditability** | biết ai đo, khi nào, bằng method nào, kết quả gì | dòng này luôn còn |
| **verifiability** | bên thứ ba kiểm lại được kết luận từ `artifact_ref` | tệp tóm tắt còn |
| **reproducibility** | tính lại ra đúng kết quả từ dữ liệu thô | đầu vào thô còn. **`input_hash` một mình không đủ**: khi thô đã xóa, bản ghi chỉ còn auditability và `HASH_ONLY` |

**Retention cấu hình được** theo `retention_class` (mỗi môi trường tự đặt): `audit_record` (dòng đo, dài nhất), `verifiable_artifact` (trung bình), `raw_input` (ngắn nhất). Mặc định và **sàn** (môi trường được kéo dài, không được rút dưới sàn):

| `retention_class` | Mặc định | Sàn |
|---|---|---|
| `audit_record` | thời hạn lưu verdict + 12 tháng | lớn hơn của (thời hạn lưu verdict, 12 tháng) |
| `verifiable_artifact` | 12 tháng | 6 tháng và không ngắn hơn `expires_at` tối đa của mục context dùng nó cộng 90 ngày |
| `raw_input` | 90 ngày | 30 ngày |

Không xóa bất kỳ bản ghi hay tệp nào đang được trích bởi một verdict còn trong thời hạn lưu, hoặc bởi một `context_item` đang `APPROVED`; xóa chỉ hạ `reproducibility` từ `FULL` xuống `HASH_ONLY`, không bao giờ xóa dòng `audit_record`.

MVP chỉ cài phép đo **Suricata**: `SENSOR_PROCESS_ALIVE` (stats liên tục), `COLLECTOR_DELIVERY` (parity số alert), `REPLICA_AGREEMENT` (eve / fast). Nguồn chưa đo được thì **không VERIFIED đối với yêu cầu coverage tương ứng**; các giá trị enum còn lại dành sẵn.

### 3.6 Asset Identity Resolution

Hàm đọc duy nhất để đổi một quan sát thành `host_id`:

`resolve_identity(environment, ip, event_time, observation_point?) → {state, host_id?, candidates[], reason}`

| `state` | Khi nào | Dùng được cho context phụ thuộc host? |
|---|---|---|
| `RESOLVED` | sau khi lọc theo `environment`, khoảng hiệu lực chứa `event_time` và (khi cần) `observation_point`, còn **đúng một** `host_id` | có |
| `AMBIGUOUS` | còn từ hai `host_id`, hoặc một địa chỉ NAT không xác định được điểm quan sát | **không** |
| `UNKNOWN` | không có ánh xạ nào hiệu lực tại thời điểm đó | **không** |

Quy tắc: (1) xét `environment` trước, không trộn môi trường; (2) xét `event_time` theo `valid_from` / `valid_to` của địa chỉ; (3) chỉ dùng `observation_point` khi địa chỉ có `observed_at_points` (NAT); (4) **mọi context có `scope.hosts[]` chỉ dùng khi định danh RESOLVED đúng host trong scope**, `AMBIGUOUS` và `UNKNOWN` thì mục đó không giải thích gì (P5); (5) không chọn "ứng viên có khả năng nhất"; (6) kết quả và `reason` được ghi vào ledger để analyst thấy vì sao một context không dùng.

Tách `agent_ip` của collector khỏi IP lưu lượng: nghiên cứu cho thấy `agent.ip` ánh xạ 100% host, còn IP lưu lượng shaw thì 440 / 516 alert APT chưa ánh xạ.

### 3.7 Dependency khai báo

- `context_item.requires[]` chỉ liệt kê điều thật sự cần của **mục đó** (ví dụ `known_application_behavior` cần `asset_identity` của host trong `host_ids`).
- **Không có dependency cứng theo kind.** Ví dụ `dns_domain` có thể đứng một mình (`resolver_scope` tùy chọn) hoặc kèm `dns_resolver`, tùy yêu cầu của policy; schema giữ khả năng mở rộng bằng cách `requires[]` nhận selector `{kind, selector}` bất kỳ.
- Dòng verdict của policy khai báo yêu cầu riêng của nó: tập selector context cộng tập `coverage_requirement` (mục 9). Dependency của một dòng là **hợp** các yêu cầu đó, không suy từ kind.

### 3.8 Trạng thái vòng đời và hiệu lực thực (effective authorization); ngữ nghĩa thời gian

`status` là trạng thái **ghi** trong Registry. `effective_authorization` là kết quả **tính** cho một yêu cầu cụ thể tại một `as_of`, và là thứ duy nhất tool được phép dùng:

`effective(item, request, as_of) → {authorized: bool, reasons[]}` với `authorized = true` chỉ khi **mọi** điều sau đúng tại `as_of`:
1. trạng thái dựng lại từ sự kiện có `recorded_at <= as_of` là `APPROVED` (không đọc "trạng thái hiện tại");
2. `approved_at <= as_of < expires_at`;
3. không có `revoked_at <= as_of`, không bị vô hiệu hóa (`NEEDS_REVIEW`), không bị thay (`SUPERSEDED`) tại `as_of`;
4. `scope` khớp yêu cầu theo từng kind (bảng 3.2); nếu claim có khoảng `valid_from`/`valid_to` (hiện chỉ địa chỉ của `asset_identity`) thì `event_time` nằm trong khoảng đó. Kind không có khoảng thì không so `event_time`: hiệu lực là hiệu lực tại `as_of`;
5. **host của yêu cầu** được resolve `RESOLVED` và nằm trong `scope.hosts` (3.6); host khác trong cùng mục không resolve được không làm mất hiệu lực với host đã resolve;
6. mọi mục trong `requires[]` cũng `authorized` tại cùng `as_of` (hiệu lực dependency);
7. mọi `evidence` mà mục dựa vào chưa bị thay hay sửa (correction) tại `as_of`.

| Trường | Nghĩa | Dùng để |
|---|---|---|
| `event_time` | thời điểm quan sát xảy ra (alert, request) | so với khoảng hiệu lực của claim / địa chỉ |
| `valid_from`, `valid_to` | khoảng hiệu lực của claim hoặc ánh xạ địa chỉ | claim chỉ áp cho `event_time` trong khoảng |
| `recorded_at` | hệ thống ghi nhận bản ghi hay sự kiện | **lọc `as_of`**: bản ghi có `recorded_at > as_of` không tồn tại với lượt đánh giá đó |
| `approved_at`, `revoked_at` | thời điểm duyệt, thu hồi; **do máy chủ gán, bằng `recorded_at` của sự kiện, không nhận từ client** (chặn backdate và đặt trước ngày) | điều kiện 2 và 3 |
| `expires_at` | hết hạn | **so sánh theo thời gian tại lúc đọc**; không cần worker chạy: hết hạn tự mất hiệu lực |
| `as_of` | thời điểm đánh giá | triage trực tuyến: `as_of = now`; evaluation: cố định và cấm dữ liệu tương lai |

Quy tắc **không dùng tương lai** (evaluation và mọi chế độ tái lập): bản ghi, phê duyệt, thu hồi, phép đo có `recorded_at` hay `approved_at` sau `as_of` bị bỏ qua. Ngược lại một thu hồi có `recorded_at <= as_of` luôn có hiệu lực ở `as_of`.

**Alert cũ.** Triage trực tuyến luôn đánh giá tại `as_of = now`: context đã hết hạn hoặc bị thu hồi **bây giờ** không dùng được để đóng một alert cũ, dù lúc alert xảy ra nó còn hiệu lực (an toàn hơn; cụm đó vào NEEDS_EVIDENCE hoặc re-triage). Evaluation dùng `as_of` cố định và snapshot; **kiểm tra commit ở 7.1 chỉ áp cho chế độ trực tuyến**, evaluation không chạy nó nên tái lập được cùng kết quả (mục 10). Resolver trả cả `status` lẫn `effective_authorization` kèm `reasons[]` để analyst thấy vì sao một context không dùng.

## 4. Kiến trúc

```
 nguồn cấu hình ──► Extractor ──► CANDIDATE ──► Hàng đợi duyệt ──► Registry (context_item, lịch sử, audit)
 (allowlist trường)  (loại ground truth)       (theo bó, tác động)        │
                                                                          ▼
 Asset Identity ◄────────────────────────────────────────────────  Resolver (đường đọc, as_of)
 Resolution                                                                │
                                                                           ▼
 telemetry nguồn ──► Coverage Verifier ──► Coverage Store ──► Bộ đánh giá yêu cầu coverage ──► slot / policy ──► verdict, retriage
                       (hệ thống đo)       (append-only)
```

| Thành phần | Trách nhiệm | Ghi chú |
|---|---|---|
| Extractor | sinh `CANDIDATE` từ cấu hình; chỉ đọc trường trong allowlist; loại ground truth (8) | import **idempotent** (11) |
| Registry | lưu `context_item`, vòng đời, lịch sử, audit | Postgres; mở rộng hạ tầng migration 0010 và `audit_row` |
| Asset Identity Resolution | 3.6 | phụ thuộc đầu tiên của mọi kind có `scope.hosts` |
| Resolver | đường đọc duy nhất cho tool: `lookup(kind, selector, as_of, scope)` trả `{state, items[], reason}` | `state`: `AUTHORIZED`, `CANDIDATE_ONLY`, `EXPIRED`, `REVOKED`, `NEEDS_REVIEW`, `AMBIGUOUS`, `UNKNOWN` |
| Coverage Verifier / Store | đo và lưu `observation_evidence` | thuộc Hạnh và Dương; MVP chỉ Suricata |
| Bộ đánh giá yêu cầu coverage | với một `coverage_requirement`, đối chiếu `sensor_declaration` (Registry) với `observation_evidence` (Store) trong đúng cửa sổ | thay cho tool `observation_coverage` toàn inventory của PR #226 |
| Hàng đợi duyệt | bó, xem trước tác động, quyết định từng mục | thiết kế UI thuộc Quân |
| Tool | giữ hợp đồng `tool_result`; đọc qua Resolver, không đọc file | chuyển từng nguồn một (11) |

**Ranh giới:** Registry giữ declared coverage; Coverage Store giữ kết quả đo.

### 4.1 Phụ thuộc giữa các module

| Module | Phụ thuộc | Lý do |
|---|---|---|
| Asset Identity Resolution | Registry (`asset_identity`) | ánh xạ địa chỉ có hiệu lực |
| Resolver | Registry, Asset Identity Resolution | `scope.hosts` chỉ dùng khi RESOLVED |
| Mọi kind có `scope.hosts` | Asset Identity Resolution | không dùng khi AMBIGUOUS / UNKNOWN |
| Bộ đánh giá coverage | Registry (`sensor_declaration`), Coverage Store, Asset Identity | nguồn và điểm đặt thuộc host nào |
| Policy, tool | Resolver, Bộ đánh giá coverage | một đường đọc; không quay về file |
| Hàng đợi duyệt (tác động) | triage đã lưu, Resolver, Bộ đánh giá coverage | tính lại entailment (6) |
| Retriage | sự kiện vòng đời của Registry, Coverage Store | thu hồi, hết hạn, vô hiệu hóa, phép đo bị thay |
| Extractor | allowlist trường, quy tắc loại | không phụ thuộc Registry khi trích, chỉ khi ghi `CANDIDATE` |

**Thứ tự dựng:** Asset Identity → Resolver (đọc) → Coverage Store và đánh giá yêu cầu (Suricata) → Registry cho `dns_resolver`, `package_repository`, `known_application_behavior` (cùng thứ tự với cutover, mục 11) → hàng đợi duyệt và UI. Mỗi bước giữ verdict dev không đổi khi Registry rỗng.

### 4.2 Candidate Generator

Sinh ứng viên từ **kết quả investigation và NEEDS_EVIDENCE**, không chỉ import hay nhập tay:
1. đọc slot, blocker, `ne_reason` và `missing_context[]` đã lưu; xác định context thiếu (kho APT, resolver, ứng dụng, danh tính mơ hồ, khai báo coverage);
2. **gom** các cụm cùng thiếu một context vào một ứng viên (khóa duy nhất cho gom, chống trùng và import: `(environment, kind, claim_natural_key)`; `scope` là thuộc tính của mục, đổi `scope` là phiên bản mới, không phải mục khác). `claim_natural_key` theo kind: `asset_identity` = `host_id`; `dns_resolver` = `host_id:role`; `package_repository` = `ecosystem:hostname:path_chuẩn_hóa`; `sensor_declaration` = `source_id`; `known_application_behavior` = `application:method:path_pattern`;
3. **chống trùng** với ứng viên và mục đã có;
4. **xác định dependency** (ứng viên cần mục nào: bó kho + DNS, danh tính host);
5. đẩy vào hàng đợi duyệt kèm số cụm và tác động nhanh (mục 6).

Giới hạn bắt buộc: (a) **chỉ cập nhật bằng chứng của ứng viên (`CANDIDATE`, `UNDER_REVIEW`)**; **không bao giờ sửa `claim`, `scope` hay `evidence` đã được phê duyệt** của một mục đang `APPROVED`; thay đổi đáng kể (claim, scope, evidence mới) tạo **phiên bản mới** ở `CANDIDATE` và buộc duyệt lại; (b) **không suy diễn danh tính host** khi kết quả là `UNKNOWN` hoặc `AMBIGUOUS`: ứng viên ghi đúng trạng thái đó và `scope.hosts` để trống cho tới khi `RESOLVED`; (c) không tự duyệt, không tạo `AUTHORIZED`.

## 5. Quy trình duyệt

| Vai trò | Quyền |
|---|---|
| Analyst | đề xuất, đánh dấu; không duyệt |
| Chủ hạ tầng | duyệt `package_repository`, `dns_resolver`, `asset_identity`, `sensor_declaration` thuộc hạ tầng mình |
| Chủ ứng dụng | duyệt `known_application_behavior` của ứng dụng mình |
| Admin hệ thống | quản lý vai trò, thu hồi khẩn (`context:revoke_emergency`, hậu kiểm bắt buộc trong 24 giờ, theo từng environment được cấp); **không duyệt thay**, **không tự gán `context:approve` cho chính mình**; mọi đổi vai trò và authority ghi audit |

Thu hồi thường (không khẩn) thuộc chủ kind trên đúng `scope` của họ và analyst chỉ được đề xuất thu hồi.

Quy tắc: (1) người đề xuất không tự duyệt; (2) người duyệt có đúng vai trò cho `kind` và `scope`; (3) duyệt ghi `approved_by`, `approved_at`, `expires_at` và `evidence[]` đã xem, và **gắn với băm nội dung** (`claim` + `scope` + `evidence`) mà người duyệt đã xem: băm lệch thì từ chối (409), nên Candidate Generator cập nhật evidence giữa lúc xem và bấm duyệt không làm người duyệt duyệt nhầm; ứng viên của kind phụ thuộc host mà `scope.hosts` còn trống thì không duyệt được; (4) gia hạn là phiên bản mới, **cần evidence mới**; (5) mọi chuyển trạng thái ghi audit; (6) thu hồi hiệu lực với lần triage kế.

**Duyệt theo bó:** hàng đợi gom các mục cùng `bundle_id` kèm tác động của bó; người duyệt quyết định **từng mục**. Bó chỉ có hiệu lực khi mọi mục mà dòng verdict yêu cầu đều `AUTHORIZED`; thu hồi một mục làm dòng đó mất điều kiện nhưng không xóa mục khác.

UI (Quân): từng mục hiển thị `scope`, `evidence`, `provenance_class`, `proposed_by`, `approved_by`, `expires_at`, nút revoke riêng. Chưa thiết kế chi tiết.

**Quyền và phạm vi (đọc lẫn ghi).** Mọi thao tác, kể cả đọc danh sách, chi tiết, hàng đợi, tác động, kiểm tra theo `(environment, kind, scope)` của người dùng: người không có quyền trên một môi trường hay kind không thấy mục đó. **`context:revoke_emergency` là quyền riêng của Admin**: chỉ thu hồi khẩn (có lý do, có audit, kích hoạt re-triage), **không bao hàm quyền duyệt** (`context:approve`), và không dùng để gia hạn hay khôi phục.

## 6. Dependency và tác động

Dòng đóng chỉ đóng khi mọi yêu cầu của nó được thỏa **đồng thời** (tính hội). Nghiên cứu dev: mỗi mirror riêng mở 0 cụm; cần cả bó.

**Tác động, không đếm trùng.** Với tập mục chờ duyệt và slot đã lưu, mỗi cụm thuộc **đúng một** nhóm: đã đóng; chỉ thiếu coverage; chỉ thiếu context X; thiếu X và Y; thiếu cả context và coverage; còn blocker khác. Tính bằng cách **chạy lại entailment trên slot đã lưu với giả định từng tập mục**, không bằng ước lượng hay LLM. Ra tác động biên của một mục khi đã có các mục kia và tác động của cả bó. Mọi con số hiển thị "tiềm năng, giả định các mục được duyệt và coverage đủ".

## 7. Vòng đời

```
CANDIDATE ─► UNDER_REVIEW ─► APPROVED ─┬─► EXPIRED
                │                      ├─► REVOKED
                └─► REJECTED           ├─► SUPERSEDED (phiên bản mới được duyệt)
                                       └─► NEEDS_REVIEW (bị vô hiệu hóa, chờ duyệt lại)
```

| Sự kiện | Hiệu lực | Hậu quả với cụm |
|---|---|---|
| duyệt | từ `approved_at` đến `expires_at` | cụm mới triage được giải thích |
| hết hạn | tự động | như thu hồi; **giữ lịch sử** |
| thu hồi | ngay khi ghi (`recorded_at`) | cụm có gợi ý đóng dựa vào mục đó vào hàng retriage. **Đường đọc và hiển thị `close_suggestion` kiểm lại hiệu lực của `context_refs[]` lúc đọc**: verdict stale không được phát như gợi ý đóng (hiện "context đã thu hồi, chờ triage lại"), nên worker chết cũng không để lại gợi ý đóng hiệu lực |
| đổi `scope` / `claim` | phiên bản mới | `SUPERSEDED` bản cũ khi bản mới được duyệt |
| **vô hiệu hóa** (`invalidation`) | khi `config_fingerprint` đổi | mục chuyển `NEEDS_REVIEW`, **không còn hiệu lực** tới khi duyệt lại |
| sắp hết hạn | cảnh báo trước 14 ngày | tránh đóng băng đột ngột |

**Vô hiệu hóa** xảy ra khi bất kỳ điều nào sau đây đổi so với lúc duyệt: cấu hình nguồn (băm), ánh xạ danh tính (`asset_identity` của host trong scope), vai trò, phiên bản ứng dụng (`known_application_behavior`), hoặc một `evidence` bị thay. Bộ trích so `config_fingerprint` mỗi lần chạy; khác thì ghi sự kiện và chuyển trạng thái. Gia hạn không tự động: cần evidence mới.

Mọi chuyển trạng thái là một dòng audit bất biến.

### 7.1 Dependency tracking, commit nguyên tử và re-triage

**Dependency tracking.** Mỗi prediction / verdict lưu `context_refs[]` (`context_id`, `version`), `coverage_evidence_ids[]`, `context_snapshot_id`, `as_of` và **`missing_context[]`** (context đã cần mà không có). Bảng `context_dependency` có chỉ mục theo context và theo bằng chứng: mọi sự kiện `approve`, `revoke`, `expire`, `supersede`, `evidence correction`, `invalidation` xác định được **tập cụm bị ảnh hưởng** bằng truy vấn chỉ mục.

**Commit nguyên tử (không phát hành gợi ý đóng dựa vào context đã mất hiệu lực).** Việc kiểm tra hiệu lực và việc ghi verdict phải là **một thao tác không thể xen**:
- `context_refs[]` gồm **cả `asset_identity` đã dùng để resolve host** và mọi mục trong `requires[]`, nên đổi ánh xạ danh tính giữa chừng cũng bị bắt;
- mỗi lượt triage chụp `registry_seq` lúc bắt đầu. `seq` chỉ có nghĩa nếu **gán theo thứ tự commit**: cấp `seq` bên trong giao dịch ghi sự kiện, sau khi lấy khóa, hoặc kiểm theo ngưỡng "mọi `seq` ≤ N đã commit" (tránh sự kiện có `seq` thấp nhưng commit muộn lọt qua);
- khi commit, **trong cùng giao dịch** ghi verdict: (a) lấy **khóa mức lineage** cho từng `lineage_id` trong `context_refs[]` (Postgres: advisory lock theo `lineage_id`, cùng khóa mà mọi ghi sự kiện thu hồi, hết hạn, thay thế phải lấy trước khi ghi; `FOR SHARE` trên dòng một mục không chặn việc chèn dòng sự kiện mới nên không đủ; in-memory: một khóa chung), (b) kiểm không có sự kiện nào có `seq > registry_seq` ảnh hưởng một mục trong `context_refs[]` hay một bằng chứng trong `coverage_evidence_ids[]`, (c) mọi mục vẫn `effective` tại thời điểm commit (so `expires_at` với `now`). Chỉ chế độ trực tuyến;
- nếu có thay đổi: **không phát hành gợi ý đóng**; verdict bị hạ về NEEDS_EVIDENCE (MISSING hoặc BLOCKING tùy ngữ cảnh), đánh dấu `stale` và đưa vào re-triage;
- dòng TP có bằng chứng dương đầy đủ **không** bị ảnh hưởng bởi kiểm tra này.

**Hàng đợi sự kiện (dependency và re-triage).** Bền, chống trùng, retry, an toàn khi dịch vụ khởi động lại:
- ghi sự kiện và mục hàng đợi **cùng giao dịch** với thay đổi Registry (outbox), nên không mất sự kiện khi restart;
- khóa chống trùng `(event_id, cluster_id)`; xử lý idempotent; lease cho worker, retry có backoff và giới hạn, hàng chết (dead-letter) có cảnh báo;
- **hết hạn không phụ thuộc worker**: hiệu lực tính theo thời gian lúc đọc (3.8); worker chỉ phát sinh re-triage cho các cụm bị ảnh hưởng.

**Re-triage.** Tạo **quyết định mới**, giữ nguyên lịch sử các quyết định cũ (không sửa, không xóa). Re-triage **không tự đóng hay mở lại incident** mà analyst đã xử lý khi chưa có chính sách tương ứng: kết quả được ghi và hiển thị như đề xuất, analyst quyết định. Lý do re-triage (sự kiện nào, mục nào) được lưu cùng quyết định mới.

## 8. Bộ trích và an toàn dữ liệu

Rủi ro: cấu hình mô phỏng chứa ground truth (mục `attacker`, chuyển tiếp DNS có điều kiện tới miền của bên tấn công, nhật ký công cụ tấn công).

| Lớp bảo vệ | Cơ chế |
|---|---|
| **Allowlist trường dữ liệu** | mỗi nguồn khai báo tường minh trường được đọc (ví dụ `server_configs`: `hostname`, `groups`, `distribution`, `ipv4_addresses`, `fqdns`); ngoài danh sách không bao giờ được đọc. Mặc định từ chối |
| **Loại theo cấu trúc** | bỏ mọi host thuộc nhóm `attacker`; không đọc `labels/`, `rules/`, `processing/`, `dataset.yaml`, thư mục host `attacker` |
| **Loại theo ngữ nghĩa** | bỏ dòng cấu hình mà giá trị là danh tính ngoài danh sách vai trò (chuyển tiếp DNS có điều kiện `server=/<miền>/<IP>`, nhật ký công cụ tấn công); chỉ trích **vai trò** |
| **Không qua LLM** | raw config và đầu ra chưa qua allowlist không vào prompt; người duyệt thấy bản đã lọc và `fields_used` |
| **Kiểm thử** | ca âm: cấu hình có mục `attacker`, chuyển tiếp có điều kiện, trường ngoài allowlist: không `CANDIDATE` nào mang chúng; `fields_used` không chứa trường ngoài allowlist |
| **Dương review** | allowlist trường và quy tắc loại ngữ nghĩa là hợp đồng, review trước khi viết bộ trích |

## 9. Coverage

### 9.1 Ba lớp

| Lớp | Nơi lưu | Ai xác định | Ví dụ |
|---|---|---|---|
| declared | Registry, `sensor_declaration` | người duyệt | nguồn nào, đặt ở đâu, giám sát phạm vi nào |
| operational | Coverage Store | hệ thống đo | Suricata stats liên tục; keepalive agent |
| data | Coverage Store | hệ thống đo | số sự kiện nguồn so với số nhận theo giờ; so hai bản sao |

### 9.2 Yêu cầu coverage theo dòng verdict

Coverage **không** là cổng toàn family. Mỗi dòng verdict khai báo các `coverage_requirement` cho **đúng những câu hỏi mà bằng chứng của dòng đó dựa vào**:

```yaml
coverage_requirements:
  - id: cr_ip_activity
    for_slot: related_ip_activity          # câu hỏi mà bằng chứng âm này trả lời
    claim: NO_OTHER_ACTIVITY
    sources:                               # TRỪU TƯỢNG: source_type và quan hệ với cụm; policy không nêu host cụ thể
      - {source_type: suricata, relation: peers_of_cluster}   # relation: enum có phiên bản (9.5); MVP: peers_of_cluster | own_host | zone_of_cluster
    layers: [operational, data]
    proves_any_of:                         # mỗi lớp cần ít nhất một phép đo chứng minh được
      operational: [SENSOR_PROCESS_ALIVE]
      data: [COLLECTOR_DELIVERY, REPLICA_AGREEMENT]
    window: {before: 6h, after: 6h, no_future: true}
```

| Quy tắc | Nội dung |
|---|---|
| Đơn vị | từng yêu cầu, không phải từng family. Dòng đóng khớp khi **mọi yêu cầu của dòng đó** VERIFIED |
| Dòng TP | **không** phụ thuộc coverage: bằng chứng dương đủ mạnh (ví dụ chữ ký quét rõ ràng, đăng nhập thành công sau quét) vẫn dẫn tới TP khi thiếu coverage của nguồn khác. Thiếu coverage chỉ làm dòng đóng không khớp |
| Nguồn nào cần | **nguồn thật sự cần để chứng minh kết quả âm tính của câu hỏi đó** (9.4): sàn của yêu cầu cộng nguồn khai báo giám sát đúng host / IP của cụm. Nguồn liên quan mà chưa xác định được phạm vi quan sát hoặc độ đầy đủ dữ liệu **không được VERIFIED chỉ vì policy chưa liệt kê**; danh sách nguồn rỗng **không** mặc định VERIFIED. Nguồn chỉ vì xuất hiện trong cụm thì **không** tự thành bắt buộc |
| Phép đo hợp lệ | một phép đo chỉ thỏa yêu cầu nếu `proves[]` của nó thuộc `proves_any_of` và `scope` của nó phủ nguồn được yêu cầu |
| VERIFIED | có `sensor_declaration` `AUTHORIZED` phủ các nguồn của yêu cầu **và** với mọi nguồn đó có `observation_evidence` `OK` đúng lớp, phép đo và cửa sổ; cửa sổ không vượt dữ liệu đã thu (không dùng tương lai) |
| Thiếu / mơ hồ | thiếu declared, thiếu lớp, nguồn chưa có phép đo, `INCONCLUSIVE`: UNRESOLVED (MISSING_EVIDENCE). `GAP`: NOT_VERIFIED (BLOCKING) |
| Nguồn chưa đo được | **không VERIFIED đối với yêu cầu tương ứng**; các yêu cầu không dính nguồn đó không bị ảnh hưởng |
| Thay phép đo | `supersedes_id`: chỉ dòng mới nhất không bị thay có hiệu lực |

### 9.3 Giới hạn (đã chốt)

- Stats liên tục chứng minh tiến trình Suricata chạy, không chứng minh cảm biến **thấy** đoạn mạng được khai báo (`SENSOR_VIEW`, dành sẵn).
- Parity chứng minh Wazuh nhận đủ cái cảm biến ghi, không chứng minh cảm biến ghi đủ cái cần thấy.
- **Hai thứ trên không phải bằng chứng đầy đủ cho mọi nguồn investigation.** Log web, auth, DNS cần phương pháp đo riêng; chưa có thì yêu cầu dựa vào chúng không VERIFIED.
- Câu hỏi nào **cần nguồn nào** do yêu cầu coverage của dòng verdict (sàn) và khai báo được duyệt xác định (9.4); nguồn quan sát chạm IP không tự thành bắt buộc, nhưng nguồn **liên quan chưa xác định được** thì chặn VERIFIED.

### 9.4 Nguồn cần chứng minh kết quả âm tính

Một yêu cầu coverage có hiệu lực cho **một câu hỏi** (`for_slot`) và **một claim âm tính** (ví dụ `NO_OTHER_ACTIVITY`). Nguồn cần phủ là các nguồn **thực sự cần để chứng minh claim đó**, không phải mọi nguồn xuất hiện trong cụm.

| Tập | Ai / từ đâu | Vai trò |
|---|---|---|
| **Sàn của yêu cầu** | dòng verdict khai `source_type` và `relation` (trừu tượng); Khoa viết, Dương review | loại nguồn mà claim âm tính của câu hỏi dựa vào; người duyệt không hạ thấp |
| **Khai báo được duyệt** | `sensor_declaration` (chủ hạ tầng): nguồn nào, đặt ở đâu, giám sát phạm vi nào | ánh xạ `relation` sang nguồn cụ thể có `monitored_scope` giao với host / IP đã resolve của cụm |

**Phân loại mức liên quan của một nguồn với một cụm** (đầu vào lấy từ khai báo, danh tính và dữ liệu quan sát):

| Mức | Khi nào | Tác động |
|---|---|---|
| **Cần** | nằm trong sàn, hoặc được khai báo giám sát đúng host / IP của cụm | phải có phép đo VERIFIED đúng lớp; thiếu thì UNRESOLVED / NOT_VERIFIED |
| **Không liên quan** | khai báo cho thấy `monitored_scope` không giao với cụm, hoặc `source_type` không thuộc claim | không bắt buộc, không ảnh hưởng |
| **Liên quan chưa xác định** | có dấu hiệu nguồn chạm đối tượng (đã từng phát alert chạm IP, hoặc cùng vùng) nhưng chưa có khai báo xác định phạm vi quan sát hay độ đầy đủ | **không VERIFIED** (UNRESOLVED, lý do `UNDETERMINED_RELATED_SOURCE`); không tự thành bắt buộc có phép đo cụ thể; sinh cảnh báo cho người duyệt và đầu vào cho Candidate Generator (đề xuất bổ sung khai báo hoặc yêu cầu) |

Hệ quả: (1) policy không hardcode host, nên tổng quát; (2) **danh sách nguồn rỗng không bao giờ VERIFIED** (UNRESOLVED, lý do `NO_REQUIRED_SOURCES`), vì "không có gì cần kiểm" không chứng minh "không có hoạt động"; (3) policy không liệt kê một nguồn **không** làm cụm VERIFIED nếu nguồn đó thuộc mức "liên quan chưa xác định"; (4) coverage chỉ chặn **dòng đóng** dựa vào bằng chứng âm, **không** chặn dòng TP có bằng chứng dương đầy đủ; (5) giới hạn còn lại: mức "liên quan chưa xác định" dựa vào dấu hiệu quan sát nên là cận dưới; sàn của yêu cầu là chỗ chặn phần còn lại.

**Ngữ nghĩa `proves[]`** do `docs/context_registry_proves.md` định nghĩa và được **chốt với Hạnh và Dương trước khi tích hợp pipeline**.

### 9.5 `relation`, miễn trừ và danh tính mơ hồ

**Tập `relation` (enum có phiên bản).** Policy chỉ được dùng giá trị trong enum của phiên bản schema đang chạy; giá trị lạ làm policy bị từ chối khi nạp (lint, như `check_policy`). Thêm giá trị là đổi phiên bản schema, kèm định nghĩa cách ánh xạ qua Asset Identity và `monitored_scope`, ví dụ hợp lệ và ca âm.

| `relation` | Nghĩa | Giai đoạn |
|---|---|---|
| `own_host` | nguồn đặt trên chính host của cụm | MVP |
| `peers_of_cluster` | nguồn có `monitored_scope` phủ các IP đối tác (hai chiều) của cụm | MVP |
| `zone_of_cluster` | nguồn giám sát vùng chứa host của cụm | MVP |
| `egress_path_of_cluster` | nguồn nằm trên đường ra của host (gateway, proxy) tới đích | khi thêm nguồn web / DNS |
| `resolver_of_cluster` | log của resolver mà host dùng (`dns_resolver` đã resolve) | khi thêm nguồn DNS |
| `destination_host` | log phía máy chủ đích | khi thêm log web / auth |

**Miễn trừ coverage (`coverage_waiver`), sau MVP.**

| Mục | Quy tắc |
|---|---|
| Ai cấp | **hai người khác nhau**: chủ hạ tầng của nguồn và người chịu rủi ro an ninh; cả hai khác người đề xuất |
| Phạm vi | đúng một `coverage_requirement`, một `source_type` và một phạm vi (host, vùng); **không bao giờ** theo family hay toàn môi trường |
| Điều kiện áp dụng | chỉ khi thiếu phép đo (UNRESOLVED). **Không** áp cho phép đo đã cho `GAP` (NOT_VERIFIED): lỗ hổng đã đo thì không miễn |
| Hạn | tối đa **30 ngày**, không tự gia hạn; gia hạn cần lý do mới và tiến độ đo thật, gắn một việc xử lý (task) |
| Hiển thị | mọi verdict dùng miễn trừ mang `coverage_waivers_used[]` trong ledger và ghi chú "đóng với miễn trừ coverage"; routing luôn đòi analyst xác nhận, không hạ ưu tiên |
| Đánh giá | không dùng trong R0, gate, số báo cáo chính; nếu dùng, báo riêng cột "đóng có miễn trừ" |
| Thu hồi | hiệu lực ngay ở lần triage kế |

**Danh tính mơ hồ khi xác định nguồn liên quan.** Khi một IP ánh xạ `AMBIGUOUS`, nguồn của **mọi ứng viên** được coi là **liên quan chưa xác định** (9.4): yêu cầu không VERIFIED; không suy diễn host. Khi `UNKNOWN` (không có ứng viên), yêu cầu UNRESOLVED. Hệ thống đếm và báo riêng "số cụm bị giữ vì ánh xạ mơ hồ hoặc không biết", để biết khi nào đầu tư vào ánh xạ danh tính có lợi hơn mở rộng đo.

### 9.6 Chuyển đổi từ PR #226

Slot `observation_coverage` và tool của PR #226 là cổng toàn inventory theo family, giữ làm giải pháp tạm. Thiết kế này thay nó bằng yêu cầu theo dòng verdict. Không bỏ cổng hiện hành cho tới khi bộ đánh giá yêu cầu có test tương đương (mục 12).

## 10. Giao thức đánh giá

| Chế độ | Nguồn context | Dùng cho | Ghi chú |
|---|---|---|---|
| `AIT_ADS_ONLY` (mặc định) | Registry rỗng, cutover `LEGACY` (cờ OFF; hai thuật ngữ là một) | **R0, gate, baseline** | không đổi |
| `CONTEXT_APPROVAL_WHAT_IF` | giả định mục `AUTHORIZED` | tiềm năng | đánh dấu thư mục kết quả; không dùng làm R0 |
| `AIT_LDS_METADATA` (mới) | metadata AIT-LDS: `stats.log`, `eve.json`, `facts.json`, `sources.list`, cấu hình thu thập | sinh `observation_evidence` và ứng viên | tách khỏi baseline; ghi nguồn và giấy phép CC BY-NC-SA 4.0; không dùng cho gate |

**Snapshot và `as_of` (bắt buộc).** Mỗi lượt đánh giá dùng **một snapshot context cố định tại một `as_of` cố định**: tập mục hiệu lực tại `as_of` (theo phiên bản và trạng thái), cộng tập `observation_evidence` hiệu lực tại `as_of`. Ghi `context_snapshot_id` (băm của hai tập), `as_of`, `registry_schema_version` vào `context_mode.json` và `predictions`. Chạy lại cùng snapshot cho cùng kết quả; so hai lượt chỉ hợp lệ khi cùng snapshot hoặc khác snapshot có chủ ý được ghi lại. Không đọc "trạng thái hiện tại" khi đánh giá.

**Lưu snapshot:** lưu **manifest** (danh sách `{id, version, status, băm}` của mọi `context_item` và `{id}` của mọi `observation_evidence` hiệu lực tại `as_of`), không sao chép dữ liệu: Registry và Coverage Store là append-only nên bản đầy đủ dựng lại được từ manifest và `as_of`. Manifest bất biến, có `context_snapshot_id` là băm của chính nó, lưu ở bảng riêng và bản JSON trong thư mục kết quả của mỗi lượt chạy (kèm băm). Giữ **bằng thời hạn lưu của verdict hoặc `predictions` trích nó**, cùng sàn với `audit_record` (3.5).

**`AIT_LDS_METADATA`:** (1) ghi chế độ, nguồn metadata, phiên bản bộ trích, `fields_used`, băm đầu vào, giấy phép; (2) chỉ đọc qua HTTP range hoặc bản lưu cục bộ không commit; (3) loại theo cấu trúc: `labels/`, `rules/`, `processing/`, `dataset.yaml`, nhóm `attacker`; (4) mọi mục sinh ra là `CANDIDATE`, trừ `observation_evidence` là số đo; (5) không dùng nhãn, danh tính hay lịch trình tấn công; (6) dev trước, val chỉ để đo, test khóa tới 09/12.

**Quy tắc báo cáo.**
- Số what-if là **cận trên trong giả định đã thử**, không phải kết quả vận hành, **không phải kỳ vọng mặc định của MVP** (mục 15.3: mốc MVP trên bằng chứng hiện có là A2, 82,3%, kém R0 một chút).
- Phân tách ablation context × coverage; mỗi cụm một nhóm.
- Chỉ số: NEEDS_EVIDENCE, benign đóng, recall TP, attack bị gợi ý đóng, báo động nhầm, số cụm retriage khi thu hồi.
- Ba family có context không có cụm tấn công có nhãn trên dev: "0 attack bị đóng" không phải bằng chứng an toàn; an toàn dựa vào bộ phản ví dụ (mục 12) và nêu giới hạn.
- Không dùng nhãn dev để dựng điều kiện đóng.

**Baseline và cô lập đánh giá.** `R0` lịch sử `d866627` giữ nguyên, **không** là baseline hồi quy của Registry (trước coverage gate B). Tạo **baseline pre-registry** riêng, một lần, trên commit `main` ngay trước khi thêm tích hợp Registry (gồm gate B, cờ OFF), lưu cùng `PRE_REGISTRY_BASELINE.json`: commit, băm dữ liệu (normalized, cụm, nhãn), băm policy và cấu hình, `context_snapshot_id` (rỗng), ngày. Cờ OFF phải **không hồi quy** so với baseline này về label, `close_suggestion`, route, priority và slot cũ (**không** đòi giống từng byte: prediction có thêm metadata mới). Registry rỗng khi **ACTIVE** là **fail-safe** (không context nào giải thích; dòng đóng dựa context ra NEEDS_EVIDENCE), khác với cờ OFF. Tag `eval-final` và baseline evaluation độc lập với nhánh Registry; phát triển và test trên nhánh riêng không đổi phiên bản evaluation đã khóa và không dùng test để thiết kế.

**Trước ACTIVE**, phân tích **từng cụm đổi** (không chỉ tổng): recall TP, attack bị gợi ý đóng nhầm, false positive, NEEDS_EVIDENCE và ma trận chuyển trạng thái trên dev và val (val chỉ để đo, không để chỉnh thiết kế).

## 11. Chuyển đổi từ hiện trạng

| Hiện trạng | Đích | Thứ tự |
|---|---|---|
| CMDB host (`context-v1`) và `agent.ip` | `asset_identity` | **đầu tiên**: ánh xạ host ↔ IP, NAT, không duy nhất; Hạnh khảo sát `facts.json` cho 440 / 516 alert APT shaw |
| `authorized_role: dns_resolver` | `dns_resolver` | sau `asset_identity` |
| `config/allowlist.yaml` `mirrors` | `package_repository` | `CANDIDATE`; `canonical_ubuntu` và `oisf_suricata_ppa` chỉ `scope` `monitoring` (bằng chứng hiện có); `ondrej/php` ứng viên chưa duyệt, không vào allowlist mặc định |
| `config/allowlist.yaml` `dns_domains` | giữ nguyên, đóng băng, không thêm miền; `dns_domain` dành sẵn | sau MVP |
| `config/coverage.yaml`, tool PR #226 | `sensor_declaration` + Coverage Store + yêu cầu theo dòng | khi có phép đo |
| `_APP_BEHAVIOR_URLS`, ghi chú Nextcloud | `known_application_behavior` | issue #228 |
| bảng `assets`, `allowlist` (0010) | `asset_identity`; `allowlist` giữ cho scanner và admin (hoãn) | |

**Import.**
- **Idempotent**: khóa tự nhiên `(environment, kind, claim_natural_key)` (cùng khóa với 4.2); chạy lại cùng nguồn không tạo bản trùng; nguồn đổi (băm khác) tạo phiên bản mới `CANDIDATE`.
- **Mọi mục import là `CANDIDATE`**, không kế thừa `assurance: AUTHORIZED` của allowlist hay CMDB; `provenance_class` ghi đúng nguồn.
- **Không fallback**: sau khi một kind chuyển sang Registry (cờ cutover theo kind), tool đọc **chỉ qua Resolver**; file allowlist / CMDB cũ không được đọc nữa cho kind đó. Test bảo đảm: Registry rỗng thì **không** mục nào giải thích được, kể cả khi file cũ còn `AUTHORIZED`.
- Trước cutover (`LEGACY`), Registry rỗng giữ verdict dev **không đổi** so với baseline: so các trường label, `close_suggestion`, route, priority và slot cũ; **bỏ qua** metadata mới (`context_refs`, `context_snapshot_id`, `as_of`, `missing_context`). Registry rỗng ở `ACTIVE` là fail-safe và **khác** baseline (không context nào giải thích).

**Cutover theo kind.** Mỗi kind chuyển riêng, theo thứ tự của 4.1 (`asset_identity` trước). Điều kiện **cả bảy** phải thỏa (điều kiện 7: kind đã chạy `SHADOW` đủ lâu, diff shadow so với legacy giải thích được từng cụm, kèm phân tích thay đổi theo cụm trước khi `ACTIVE`):
1. Không hồi quy: nạp vào Registry các mục tương đương với dữ liệu legacy (đã duyệt giả lập trong test), các trường label, `close_suggestion`, route, priority, slot cũ của `predictions.jsonl` dev **không đổi** so với đường đọc legacy cho kind đó (bỏ qua metadata mới); chạy cả val để đo, không để chỉnh.
2. Không bypass: Registry rỗng thì kind đó không giải thích gì, kể cả khi file legacy còn `AUTHORIZED`.
3. Acceptance tests của kind (mục 12) đều xanh, gồm nhóm "An toàn".
4. Dương review bộ trích và allowlist trường của kind.
5. Chủ kind (hạ tầng hoặc ứng dụng) đã duyệt bộ mục khởi tạo; mục chưa duyệt không được dùng.
6. Có cờ `cutover.<kind>.<environment>` và kế hoạch hoàn tác (tắt cờ trở lại đường legacy trong một bản phát hành).

**Ai bật cờ:** Khoa (chủ policy và Registry) bật, **có xác nhận bằng văn bản của Dương** (điều kiện 4 và nhóm "An toàn") và của chủ kind; mỗi lần bật hoặc tắt ghi audit. Sau một bản phát hành ổn định, **xóa code đọc legacy** của kind đó trong PR riêng (không để cờ tồn tại vô thời hạn).

**Cutover ba trạng thái theo kind: `LEGACY`, `SHADOW`, `ACTIVE`.**
- `LEGACY`: đường đọc cũ quyết định; Registry không ảnh hưởng.
- `SHADOW`: Registry được đánh giá song song, **không ảnh hưởng verdict**; diff với legacy được ghi và phân tích từng cụm.
- `ACTIVE`: Registry quyết định. **Không fallback tự động sang legacy khi Registry lỗi**: đường đóng phụ thuộc context hay coverage thiếu ra NEEDS_EVIDENCE kèm cảnh báo vận hành; **TP có bằng chứng dương đầy đủ không bị chặn**.
- **Rollback có kiểm soát** (ngoại lệ có chủ đích của P9, vốn chỉ áp ở `ACTIVE`): hành động tường minh, có audit và xác nhận, về `SHADOW` hoặc `LEGACY` bằng bản export đóng băng của legacy **loại các mục đã hết hạn hoặc bị thu hồi** trong Registry; không bao giờ khôi phục context đã bị thu hồi hay hết hạn. Phép loại khớp theo khóa `(environment, kind, claim_natural_key)` giữa mục legacy và mục Registry; mục legacy không có khóa khớp thì **không** được đưa lại (fail-safe). Mục chỉ có trong Registry không có ở legacy bị mất khi rollback, nên thu hồi trong Registry vẫn có hiệu lực vì legacy không có mục đó.
- **Thứ tự kích hoạt theo dependency:** `asset_identity` → `sensor_declaration` và coverage (phụ thuộc identity) → `dns_resolver` → `package_repository` → `known_application_behavior`; một kind chỉ lên `ACTIVE` khi các kind nó phụ thuộc đã `ACTIVE`.

## 12. Acceptance tests

| Nhóm | Ca | Kỳ vọng |
|---|---|---|
| Hợp đồng | thiếu `scope`, `expires_at`, `evidence`, `approved_by` khi `APPROVED`; `scope` rộng hơn bằng chứng; `kind` lạ; hạn vượt trần theo kind | từ chối |
| Quyền | tự duyệt; sai vai trò; admin duyệt thay | từ chối |
| Vòng đời | hết hạn; thu hồi; phiên bản mới thay cũ; gia hạn không có evidence mới | đúng thời điểm; retriage; gia hạn bị từ chối |
| Lịch sử | mục hết hạn / thu hồi | còn truy vấn được theo `as_of`, không bị xóa |
| Vô hiệu hóa | đổi cấu hình, ánh xạ, vai trò, phiên bản ứng dụng, evidence bị thay | `NEEDS_REVIEW`, không giải thích gì |
| **Asset Identity** | cùng IP, hai môi trường; địa chỉ hết hiệu lực; NAT không rõ điểm quan sát; hai host cùng IP | `RESOLVED` / `AMBIGUOUS` / `UNKNOWN` đúng bảng 3.6 |
| **Context phụ thuộc host** | định danh `AMBIGUOUS` hoặc `UNKNOWN`; RESOLVED sang host khác scope | không giải thích, ghi lý do vào ledger |
| Phạm vi | bằng chứng trên `monitoring` dùng cho host khác | không giải thích |
| Observation point | kind dựa trên lưu lượng thiếu điểm quan sát; `asset_identity` không có | từ chối; chấp nhận |
| `sensor_declaration` | thiếu điểm đặt hoặc phạm vi giám sát | từ chối |
| **Dependency** | `dns_domain` đứng một mình; `dns_domain` kèm `dns_resolver`; `requires` chỉ của chính mục | không có phụ thuộc ngầm theo kind |
| Bó | duyệt thiếu mục mà dòng verdict yêu cầu; thu hồi một mục | dòng mất điều kiện, mục khác còn |
| Tác động | cụm cần hai context | đúng một nhóm, không đếm trùng |
| **Coverage theo yêu cầu** | yêu cầu chỉ dính Suricata; yêu cầu dính nguồn chưa đo được | VERIFIED với Suricata; **không** VERIFIED với nguồn chưa đo; yêu cầu khác không bị ảnh hưởng |
| **TP không cần coverage** | bằng chứng dương mạnh, thiếu coverage nguồn khác | TP (không bị chặn bởi coverage) |
| Coverage | thiếu lớp, chỉ declared, nguồn im lặng, hết hạn, cửa sổ vượt dữ liệu, `INCONCLUSIVE`, `GAP` | UNRESOLVED hoặc NOT_VERIFIED theo 9.2 |
| `proves[]` | phép đo khai `proves` mà method không chứng minh được; phép đo trên nguồn A dùng cho nguồn B | từ chối |
| **Append-only / supersedes** | sửa một phép đo; xóa | chỉ thêm dòng `supersedes_id`; dòng cũ còn, không hiệu lực |
| **Auditability / verifiability / reproducibility** | đầu vào thô đã xóa | dòng còn, `reproducibility: HASH_ONLY`; không thể tái tính |
| Retention | đổi `retention_class` | áp theo cấu hình; không xóa `audit_record` sớm hơn |
| **Snapshot** | hai lượt cùng `as_of` và snapshot; khác snapshot | cùng kết quả; khác snapshot phải ghi `context_snapshot_id` |
| Bộ trích | cấu hình có `attacker`, chuyển tiếp DNS có điều kiện, trường ngoài allowlist | không `CANDIDATE` nào mang chúng |
| **Import idempotent** | import hai lần cùng nguồn; nguồn đổi băm | không trùng; phiên bản mới |
| **Relation** | policy dùng `relation` ngoài enum của phiên bản schema; thêm giá trị mới | policy bị từ chối khi nạp; chỉ nhận sau khi đổi phiên bản schema và có test |
| **Danh tính mơ hồ trong yêu cầu coverage** | IP `AMBIGUOUS` với hai ứng viên có loại nguồn khác nhau; IP `UNKNOWN` | nguồn của mọi ứng viên là liên quan chưa xác định (không VERIFIED); `UNKNOWN` cho UNRESOLVED; không suy diễn host; số cụm bị giữ được đếm |
| **Miễn trừ coverage** (sau MVP) | một người duyệt; không thuộc phạm vi một yêu cầu; áp cho phép đo `GAP`; hạn quá 30 ngày; verdict dùng miễn trừ | từ chối ba ca đầu; từ chối hạn; verdict mang `coverage_waivers_used[]`, routing đòi xác nhận |
| **Không bypass** | Registry rỗng, file allowlist cũ còn `AUTHORIZED`; thu hồi mục sau cutover | không giải thích gì; không đọc file cũ |
| **An toàn** | context `AUTHORIZED` **và** coverage VERIFIED, còn bằng chứng tấn công: quét cùng IP, chiều ngược, đăng nhập thành công, lỗi web, DNS bất thường, PPA cá nhân, Host header đúng đích giả | không đóng; NEEDS_EVIDENCE (BLOCKING) |
| Không hồi quy | Registry rỗng trước cutover | label, close_suggestion, route, priority, slot cũ của dev không đổi so với baseline (bỏ qua metadata mới) |
| Hiệu lực theo `as_of` | thu hồi sau `as_of`, bản ghi tương lai, hết hạn khi worker tắt | thu hồi sau `as_of` và bản ghi tương lai bị bỏ qua; hết hạn mất hiệu lực không cần worker |
| Scope theo kind, coverage | `UNDETERMINED_RELATED_SOURCE`, `NO_REQUIRED_SOURCES`, nguồn quan sát mâu thuẫn khai báo | không VERIFIED; quan sát chạm IP mâu thuẫn `monitored_scope` đẩy về "liên quan chưa xác định" |
| Candidate Generator | cập nhật candidate khi mục `APPROVED` đã có; danh tính `AMBIGUOUS`/`UNKNOWN`; duyệt với băm lệch | không sửa mục `APPROVED`; không suy host; 409 |
| Race và hàng đợi | thu hồi xen giữa kiểm tra và commit; restart; trùng; retry; dead-letter; re-triage | không phát gợi ý đóng; sự kiện không mất; idempotent; giữ lịch sử; không đóng hay mở lại incident analyst đã xử lý |
| Cutover | LEGACY/SHADOW/ACTIVE; lỗi Registry ở ACTIVE; rollback | không fallback; chỉ chặn đường đóng phụ thuộc context; rollback không khôi phục mục thu hồi/hết hạn |
| Quyền | `context:revoke_emergency` không kèm approve; đọc theo `(environment, kind, scope)`; Admin tự gán approve | đúng quyền; ngoài scope 403; tự gán bị chặn |
| Cô lập chế độ | `AIT_LDS_METADATA` | không ghi vào `result/` mặc định; không dùng cho gate; `context_mode.json` đủ trường |
| Audit | mọi chuyển trạng thái | một dòng audit, không sửa được |

Bộ "An toàn" mở rộng `scripts/ait_context_study/counterexamples.py` (C0 đến C13) và là điều kiện chặn merge mọi thay đổi policy dùng context. Nó không thay cho đo trên dữ liệu có cụm tấn công có nhãn.

## 13. Các điểm đã chốt (review 06/12) và còn mở

| # | Chủ đề | Chốt |
|---|---|---|
| 1 | Định danh host | `host_id` là định danh chính. Resolution xét environment, IP, observation point khi cần, thời gian sự kiện; `RESOLVED` / `AMBIGUOUS` / `UNKNOWN`; không dùng context phụ thuộc host khi chưa resolve đúng host (3.6) |
| 2 | Observation point | bắt buộc với context dựa trên lưu lượng; `sensor_declaration` khai điểm đặt và phạm vi giám sát; `asset_identity` không bắt buộc trên bản ghi asset, ánh xạ IP có thể cần (3.2, 3.3) |
| 3 | `dns_domain` | hoãn khỏi MVP, đóng băng danh sách miền; **không** dependency cứng tới `dns_resolver`; giữ khả năng mở rộng (3.3, 3.7) |
| 4 | Coverage | `proves[]` theo enum, phạm vi rõ; tách declared / operational / data; xét **theo từng yêu cầu bằng chứng** của dòng verdict, không phải cổng toàn family; bằng chứng dương vẫn dẫn tới TP; MVP chỉ Suricata; nguồn chưa đo thì không VERIFIED với yêu cầu tương ứng (9.2) |
| 5 | Hạn dùng | mặc định 90 ngày, trần theo kind; **invalidation** khi cấu hình, mapping, role, phiên bản ứng dụng, evidence đổi; gia hạn cần evidence mới; giữ lịch sử; đánh giá dùng snapshot và `as_of` cố định (3.1, 7, 10) |
| 6 | Seed | mọi import là `CANDIDATE`; hai mirror chỉ `monitoring`; `ondrej/php` chưa duyệt; import idempotent; **không fallback** sang allowlist cũ (11) |
| 7 | Coverage evidence | append-only, có method version, config hash, input hash, phạm vi, interval, measurements, artifact reference; `supersedes_id`; tách auditability, verifiability, reproducibility; retention cấu hình được (3.5) |

**Bổ sung quyết định 06/12** (kèm duyệt triển khai; chi tiết ở 3.8, 5, 7.1, 11): hiệu lực thực tính tại `as_of` và tách khỏi `status`; commit nguyên tử có khóa mức lineage, chỉ trực tuyến; cutover ba trạng thái, không fallback tự động; `context:revoke_emergency` là quyền riêng; baseline pre-registry tách khỏi R0.

**Năm câu còn mở: trả lời đề xuất** (chờ review; chưa phải quyết định):

| # | Câu hỏi | Trả lời đề xuất | Nơi trong contract |
|---|---|---|---|
| 1 | Ai khai `sources` trong yêu cầu coverage? | **Hai bên khai hai nửa, hệ thống ghép.** Policy (Khoa viết, Dương review) chỉ khai phần trừu tượng: `source_type` và `relation` với cụm (`peers_of_cluster`, `own_host`, `zone_of_cluster`), không nêu host cụ thể, nên tổng quát cho mọi môi trường. Chủ hạ tầng khai qua `sensor_declaration` nguồn cụ thể, điểm đặt và phạm vi giám sát. Hệ thống ánh xạ qua Asset Identity. IP không có nguồn khai báo nào phủ thì yêu cầu UNRESOLVED | 9.2, 9.4 |
| 2 | Khai báo tối thiểu quá mức? | **Điều chỉnh 06/12:** nguồn cần phủ là nguồn **thật sự cần để chứng minh kết quả âm tính của câu hỏi** (sàn của yêu cầu cộng nguồn khai báo giám sát đúng host / IP của cụm). **Không** tự động bắt buộc mọi nguồn đã quan sát. Nguồn **liên quan chưa xác định** (có dấu hiệu chạm đối tượng nhưng chưa xác định phạm vi quan sát hay độ đầy đủ) thì yêu cầu **không VERIFIED** dù policy chưa liệt kê; danh sách nguồn rỗng không bao giờ VERIFIED; coverage không chặn TP có bằng chứng dương đầy đủ. Miễn trừ có chủ đích (`coverage_waiver`) để sau MVP | 9.4 |
| 3 | Mặc định retention? | `audit_record` = thời hạn lưu verdict + 12 tháng; `verifiable_artifact` 12 tháng; `raw_input` 90 ngày. **Có sàn** (môi trường được kéo dài, không được rút dưới sàn): 12 tháng / 6 tháng / 30 ngày. Không xóa thứ đang được verdict còn hạn hoặc `context_item` `APPROVED` trích; xóa chỉ hạ `reproducibility` | 3.5 |
| 4 | Snapshot lưu ở đâu, bao lâu? | Lưu **manifest** (id, version, status, băm; id bằng chứng), không sao chép dữ liệu, vì Registry và Store append-only. Bất biến, `context_snapshot_id` là băm manifest; bảng riêng cộng bản JSON trong thư mục kết quả. Giữ bằng thời hạn lưu của verdict / `predictions` trích nó, cùng sàn `audit_record` | 10, 3.5 |
| 5 | Cutover theo kind? | Sáu điều kiện (không hồi quy, không bypass, acceptance tests gồm nhóm "An toàn", Dương review bộ trích, chủ kind đã duyệt bộ khởi tạo, có cờ và kế hoạch hoàn tác). Khoa bật cờ, có xác nhận của Dương và chủ kind; ghi audit; sau một bản phát hành ổn định xóa code legacy trong PR riêng | 11 |

**Ba điểm còn mở: trả lời đề xuất** (chờ review; chưa phải quyết định):

| # | Điểm mở | Trả lời đề xuất | Nơi trong contract |
|---|---|---|---|
| 1 | `coverage_waiver` sau MVP | Cấp bởi **hai người khác nhau** (chủ hạ tầng của nguồn và người chịu rủi ro an ninh), khác người đề xuất. Phạm vi đúng một yêu cầu, một `source_type`, một phạm vi; không theo family. **Chỉ áp cho thiếu phép đo, không áp cho phép đo `GAP`.** Hạn tối đa 30 ngày, gia hạn cần lý do mới và tiến độ đo thật gắn một task. Verdict dùng miễn trừ mang `coverage_waivers_used[]`, routing luôn đòi analyst xác nhận, đánh giá báo riêng | 9.5, 12 |
| 2 | Tập `relation` | Enum **có phiên bản**, lint khi nạp policy (giá trị lạ bị từ chối). MVP: `own_host`, `peers_of_cluster`, `zone_of_cluster`. Thêm `egress_path_of_cluster`, `resolver_of_cluster`, `destination_host` khi có nguồn web / DNS / auth; mỗi giá trị mới đổi phiên bản schema kèm định nghĩa ánh xạ, ví dụ và ca âm | 9.2, 9.5 |
| 3 | Nguồn liên quan khi danh tính `AMBIGUOUS` | Khi IP `AMBIGUOUS`, nguồn của **mọi ứng viên** được coi là **liên quan chưa xác định** (không VERIFIED); `UNKNOWN` thì UNRESOLVED. Không suy diễn host. Đếm riêng số cụm bị giữ vì ánh xạ mơ hồ hoặc không biết | 9.4, 9.5, 3.6 |

Không còn điểm mở chặn việc viết contract chính thức. Còn các câu hỏi chi tiết ở bước schema (ví dụ: kiểu `monitored_scope` cho môi trường không dùng CIDR, cách đặt tên `source_id` ổn định), xử lý ở bước 2 của lộ trình.

## 14. Lộ trình sau review thiết kế

| Bước | Nội dung | Không làm |
|---|---|---|
| 1 | review thiết kế bản 2 (Khoa, Dương, Hạnh, Quân); chốt mục 13 còn mở | production code |
| 2 | JSON Schema và ví dụ cho `context_item`, `observation_evidence`, `coverage_requirement`, kèm ca âm | API, UI |
| 3 | Asset Identity Resolution và ánh xạ host ↔ IP (Hạnh; `facts.json`, NAT, không duy nhất) | |
| 4 | Resolver (đường đọc) với `as_of`; chuyển một nguồn, verdict dev giữ nguyên | tích hợp hàng loạt |
| 5 | Coverage Store + Verifier Suricata (`SENSOR_PROCESS_ALIVE`, `COLLECTOR_DELIVERY`, `REPLICA_AGREEMENT`) và bộ đánh giá yêu cầu | nguồn web, auth, DNS |
| 6 | hàng đợi duyệt, UI (Quân) | |

## 15. Coverage Feasibility Audit và MVP Impact Analysis (dev)

Số liệu dev (`russellmitchell`, `shaw`), cấu hình D, `--scope all`, AIT_ADS_ONLY, 3 family có dòng đóng dựa vào bằng chứng âm (`tls_noise`, `infra_noise`, `suricata_mixed`), không tính cụm bị suppression: **3.846 cụm**. Các nhóm dưới đây dùng giả định what-if (context được duyệt, coverage đủ); script: `scripts/ait_context_study/ctx_runner.py`, `ctx_cov_audit.py`. Không dùng nhãn val hay test. Kết quả **không** là kỳ vọng vận hành.

### 15.1 Mỗi cụm một nhóm phụ thuộc (không đếm trùng)

| Nhóm | Cụm | Điều kiện để đóng |
|---|---:|---|
| 1. chỉ thiếu coverage | 44 | coverage đủ |
| 2. thêm DNS resolver (miền sẵn có) | 15 | coverage + resolver duyệt |
| 3. thêm kho APT (canonical, oisf, `ondrej`) | 383 | coverage + cả bó kho |
| 4. cần cả kho APT và DNS | 246 | coverage + bó kho + resolver |
| 5. phụ thuộc `dns_domain` (**đang hoãn**) | 185 | thêm duyệt các miền DNS TLD ngoài danh sách |
| 6. còn blocker khác | 2.973 | context và coverage không giải quyết (`.ga`, bất thường giao thức, lỗi web, đăng nhập) |

Tổng nhóm 1 đến 5 là 873 cụm (22,7% của 3.846); nhóm 6 là 77,3%. Chạy toàn bộ giả định, kể cả `dns_domain` (185 cụm): NEEDS_EVIDENCE 4.171 → 3.298 trên cụm có nhãn; recall TP 48/56, 0 attack bị đóng, 0 báo động nhầm (như mọi biến thể; ba family này không có cụm tấn công có nhãn, nên 0 attack bị đóng không phải bằng chứng an toàn).

### 15.2 Cần nguồn coverage nào (theo nguồn quan sát quanh IP của cụm, cả scenario)

Với mỗi cụm nhóm 1 đến 5, lấy hợp các loại nguồn đã từng có alert chạm một IP của cụm (alert Suricata, log web Apache, auth/PAM, mail). Đây là **cận dưới** của yêu cầu: một nguồn im lặng không để lại alert nên không hiện ra (đúng vấn đề coverage cần giải quyết).

| Nhóm | Chỉ Suricata | + auth và web | + auth và mail |
|---|---:|---:|---:|
| 1. chỉ thiếu coverage (44) | 24 | 10 | 10 |
| 2. thêm DNS resolver (15) | 0 | 15 | 0 |
| 3. thêm kho APT (383) | 322 | 53 | 8 |
| 4. cần cả hai (246) | 176 | 70 | 0 |
| 5. `dns_domain` hoãn (185) | 185 | 0 | 0 |
| **Tổng (873)** | **707** | **148** | **18** |

Khoảng **81% (707 / 873)** chỉ có nguồn Suricata chạm IP của chúng; **19% (166)** còn cần coverage web, auth hoặc mail mà MVP chưa đo được. Đọc đúng: 707 là số cụm chỉ có nguồn Suricata chạm IP; các nguồn khác đã chạm IP là "liên quan chưa xác định" và chặn VERIFIED cho tới khi có khai báo phạm vi hoặc phép đo (9.4, mục 13 câu 2), nên không có đường "khai tối thiểu".

### 15.3 Tác động MVP theo bằng chứng hiện có (cụm có nhãn, 5.039)

Mốc: R0 `d866627` 4.126 NEEDS_EVIDENCE (81,9%); gate PR #226 không giả định gì 4.171 (82,8%).

| Kịch bản | Điều kiện | Cụm đóng thêm so với gate | NEEDS_EVIDENCE | Ghi chú |
|---|---|---:|---:|---|
| ~~A1. khai báo tối thiểu~~ **kịch bản bị cấm, chỉ để so sánh** | coverage Suricata đo được; kho APT chỉ `monitoring` (host **không có alert nào**, nên kho không giải thích cụm nào); DNS resolver; người duyệt khai yêu cầu chỉ cần Suricata | **tối đa 59** (nhóm 1 và 2) | ≈ 4.112 (81,6%) | không còn được phép: nguồn web / auth / mail đã chạm IP là "liên quan chưa xác định" (9.4, mục 13 câu 2) nên người duyệt khai gì cũng không đủ để VERIFIED; giữ lại làm cận trên của phép đo |
| **A2. MVP trên bằng chứng hiện có (mốc kỳ vọng của MVP)** | coverage Suricata đo được; kho APT chỉ `monitoring`; DNS resolver; nguồn đã quan sát chạm IP mà chưa có khai báo phạm vi hay phép đo: chặn VERIFIED (9.4) | **24** (chỉ nhóm 1 phần Suricata-only) | ≈ 4.147 (82,3%) | tệ hơn R0 một chút: cổng chặn 35 cụm (nhóm 1 còn 20 sau khi mở lại 24 trong 44, cộng nhóm 2 gồm 15), so với A1 mở 59 = 44 + 15; là kết quả của quy tắc "liên quan chưa xác định" |
| B. thêm đo web / auth / mail | A2 cộng phép đo nguồn còn thiếu (59 = nhóm 1 là 44 cộng nhóm 2 là 15) | 59 | 4.112 (81,6%) | |
| C. có bằng chứng trực tiếp cho 6 host Ubuntu có alert (không thể thu từ nguồn công khai, M0), duyệt, coverage chỉ Suricata | nhóm 3 và 4 phần Suricata-only (322 + 176) cộng 24 | 522 | 3.649 (72,4%) | giả định bằng chứng chưa có; cần chủ hạ tầng thật |
| D. như C nhưng mọi nguồn đo được | nhóm 1 đến 4 | 688 | 3.483 (69,1%) | **cận trên**, không phải kỳ vọng |
| E. thêm `dns_domain` | nhóm 5 | 873 | 3.298 (65,4%) | cận trên, cần duyệt miền không có căn cứ môi trường |

**Kết luận.** Trên bằng chứng hiện có (mốc kỳ vọng là A2, 4.147, 82,3%, không phải A1), MVP **không** đạt mức giảm NEEDS_EVIDENCE đáng kể (so với R0 4.126): kho APT chỉ có bằng chứng ở `monitoring`, host không phát alert nào, nên không cụm nào được giải thích; cải thiện thật cần (1) thu `sources.list` / cấu hình của các host có alert, (2) phép đo coverage cho web và auth, (3) quyết định cho `dns_domain`. Số 69,1% (kịch bản D) và 65,4% (E) chỉ là cận trên tiềm năng.

### 15.4 Việc cần làm để di chuyển giữa các kịch bản

| Việc | Mở được | Ai |
|---|---|---|
| thu `sources.list` và `suricata_repo.list` của các host có alert | nhóm 3 và 4 (629 cụm) | **đã làm (M0, `docs/ait_context_apt_evidence.md`)**: chỉ `monitoring` có tệp thật; sáu host có alert là `UNKNOWN`, không còn thu được từ nguồn công khai; cần chủ hạ tầng thật |
| phép đo coverage web, auth, mail | 166 cụm cần nguồn đó | Hạnh, Dương |
| quyết định cho `dns_domain` (chủ sở hữu miền, hậu quả `third_party_subdomains`) | nhóm 5 (185 cụm) | Khoa, chủ hạ tầng |
| blocker khác | không thuộc context | policy |
