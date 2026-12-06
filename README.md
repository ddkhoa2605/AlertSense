# AlertSense

AlertSense là một agent triage cảnh báo Wazuh. Thay vì đưa alert thẳng cho LLM rồi hỏi "tấn công thật hay giả", hệ thống gom alert thành cụm, đặt cho mỗi cụm một bộ câu hỏi điều tra cố định theo detection rule đã bắn, trả lời từng câu bằng bằng chứng truy ra từ log, rồi để một bảng điều kiện viết bằng code quyết định nhãn. LLM nếu có chỉ chọn giá trị cho từng ô bằng chứng, không tự đưa ra kết luận.

Repo này là bản trích các phần cốt lõi của dự án P-112 (VinUni AI20K Build Phase, Cohort 5), chạy trên bộ dữ liệu AIT-ADS. Bản trích không kèm dữ liệu, nhãn, kết quả chạy hay khoá bí mật. Xem mục [Những gì không có trong repo](#những-gì-không-có-trong-repo).

Verdict nhận một trong bốn giá trị: `TP`, `FP`, `BTP` (true positive nhưng vô hại) và `NEEDS_EVIDENCE`.

## Ý tưởng chính

Rule quyết định cần điều tra gì. Câu hỏi sinh từ detection rule, là nguồn tin cậy, chứ không sinh từ nội dung log, vốn có thể do kẻ tấn công điều khiển. Mỗi rule thuộc một family (ví dụ `web_scan`, `privilege_escalation`, `tls_noise`), và mỗi family có một file policy YAML liệt kê câu hỏi, các ô bằng chứng (slot) và bảng entailment.

Bằng chứng quyết định kết luận. Bảng entailment là code thuần: nếu các slot khớp với một dòng thì ra nhãn của dòng đó. Dòng đóng alert (FP hoặc BTP) thường đòi nhiều bằng chứng âm cùng lúc, còn dòng TP có thể chỉ cần một dấu hiệu dương rõ.

Thiếu dữ liệu thì nói thiếu. Slot không trả lời được nhận giá trị `UNRESOLVED` và cụm ra `NEEDS_EVIDENCE` kèm danh sách dữ liệu còn thiếu. Hệ thống không đoán để lấp chỗ trống, và "không thấy gì" vì nguồn log im lặng không bị coi là "sạch".

Mọi kết luận có trích dẫn. Mỗi slot trỏ về một mục trong evidence ledger, và Citation Verifier kiểm lại trích dẫn trước khi verdict đi tiếp.

## Luồng pipeline

```
Wazuh JSON (AIT-ADS)
   │
   ▼
Ingest + chuẩn hoá ──► Privacy & Injection Guard ──► data/normalized/*.jsonl.gz
                                                        │
                                                        ▼
                                  Pre-triage: gom cụm (rule, host, src_ip) + suppression
                                                        │
                                                        ▼
        ┌──────────── Chọn family theo rule ────────────┐
        │ thuộc family                                  │ ngoài family
        ▼                                               ▼
  Planner (câu hỏi từ policy)                  Template ngoài family + Classifier
        │                                               │
        ▼                                               │
  Investigate (tool chỉ đọc, ghi ledger)                │
        │                                               │
        ▼                                               │
  Fact extractor: điền slot                             │
        │                                               │
        ▼                                               │
  Entailment (bảng policy, code thuần)                  │
        └───────────────────┬───────────────────────────┘
                            ▼
                Verifier + kiểm hợp đồng ──► Verdict
                            │
                            ▼
              Routing: Tier-1 hay Tier-2 ──► Correlation (sự cố theo kill chain)
                            │
                            ▼
             API FastAPI ──► Postgres (append-only, audit) ──► Web cho analyst
                                                                    │
                                          accept / override / escalate ──► feedback
```

| Bước | Code | Việc làm |
| --- | --- | --- |
| Ingest và chuẩn hoá | `src/ingest/` | Đọc Wazuh JSON, đưa về schema `NormalizedAlert`, tính dấu vân tay để đối chiếu giữa các máy. Không dùng LLM. |
| Guard | `src/agents/triage/guard/` | Giả danh hoá nhất quán bằng Presidio (token `HOST_`, `USER_`, `NET_`), mã hoá bảng ánh xạ bằng Fernet, gắn cờ field `untrusted` và `injection_suspect`. |
| Pre-triage | `src/pretriage/` | Gom alert thành cụm theo khoá `(rule.id, host, src_ip)`; hai alert liên tiếp cách nhau quá 30 phút thì tách cụm. `suppression.py` đọc `config/suppression.yaml` và gắn `AUTO_BENIGN_CANDIDATE` cho cụm khớp danh sách, có rào chắn theo IP và theo máy nghi vấn. |
| Chọn family | `src/agents/triage/policy.py` | Khớp rule với `selectors` của policy. Cụm ngoài mọi family đi đường template ngoài family. |
| Planner | `src/agents/triage/planner.py` | Lấy câu hỏi cố định từ policy, áp ngân sách mỗi cụm (8 câu, 12 lần gọi tool, 20 giây). Câu bị cắt vì ngân sách ghi `SKIPPED_BUDGET`. |
| Investigate | `src/agents/triage/investigate.py`, `src/tools/` | Chạy các tool chỉ đọc (`log_search`, `related_alerts`, `asset_lookup`, `blast_radius` và các tool tra allowlist) và ghi từng kết quả vào evidence ledger. |
| Fact extractor | `facts.py`, `llm_facts.py` | Điền slot từ ledger. Mặc định `deterministic`, không gọi LLM. Hai chế độ `llm` và `llm-checked` cho LLM chọn giá trị slot. |
| Entailment | `entailment.py` | Duyệt bảng `entailment` của policy theo thứ tự, dòng khớp đầu tiên cho nhãn, priority và hành động đề xuất. |
| Verifier | `verifier.py`, `contracts.py` | Kiểm mỗi trích dẫn có trỏ tới bằng chứng thật, rồi kiểm verdict theo JSON Schema và các ràng buộc chéo. Trích dẫn sai thì verdict bị hạ. |
| Routing | `src/routing/engine.py` | Hàm thuần, tám quy tắc theo thứ tự, quyết định cụm vào hàng đợi Tier-1 hay Tier-2. |
| Correlation | `src/correlation/` | Nối các cụm trong cửa sổ 2 giờ thành sự cố theo tactic ATT&CK. |
| API và web | `src/api/`, `web/` | FastAPI với JWT và RBAC, Next.js 15 cho analyst. |

## Các phần chính

### Xử lý dữ liệu

`src/ingest/load_ait.py` đọc các file `*_wazuh.json` của AIT-ADS, `normalize.py` đưa alert về một schema chung (`contracts/normalized_alert.json`), và `fingerprint.py` in số alert, số cụm và mã băm để hai máy kiểm được rằng cùng một dữ liệu đã đi qua cùng một phiên bản guard. Mỗi scenario thuộc đúng một split (dev, val hoặc test), và các script đo lường chỉ đọc split được phép.

Guard thay mọi tên host, tài khoản và IP nội bộ bằng token ổn định giữa các alert, nên cụm vẫn nối được với nhau mà LLM không nhìn thấy giá trị gốc. Ánh xạ ngược nằm trong file mã hoá và chỉ Tier-2 xem được. Các trường có nội dung do bên ngoài kiểm soát (URL, user agent, payload) bị gắn cờ và bọc trước khi tới LLM.

`context/` giữ một CMDB giả lập (vai trò host, tài khoản, vùng mạng) dùng cho `asset_lookup` và `blast_radius`. Dữ liệu này là giả định của testbed, không phải cấu hình hạ tầng thật.

### Question template và policy

Mỗi file trong `policies/` mô tả một family:

- `selectors`: rule và điều kiện nào thuộc family.
- `questions`: danh sách câu hỏi, mỗi câu gắn với một query template (`distinct_urls_in_cluster`, `hosts_touched_by_source` và các template khác), một slot và các giá trị slot có thể nhận.
- `entailment`: bảng dòng theo thứ tự, mỗi dòng có điều kiện `when` trên slot, nhãn, priority và hành động.
- `approved_for_rules`: duyệt theo cặp (câu hỏi, rule). Loader từ chối policy nếu một câu hỏi được dùng cho rule chưa duyệt, và bắt buộc có `approved_by`.

Với rule ngoài mọi family, `templates/<rule_id>.json` và `templates/generic.json` cung cấp câu hỏi dự phòng. Template này chỉ nâng được cụm lên TP hoặc để `NEEDS_EVIDENCE`, không bao giờ cho đủ căn cứ để gợi ý đóng. Thư mục `templates/drafts/` và lệnh `policy_draft` cho phép LLM soạn nháp câu chữ offline, nhưng bản nháp không được nạp khi chạy.

Hợp đồng của các thành phần này nằm trong `contracts/` (`family_policy.schema.json`, `question_template.json`, `tool_result.json`, `evidence.json`, `verdict.json`, `run.json`). Lý do của từng schema ghi ở `docs/contracts_decisions.md`.

### Context Registry

Một số kết luận cần kiến thức về môi trường: máy này là DNS resolver, kho gói này là mirror nội bộ, ứng dụng này có hành vi bình thường như vậy. Trước đây kiến thức đó nằm rải ở allowlist, CMDB giả lập và hằng số trong code. Context Registry gom chúng về một chỗ, với các nguyên tắc sau.

- Context là quyết định của người, còn bằng chứng quan sát (nguồn log có hoạt động, dữ liệu có đủ) là sự kiện do hệ thống đo. Hai loại nằm ở hai nơi khác nhau.
- Hệ thống không tự cấp quyền tin cậy. Ứng viên sinh tự động tối đa đạt `CONFIG_VERIFIED`, và chỉ người có thẩm quyền, khác người đề xuất, mới chuyển được sang `APPROVED`.
- Mỗi mục tự đủ: phạm vi hẹp nhất có bằng chứng, nguồn gốc, người duyệt, hạn dùng (mặc định 90 ngày) và quyền thu hồi riêng. Mục không bao giờ bị xoá, chỉ chuyển trạng thái, nên truy vấn được theo thời điểm `as_of`.
- Thiếu, hết hạn, thu hồi hoặc mơ hồ thì không giải thích được gì, và kết quả là `NEEDS_EVIDENCE`, không phải đóng alert.
- Coverage xét theo từng dòng verdict: dòng nào đòi bằng chứng nguồn nào thì kiểm đúng nguồn đó, không có cổng chung cho cả family.

Code nằm ở `src/context_registry/`: `contract.py` (hợp đồng và schema theo từng `kind`), `lifecycle.py` (vòng đời trạng thái), `authority.py` (ai được duyệt gì), `identity.py` (định danh tài sản), `candidates.py` và `extract/` (sinh ứng viên từ cấu hình, qua guard), `impact.py` và `invalidation.py` (tác động và vô hiệu hoá khi cấu hình đổi), `snapshot.py`, `store.py` (kho in-memory), `cutover.py` và `runtime.py`. API quản trị ở `src/api/context_registry/`, hợp đồng JSON ở `contracts/context_*.json`, `coverage_requirement.json` và `observation_evidence.json`.

Trạng thái hiện tại: runtime chỉ chạy chế độ SHADOW. Registry được đánh giá song song với đường cũ, chỉ ghi chênh lệch và metadata, và không ảnh hưởng verdict. Chế độ ACTIVE chưa được hỗ trợ. Thiết kế đầy đủ ở `docs/context_registry.md`, phần lưu trữ Postgres ở `docs/context_registry_storage.md` và API ở `docs/context_registry_api.md`.

### Routing và correlation

Routing quyết định ai xem cụm sau khi có verdict. Quy tắc áp theo thứ tự và dừng ở quy tắc đầu tiên khớp:

| Quy tắc | Điều kiện | Đích |
| --- | --- | --- |
| `approval_action` | hành động đề xuất là `block_ip` hoặc `lock_account` | Tier-2, bắt buộc duyệt và ghi audit |
| `injection_suspect` | một alert trong cụm bị gắn cờ injection | Tier-2 |
| `high_severity` | `rule.level` từ 12, hoặc sự cố từ 2 tactic, hoặc priority CRITICAL | Tier-2 |
| `needs_evidence` | `NEEDS_EVIDENCE`, Verifier fail hoặc slot quyết định chưa trả lời | Tier-2 |
| `out_of_family_low_confidence` | ngoài family, nhãn TP hoặc BTP, confidence dưới 0,7 | Tier-2 |
| `cost_cap` | đã vượt trần chi phí LLM trong ngày | Tier-1, không có nút đóng |
| `close_suggestion` | verdict trong family cho phép đóng, Verifier pass, mọi slot quyết định có bằng chứng, `rule.level` dưới 7 | Tier-1, một click xác nhận đóng |
| `default` | còn lại | Tier-1 |

Chi tiết và lý do từng ngưỡng ở `docs/routing.md`. Correlation (`src/correlation/`) dựng sự cố từ các cụm và gán tactic ATT&CK, đưa kết quả vào quy tắc `high_severity`.

### Investigation Summary và playbook

`src/agents/triage/summary/` dựng bản tóm tắt điều tra cho analyst: điều gì đã xảy ra, quan sát nào có bằng chứng, điều gì vắng mặt trong phạm vi đã kiểm, điều gì chưa xác định, và bước kiểm tiếp theo. Builder chạy tất định, không gọi LLM và không đổi verdict hay route. `playbooks/*.yaml` ánh xạ giá trị slot sang ý nghĩa tấn công. Playbook chưa có `reviewed_by` thì builder không sinh phần diễn giải, chỉ đưa quan sát. Xem `docs/investigation_summary.md`.

### Đo lường

`src/evaluation/` chạy pipeline với các cấu hình R (baseline đoán theo nhãn đa số của rule), A (LLM đoán thẳng), C và D (sản phẩm, D có Verifier hạ verdict khi trích dẫn sai). `compare.py` so hai lần chạy, `whatif.py` thử giả định về context, và `compare_models.py` so các model. Quy ước split và chống rò rỉ ghi ở `docs/eval_protocol.md`.

Số đo trên 53 cụm dev thuộc family, từ bản chạy lúc viết tài liệu gốc:

| | R (baseline) | D (AlertSense) |
| --- | --- | --- |
| Cụm tấn công bị gợi ý đóng | 10 / 12 | 0 / 12 |
| Gợi ý đóng đúng | 80,4% | 100% |
| Cụm benign không phải xem tay | 100% | 85,4% |

Dev cũng là dữ liệu dùng để viết policy nên các con số này lạc quan hơn kết quả thực tế trên dữ liệu chưa thấy.

## Cấu trúc thư mục

```
src/
  ingest/            nạp và chuẩn hoá AIT-ADS, dấu vân tay
  pretriage/         gom cụm, suppression
  agents/triage/     policy, planner, investigate, facts, entailment, verifier, summary, guard
  tools/             tool chỉ đọc cho investigate
  context/           CMDB giả lập
  context_registry/  Context Registry
  routing/           routing Tier-1 / Tier-2
  correlation/       sự cố theo kill chain
  evaluation/        harness đo lường
  api/               FastAPI: auth, triage, review, incidents, audit, stats, context registry
  sources/           AlertSource: replay và connector Wazuh
policies/            policy theo family
templates/           template cho rule ngoài family
playbooks/           ánh xạ slot sang ý nghĩa tấn công
contracts/           JSON Schema và OpenAPI
config/              suppression, allowlist, ngân sách LLM, coverage
db/migrations/       schema Postgres (append-only, trigger, vai trò)
prompts/             prompt của fact extractor, classifier, policy draft
eval/                golden dataset, judge, ngưỡng
deploy/              compose triển khai, vLLM local
web/                 giao diện Next.js 15
tests/               pytest
docs/                thiết kế và quyết định
```

## Cài đặt và chạy

Yêu cầu: Python 3.11, Docker và Docker Compose (Postgres và hạ tầng phụ), Node 20 trở lên cho `web/`.

```bash
python3.11 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

Điền tối thiểu `JWT_SECRET` (từ 32 byte) và `ALERTSENSE_PSEUDONYM_KEY` (khoá Fernet) trong `.env`. Danh sách đầy đủ biến môi trường nằm trong `.env.example`. Bộ điền slot mặc định là `deterministic` nên pipeline chạy được mà không cần API key; đặt `TRIAGE_EXTRACTOR=llm-checked` cùng `ANTHROPIC_API_KEY` hoặc `OPENAI_API_KEY` để bật LLM.

Dựng hạ tầng và schema:

```bash
make up           # Postgres, OpenSearch, Redis, Qdrant, Langfuse
make migrate      # áp db/migrations/
```

Chạy triage một cụm từ dòng lệnh, khi đã có `clusters/` và `data/normalized/`:

```bash
python -m src.agents.triage run --cluster <cluster_id> --clusters clusters/dev.jsonl --config D
```

Lệnh in từng câu hỏi, bằng chứng, slot, dòng entailment khớp và verdict, đồng thời ghi `run.json`, `ledger.jsonl` và `verdicts.jsonl` vào `runs/<run_id>/`.

Chạy API và giao diện:

```bash
DEMO_PASSWORD='<từ 12 ký tự>' python scripts/seed_demo_users.py
uvicorn src.main:app --reload --port 8000     # Swagger ở http://localhost:8000/docs
cd web && npm ci && npm run dev               # http://localhost:3000
```

Đo bằng số:

```bash
python -m src.evaluation run --config R --split dev
python -m src.evaluation run --config D --split dev
```

Kiểm tra mã nguồn:

```bash
pytest tests/ -v
ruff check src/ tests/
```

Trên Windows, thêm `--basetemp=<thư mục tạm của bạn>` cho pytest nếu gặp `PermissionError` ở thư mục tạm mặc định.

## Những gì không có trong repo

Bản trích này cố ý bỏ các thư mục sau:

- `clusters/`, `labels/`, `runs/`, `result/`, `stats/`: dữ liệu cụm, nhãn gán tay và kết quả chạy. Thư mục `clusters/` và `labels/` được giữ rỗng để đường dẫn trong code vẫn đúng.
- `data/`: dữ liệu AIT-ADS thô và đã chuẩn hoá. Tải `ait_ads.zip` từ [Zenodo 8263181](https://zenodo.org/records/8263181) rồi chạy `python -m src.ingest.load_ait --split dev --no-opensearch`.
- `context/cmdb_*.csv`, `context/ti/`: dữ liệu CMDB và TI giả lập sinh từ dev. Dựng lại bằng `python -m src.context.build_cmdb`.
- `.env` và `data/private/pseudonym_map.enc`: khoá và bảng ánh xạ không bao giờ commit.

Vì vậy một phần test phụ thuộc dữ liệu (ingest, eval, một số test policy) sẽ fail hoặc bị bỏ qua cho đến khi có dữ liệu. Các test của hợp đồng, routing, guard, Context Registry và API không cần dữ liệu ngoài.

## Giới hạn hiện tại

- Phạm vi family hẹp: `web_scan`, `privilege_escalation`, `tls_noise`, `infra_noise` và `suricata_mixed`. Phần còn lại đi qua template ngoài family và gần như luôn ra `NEEDS_EVIDENCE`.
- Số đo chỉ có trên dev và validation; context giả lập (CMDB, TI) dựng từ hai scenario dev nên không đại diện cho môi trường khác.
- Context Registry mới ở chế độ SHADOW, và kho lưu trữ Postgres của nó đang ở giai đoạn thiết kế.
- Chưa có vòng tự động từ feedback sang policy: analyst override được ghi lại, còn việc sửa policy do người duyệt.
- Một số dòng policy mang rủi ro đã được chấp nhận và ghi ngay trong file YAML cùng `docs/coverage_survey.md`.

## Tài liệu

- `docs/architecture.md`: sơ đồ thành phần và luồng dữ liệu một cụm.
- `docs/contracts_decisions.md`: lý do của từng schema trong `contracts/`.
- `docs/label_definitions.md`: định nghĩa nhãn và priority.
- `docs/families.md`, `docs/policy_v2_phase1.md`, `docs/policy_v3_phase2.md`: cách chọn family và tiến hoá policy.
- `docs/routing.md`, `docs/correlation.md`, `docs/api_auth.md`: routing, correlation, phân quyền.
- `docs/context_registry.md` và các file `context_registry_*.md`: Context Registry.
- `docs/investigation_summary.md`: bản tóm tắt điều tra và playbook.
- `docs/eval_protocol.md`: quy ước đo và chống rò rỉ dữ liệu.
- `SECURITY.md`, `docs/security_check.md`, `docs/security_payloads.md`: bảo mật và kiểm tra injection.

Giấy phép: xem [LICENSE](LICENSE).
