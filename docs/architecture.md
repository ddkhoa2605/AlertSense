# Kiến trúc AlertSense: hiện trạng MVP và đích 13/12

Tài liệu gồm hai sơ đồ thành phần (hiện trạng, đích) và một sơ đồ luồng dữ liệu cho một cụm.

- **Hiện trạng** vẽ theo code trên `main` tại 81b6208 (22/11/2026, đã gồm #119 trang Tổng quan, **chưa gồm #118** simulated context + helper trace). Khi tài liệu và code lệch nhau, code trong `src/` là chuẩn. Merge #118 xong thì cập nhật node Langfuse ở sơ đồ 1.
- **Đích** vẽ theo bảng phân việc nhóm `AlertSense_quan_ly_task.xlsx` trên Drive (mục tiêu M1–M8, hạn nộp 13/12). Bản plan chi tiết `docs/superpowers/plans/` nằm trong `.gitignore` nên không có trong repo. Không thêm thành phần nào ngoài bảng phân việc.

Chú thích màu dùng chung cho cả hai sơ đồ:

| Kiểu node | Ý nghĩa |
|---|---|
| Nền xanh, viền xanh | Đã có trong code, đích không đổi |
| Nền xanh, viền cam đậm, nhãn "(mở rộng)" | Đã có, plan nhóm mở rộng thêm |
| Nền cam, viền cam đậm, ghi mã `Mx` | Xây mới theo plan nhóm |
| Xám, viền đứt | Hạ tầng có trong `docker-compose.yml` nhưng code chưa dùng |
| Hình trụ | Kho dữ liệu (file hoặc bảng) |

---

## 1. Sơ đồ thành phần: hiện trạng MVP

```mermaid
flowchart TB
  classDef done fill:#e3f4e1,stroke:#2e7d32,color:#1b3a1c
  classDef infra fill:#f2f2f2,stroke:#9e9e9e,color:#555,stroke-dasharray:4 3

  subgraph SRC["1. Nguồn và ingest (offline)"]
    RAW[("AIT-ADS<br/>*_wazuh.json")]
    ING["src/ingest<br/>normalize + fingerprint"]
    GUARD["PrivacyInjectionGuard<br/>Presidio + cờ injection<br/>token HOST_/USER_/NET_"]
    MAP[("pseudonym_map.enc<br/>Fernet")]
    NORM[("data/normalized/<br/>*.jsonl.gz")]
    OS["OpenSearch<br/>(sink tùy chọn)"]
  end

  subgraph PRE["2. Pre-triage"]
    CL["src/pretriage/cluster.py<br/>khóa rule + host + src_ip<br/>gap 30 phút"]
    CLF[("clusters/{dev,val}.jsonl<br/>suppression: null")]
  end

  subgraph TRI["3. Triage pipeline: run_clusters (src/agents/triage/pipeline.py)"]
    POL[("policies/*.yaml<br/>web_scan, privilege_escalation")]
    SEL["policy.select_family"]
    OOS["OutOfScopeError<br/>(ngoài family: API trả 422)"]
    PLAN["planner.plan<br/>câu hỏi cố định"]
    INV["investigate<br/>ContextToolbox"]
    TOOLS["src/tools<br/>log_search, related_alerts,<br/>asset_lookup"]
    STORE["NormalizedStore"]
    CMDB["CMDB mô phỏng<br/>context/cmdb.py"]
    FACT["facts.fill_slots<br/>deterministic | LLMFactExtractor"]
    LLM["LLM API<br/>Haiku 5.5 / GPT-6 Luna<br/>llm_clients.make_json_llm"]
    ENT["entailment.evaluate<br/>bảng policy, code thuần"]
    VER["verifier.verify<br/>+ apply_verifier"]
    CHK["contracts.validate"]
    RUNS[("runs/&lt;run_id&gt;/<br/>run, ledger, verdicts")]
  end

  subgraph SVC["4. API, routing, correlation"]
    API["FastAPI /api/v1 (TriageService)<br/>auth JWT + RBAC, triage, review,<br/>incidents, audit, stats/overview"]
    ROUTE["routing/engine.py<br/>route(): 7 luật → tier1 / tier2"]
    CORR["correlation/engine.py<br/>sự cố theo kill chain"]
    PG[("Postgres 16<br/>runs, evidence, verdicts,<br/>routing_decisions, feedback,<br/>approvals, audit_log (trigger)")]
  end

  subgraph UI["5. Analyst (HITL)"]
    TUN["Cloudflare tunnel<br/>api.alertsense.id.vn"]
    WEB["Web Next.js (Vercel)<br/>Tổng quan (trang chủ, tự cập nhật 2 s),<br/>queue, cluster, incidents, audit, feedback"]
    ANA(("Analyst<br/>Tier-1 / Tier-2"))
  end

  subgraph EV["Đo lường"]
    HAR["evaluation/harness.py<br/>cấu hình R / C / D"]
    RES[("result/&lt;cfg&gt;-&lt;split&gt;@&lt;sha&gt;/")]
  end

  LF["Langfuse"]
  QD["Qdrant (TI snapshot)"]
  RD["Redis"]

  RAW --> ING --> GUARD --> NORM
  GUARD <--> MAP
  ING -.-> OS
  NORM --> CL --> CLF
  CLF -.->|đọc cụm| SEL
  API -->|"① POST /triage/{id}<br/>run_clusters"| SEL
  POL --> SEL
  SEL -->|thuộc family| PLAN
  SEL -->|ngoài family| OOS
  PLAN --> INV --> TOOLS
  TOOLS --> STORE
  TOOLS --> CMDB
  STORE --> NORM
  INV -->|ledger| FACT
  FACT <-.->|chế độ llm / llm-checked| LLM
  FACT --> ENT --> VER --> CHK --> RUNS
  CHK -->|"② Verdict"| API
  API -->|"③ route(verdict, context)"| ROUTE
  CORR -->|incident_tactics| ROUTE
  API -->|"④ lưu run + verdict + routing"| PG
  API <--> TUN <--> WEB <--> ANA
  ANA -->|"accept / override / escalate"| WEB
  CLF --> HAR
  HAR --> RES

  class ING,GUARD,CL,SEL,OOS,PLAN,INV,TOOLS,STORE,CMDB,FACT,ENT,VER,CHK,ROUTE,CORR,API,WEB,TUN,HAR,LLM done
  class OS,LF,QD,RD infra
```

**Đọc sơ đồ:**
- Ingest chạy offline theo lô. `ReplaySource` (`src/sources/replay.py`) có sẵn nhưng pre-triage đọc thẳng file, không đi qua nó.
- API là nơi điều phối: `TriageService.triage` gọi `run_clusters` (①), nhận verdict (②), rồi tự gọi `route()` (③) và lưu qua `PostgresTriageRepository` (④). Pipeline không đẩy thẳng sang routing. Correlation chạy một lần khi `TriageService` khởi động và cấp `incident_tactics` cho `RoutingContext`.
- Trong lõi triage, verdict do bảng entailment quyết định bằng code thuần. LLM chỉ chọn giá trị slot khi bật extractor `llm` / `llm-checked`; mặc định là `deterministic`, không gọi LLM.
- Quyết định của analyst ghi vào bảng `feedback` qua `POST /clusters/{id}/decision`; `GET /feedback/stats` cho override rate. Chưa có vòng tự động từ feedback sang policy.
- Bảng `approvals` đã có từ `0001_init.sql` (ràng buộc `block_ip` / `lock_account` cần tier2), nhưng chưa có API duyệt.

### Bảng thành phần hiện trạng

| Thành phần | File chính | Vai | Hợp đồng vào → ra |
|---|---|---|---|
| Ingest + Guard | `src/ingest/load_ait.py`, `src/agents/triage/guard/service.py` | B (ingest), D (guard) | Wazuh JSON → `normalized_alert.json` |
| Pre-triage | `src/pretriage/cluster.py` | B | `normalized_alert` → `cluster.json` |
| Policy + Planner | `src/agents/triage/policy.py`, `planner.py`, `policies/*.yaml` | A | `family_policy.schema.json`, `question_template.json` |
| Investigate + Tools | `src/agents/triage/investigate.py`, `src/tools/*` | D (tool), A (gọi tool) | → `tool_result.json` → `evidence.json` (ledger) |
| Fact extractor, Entailment, Verifier | `facts.py`, `llm_facts.py`, `entailment.py`, `verifier.py` | A | ledger → `verdict.json`, `run.json` |
| Routing | `src/routing/engine.py` | C | `verdict` → `routing_decision.json` |
| Correlation | `src/correlation/engine.py` | D | cụm → sự cố (tactic ATT&CK) |
| API + DB | `src/api/*`, `db/migrations/0001…0007` | C | `contracts/openapi.yaml` |
| Web | `web/` (Next.js 15) | C | gọi `/api/v1` |
| Eval | `src/evaluation/harness.py` | B | `clusters/*.jsonl` + nhãn → `result/` |

---

## 2. Sơ đồ thành phần: đích 13/12

Bố cục giữ nguyên như sơ đồ 1 để dễ so; mã trong ngoặc là mục tiêu. Mũi tên nét đứt màu đỏ là chỗ **chưa có người chốt thiết kế**.

```mermaid
flowchart TB
  classDef done fill:#e3f4e1,stroke:#2e7d32,color:#1b3a1c
  classDef ext fill:#e3f4e1,stroke:#e65100,color:#1b3a1c,stroke-width:3px
  classDef new fill:#fff1e0,stroke:#e65100,color:#4a2400,stroke-width:2px

  subgraph SRC["1. Nguồn"]
    RAW[("AIT-ADS replay")]
    WZ["Wazuh connector<br/>AlertSource (M6)"]
    ING["ingest + Guard<br/>Presidio / injection"]
    NORM[("data/normalized")]
    IMP["scripts/import_assets.py<br/>CSV tài sản + allowlist (M6)"]
  end

  subgraph PRE["2. Pre-triage"]
    CL["cluster.py"]
    SUP["Suppression an toàn (M3)<br/>config/suppression.yaml<br/>rào IP / giờ tấn công"]
    AUTO["AUTO_BENIGN_CANDIDATE (M3)"]
  end

  subgraph TRI["3. Lõi triage, bọc LangGraph StateGraph (M2)"]
    SEL["select_family (mở rộng)<br/>13 rule, 2 family (+ mail_auth?) (M2)"]
    POL[("policies/*.yaml v2 (mở rộng)<br/>approved_by bắt buộc (M2b)")]
    DRAFT["policy_draft: LLM soạn nháp<br/>policies/drafts/, không nạp (M2b)"]
    PLAN["planner"]
    BUD["Ngân sách mỗi cụm (M2)<br/>8 câu / 12 tool / 20 s<br/>→ SKIPPED_BUDGET"]
    TOOLS["Tools (mở rộng): + ti_lookup,<br/>alert_history (M2), blast_radius (M6)"]
    FACT["fill_slots"]
    ENT["entailment.evaluate"]
    TPL[("templates/&lt;rule_id&gt;.json<br/>ngoài family (M2)")]
    CLS["Classifier ngoài family (M2)<br/>confidence, không gợi ý đóng"]
    VER["verifier + contracts"]
  end

  subgraph LLMS["LLM"]
    API_LLM["Haiku 5.5 / GPT-6 Luna"]
    LOCAL["vLLM local 7–8B (M7)<br/>provider local, base_url"]
    SKL[("prompts/skills/* (M7b)")]
  end

  subgraph SVC["4. API, routing"]
    API["FastAPI /api/v1 (TriageService)"]
    COST["cost_guard theo ngày (M6)<br/>→ luật cost_cap"]
    ROUTE["routing/engine.py (mở rộng)<br/>+ cost_cap"]
    CORR["correlation"]
    COV["GET /stats/coverage (M2b)"]
    PG[("Postgres (mở rộng)<br/>+ ghi policy_versions")]
  end

  subgraph UI["5. Sản phẩm HITL"]
    WEB["Web (mở rộng): thẻ Độ phủ, blast radius,<br/>SKIPPED_BUDGET, cost_cap (M6)"]
    T2["API + UI duyệt Tier-2<br/>block_ip / lock_account (M6)"]
    SUG["suggest / apply_suggestion<br/>từ feedback (M6)"]
    LEAD["Màn duyệt policy, chỉ Lead (M6)"]
  end

  subgraph OBS["Quan sát, đo lường, CI"]
    LF["Langfuse span<br/>mỗi tool + LLM call (M5)"]
    PAY[("security/payloads (M5)")]
    HAR["harness (mở rộng): đủ metric<br/>+ cấu hình A (M4)"]
    CMP["evaluation compare<br/>CI eval-regression.yml (M4)"]
    TAG["tag eval-final, khóa split test (M8)"]
  end

  RAW --> ING
  WZ --> ING
  ING --> NORM --> CL --> SUP
  SUP -->|khớp 4 điều kiện| AUTO
  SUP -->|còn lại| SEL
  IMP --> TOOLS
  POL --> SEL
  DRAFT -.->|Khoa duyệt| POL
  API -->|"POST /triage/{id}"| SEL
  SEL -->|thuộc family| PLAN --> BUD --> TOOLS --> FACT --> ENT --> VER
  SEL -->|ngoài family| TPL --> CLS --> VER
  FACT <-.-> API_LLM
  CLS <-.-> API_LLM
  FACT <-.-> LOCAL
  SKL -.-> LOCAL
  VER -->|Verdict| API
  API --> ROUTE
  COST --> ROUTE
  CORR --> ROUTE
  AUTO -.->|"chưa chốt: thành gì, luật nào nhận?<br/>(Dương M3 + Quân routing)"| ROUTE
  API --> PG
  API --> COV --> WEB
  API <--> WEB
  WEB --> T2 --> PG
  WEB -->|feedback| SUG --> LEAD -->|policy version mới| POL
  TOOLS -.-> LF
  API_LLM -.-> LF
  PAY -.-> HAR
  HAR --> CMP --> TAG

  class ING,NORM,CL,PLAN,FACT,ENT,VER,CORR,API,API_LLM,RAW done
  class SEL,POL,TOOLS,ROUTE,PG,WEB,HAR ext
  class WZ,IMP,SUP,AUTO,DRAFT,BUD,TPL,CLS,LOCAL,SKL,COST,COV,T2,SUG,LEAD,LF,PAY,CMP,TAG new
  linkStyle 28 stroke:#c62828,stroke-dasharray:5 4
```

Ghi chú:
- **Cụm suppression chưa có đường vào routing.** `RULES` trong `src/routing/engine.py` hiện chỉ nhận `Verdict`, còn cụm `AUTO_BENIGN_CANDIDATE` không có verdict. Cần chốt trước khi làm M3 bước 3.3: (a) tạo sẵn verdict BTP với `rule_applied = "suppression"` rồi cho qua routing, hoặc (b) đi thẳng vào hàng đợi đóng, không qua routing. Người chốt: Dương (M3) cùng Quân (routing, `contracts/routing_decision.json`).
- `mail_auth` có vào hay không do bảng xếp hạng family (M2b bước 2b.1) quyết định ngày 26/11.
- M7 / M7b chỉ làm khi qua G2 và có GPU ≥ 16 GB (quyết định 03/12); không đủ điều kiện thì cột local ghi "hoãn".
- Triển khai đích: `docker compose up` một lệnh (M6 bước 6.10) gộp `deploy/docker-compose.yml` với compose gốc.

---

## 3. Luồng dữ liệu một cụm (đích)

```mermaid
sequenceDiagram
  autonumber
  participant S as Nguồn (Wazuh / replay)
  participant G as Ingest + Guard
  participant P as Pre-triage + Suppression
  participant A as API (TriageService)
  participant T as Lõi triage (LangGraph)
  participant X as Tools + CMDB / TI
  participant L as LLM (API / local)
  participant R as Routing
  participant D as Postgres
  participant W as Web (Analyst)
  participant K as Lead

  S->>G: alert Wazuh thô
  G->>P: NormalizedAlert (đã pseudonym, cờ injection)
  P->>P: gom cụm (rule, host, src_ip)
  alt khớp suppression (đủ 4 điều kiện)
    P-->>R: AUTO_BENIGN_CANDIDATE
    Note over P,R: CHƯA CHỐT: verdict BTP tạo sẵn hay vào thẳng hàng đợi đóng (Dương + Quân)
  else cần điều tra
    A->>T: POST /triage/{id}: Cluster
    T->>T: chọn family hoặc template ngoài family
    loop từng câu hỏi, trong ngân sách 8 câu / 12 tool / 20 s
      T->>X: tool call
      X-->>T: ToolResult → ghi ledger
    end
    T->>L: chọn slot / Classifier (trường untrusted đã bọc)
    L-->>T: JSON theo schema
    T->>T: entailment → Verifier kiểm trích dẫn
    T-->>A: Verdict (hoặc NEEDS_EVIDENCE / SKIPPED_BUDGET)
    A->>R: route(verdict, context)
    R-->>A: RoutingDecision (cost_cap, approval_action, injection, severity...)
  end
  A->>D: run, evidence, verdict, routing_decision (append-only, audit)
  D-->>W: hàng đợi tier1 / tier2
  W->>D: accept / override / escalate → feedback
  Note over W,D: Tier-2 duyệt block_ip / lock_account → approvals + audit_log
  D->>K: suggest() gom feedback thành gợi ý sửa policy
  K->>T: duyệt → policy_versions tăng, policy mới được nạp
```

---

## 4. Chênh lệch MVP → đích

| Thành phần | Hiện trạng (22/11) | Đích | Mục tiêu | Dẫn | Hạn |
|---|---|---|---|---|---|
| Nguồn alert | File AIT-ADS, nạp theo lô | Thêm connector Wazuh qua `AlertSource` | M6 | Hạnh | 05/12 |
| Suppression | `suppression: null` | `config/suppression.yaml`, `AUTO_BENIGN_CANDIDATE`; chốt đường vào routing | M3 | Dương (+ Quân) | 26/11 |
| Độ phủ rule | 2 family, chọn theo `selectors` | 13 rule + quyết định `mail_auth` | M2 | Khoa | 26/11 |
| Ngoài family | `OutOfScopeError`, API 422 | Template + Classifier, không gợi ý đóng | M2 | Khoa | 28/11 |
| Ngân sách điều tra | Không có | 8 câu / 12 tool / 20 s, `SKIPPED_BUDGET` | M2 | Khoa | 28/11 |
| Điều phối lõi | Hàm Python thuần, API gọi `run_clusters` | Bọc LangGraph `StateGraph`, verdict giữ nguyên | M2 | Khoa | 30/11 (lùi được) |
| Tools | 3 tool | + `ti_lookup`, `alert_history`, `blast_radius` | M2, M6 | Dương | 25/11, 01/12 |
| Soạn policy | Viết tay | `policy_draft` + `policies/drafts/` + chặn thiếu `approved_by` | M2b | Khoa | 03/12 |
| Trace | Hạ tầng Langfuse, `trace_id = None`; helper `src/observability/trace.py` nằm ở #118 | Span mỗi tool / LLM call | M5 | Dương | 27/11 |
| Giới hạn chi phí | Chỉ ghi `cost_usd` | `cost_guard` + luật `cost_cap` | M6 | Quân | 30/11 |
| Vòng HITL | Feedback + override rate | `suggest()` → Lead duyệt → `policy_versions` | M6 | Khoa, Quân | 05/12, 09/12 |
| Duyệt hành động | Đã có bảng `approvals` (ràng buộc tier2) và luật routing `approval_action`; thiếu API duyệt + test | API + UI duyệt Tier-2, ghi `audit_log` | M6 (6.3) | Quân | 30/11 |
| Model | Anthropic, OpenAI | + vLLM local + skill | M7 | Khoa | 11/12 (có điều kiện) |
| Đo lường | Harness R / C / D trên dev | + cấu hình A, đủ metric, `compare`, CI regression | M4 | Hạnh | 27/11 |
| Triển khai | VPS compose / Cloudflare tunnel + Vercel | `docker compose up` một lệnh + dữ liệu mẫu | M6 | Hạnh | 11/12 |

---

## 5. Chỗ tài liệu lệch code (phát hiện khi vẽ)

| Chỗ | Tài liệu ghi | Code thực tế |
|---|---|---|
| `README.md`, khóa gom cụm | (rule, agent, src.ip, user), cửa sổ 15 phút | `(rule.id, host, src_ip)`, gap 30 phút (`src/pretriage/cluster.py`). Đã sửa README (22/11) |
| `config/`, `templates/` | Nơi đặt suppression và template | Hiện chỉ có `.gitkeep`; câu hỏi nằm trong `policies/*.yaml` |
| `CLAUDE.md`, mục Agent graph | ReAct loop ở `src/agents/graph.py` | Đó là chatbot của template, không dùng cho triage. Chưa sửa `CLAUDE.md` |
| `ARCHITECTURE.md`, `docs/architecture_diagram.md` | Sơ đồ template (React, GPT-4o, ChromaDB) | Đã thay (22/11) bằng liên kết tới tài liệu này |
