-- C1.1 — Schema Postgres của AlertSense: bảng, khoá, CHECK, index.
-- Thiết kế: docs/superpowers/specs/2026-11-17-c1.1-postgres-schema-design.md
--
-- Quy ước:
--   * SQL Postgres thuần, không extension, không CREATE TYPE (enum kiểm bằng CHECK).
--   * Tên cột theo contracts/*.json; payload jsonb giữ nguyên bản ghi hợp đồng.
--   * Alert gốc ở OpenSearch; ở đây chỉ lưu doc_id để tra lại.
--   * Đã chạy rồi thì KHÔNG sửa file này; đổi schema bằng file 000N_*.sql mới.

-- =====================================================================
-- users — 3 vai trò RBAC (đặc tả mục 4). Đăng nhập do FastAPI cấp JWT (C1.2).
-- =====================================================================
CREATE TABLE users (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email         text NOT NULL,
    display_name  text NOT NULL,
    role          text NOT NULL CONSTRAINT ck_users_role CHECK (role IN ('tier1', 'tier2', 'admin')),
    password_hash text NOT NULL,
    active        boolean NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ux_users_email ON users (lower(email));

-- =====================================================================
-- Nhóm 1 — Kết quả agent. Thứ tự nạp: runs → clusters → evidence → verdicts.
-- =====================================================================

-- runs — contracts/run.json
CREATE TABLE runs (
    run_id                 text PRIMARY KEY
                           CONSTRAINT ck_runs_run_id CHECK (run_id ~ '^run-[A-Za-z0-9_-]{4,64}$'),
    config                 text NOT NULL CONSTRAINT ck_runs_config CHECK (config IN ('A', 'R', 'C', 'D')),
    split                  text NOT NULL CONSTRAINT ck_runs_split CHECK (split IN ('dev', 'val', 'test')),
    git_sha                text NOT NULL CONSTRAINT ck_runs_git_sha CHECK (git_sha ~ '^[0-9a-f]{7,40}$'),
    git_tag                text,
    cluster_config_version text NOT NULL,
    context_tag            text NOT NULL,
    model                  text,                       -- null với cấu hình R
    temperature            numeric CONSTRAINT ck_runs_temperature CHECK (temperature = 0),
    repeat_index           integer CONSTRAINT ck_runs_repeat_index CHECK (repeat_index >= 1),
    started_at             timestamptz NOT NULL,
    finished_at            timestamptz,
    payload                jsonb NOT NULL,             -- policy_versions, template_versions, prompt_hashes…
    CONSTRAINT ck_runs_finished_after_start CHECK (finished_at IS NULL OR finished_at >= started_at)
);

-- clusters — contracts/cluster.json + trạng thái hàng đợi.
-- PK cluster_id ⇒ mỗi DB chỉ một cấu hình cụm (cluster_id tất định theo cấu hình).
CREATE TABLE clusters (
    cluster_id             text PRIMARY KEY
                           CONSTRAINT ck_clusters_cluster_id CHECK (cluster_id ~ '^cl-[a-z]+-[0-9]+$'),
    cluster_config_version text NOT NULL,
    scenario               text NOT NULL CONSTRAINT ck_clusters_scenario CHECK (scenario ~ '^[a-z]+$'),
    split                  text NOT NULL CONSTRAINT ck_clusters_split CHECK (split IN ('dev', 'val', 'test')),
    rule_id                text NOT NULL,              -- key.rule_id
    host                   text NOT NULL,              -- key.host
    src_ip                 text,                       -- key.src_ip; null khi alert không có IP nguồn
    first_ts               timestamptz NOT NULL,
    last_ts                timestamptz NOT NULL,
    alert_count            integer NOT NULL CONSTRAINT ck_clusters_alert_count CHECK (alert_count >= 1),
    doc_ids                text[] NOT NULL CONSTRAINT ck_clusters_doc_ids CHECK (cardinality(doc_ids) >= 1),
    representative_doc_id  text NOT NULL,
    suricata_signatures    text[] NOT NULL DEFAULT '{}',
    suppression            text CONSTRAINT ck_clusters_suppression CHECK (suppression IN ('AUTO_BENIGN_CANDIDATE')),
    reopen                 boolean NOT NULL DEFAULT false,
    payload                jsonb NOT NULL,
    queue_status           text NOT NULL DEFAULT 'new'
                           CONSTRAINT ck_clusters_queue_status
                           CHECK (queue_status IN ('new', 'in_review', 'escalated', 'closed')),
    assigned_to            uuid REFERENCES users (id),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ck_clusters_ts_order CHECK (last_ts >= first_ts)
);
CREATE INDEX ix_clusters_split_queue ON clusters (split, queue_status);
CREATE INDEX ix_clusters_rule_id ON clusters (rule_id);
CREATE INDEX ix_clusters_host ON clusters (host);

-- evidence — contracts/evidence.json (ledger). CHỈ GHI THÊM (trigger ở 0002).
-- Mọi trường hợp đồng đều có cột riêng (source tách 3 cột) nên không cần payload.
CREATE TABLE evidence (
    run_id                     text NOT NULL REFERENCES runs (run_id),
    evidence_id                text NOT NULL
                               CONSTRAINT ck_evidence_evidence_id CHECK (evidence_id ~ '^ev-[A-Za-z0-9_-]{1,64}$'),
    cluster_id                 text NOT NULL REFERENCES clusters (cluster_id),
    question_id                text NOT NULL,
    tool                       text NOT NULL,
    query_template             text NOT NULL,
    params                     jsonb NOT NULL CONSTRAINT ck_evidence_params CHECK (jsonb_typeof(params) = 'object'),
    status                     text NOT NULL
                               CONSTRAINT ck_evidence_status CHECK (status IN ('FOUND', 'NONE', 'ERROR', 'TIMEOUT')),
    source_index               text,
    source_doc_id              text,
    source_field               text,
    value                      jsonb CONSTRAINT ck_evidence_value_scalar
                               CHECK (value IS NULL OR jsonb_typeof(value) IN ('string', 'number', 'boolean', 'null')),
    host_alert_count_in_window integer CONSTRAINT ck_evidence_host_count CHECK (host_alert_count_in_window >= 0),
    untrusted                  boolean NOT NULL,
    query_hash                 text NOT NULL CONSTRAINT ck_evidence_query_hash CHECK (length(query_hash) >= 8),
    retrieved_at               timestamptz NOT NULL,
    PRIMARY KEY (run_id, evidence_id),                       -- evidence_id chỉ duy nhất trong một run
    CONSTRAINT ux_evidence_run_cluster_id UNIQUE (run_id, cluster_id, evidence_id),
    -- allOf của evidence.json: FOUND ⇒ có source và value; khác FOUND ⇒ không có, và không untrusted
    CONSTRAINT ck_evidence_found_shape CHECK (
        CASE WHEN status = 'FOUND' THEN
            source_index IS NOT NULL AND source_doc_id IS NOT NULL AND source_field IS NOT NULL
            AND value IS NOT NULL AND value <> 'null'::jsonb
        ELSE
            source_index IS NULL AND source_doc_id IS NULL AND source_field IS NULL
            AND value IS NULL AND untrusted = false
        END
    )
);
CREATE INDEX ix_evidence_cluster ON evidence (cluster_id);

-- verdicts — contracts/verdict.json. CHỈ GHI THÊM.
-- Người ghi chỉ insert payload; mọi cột khác tách từ payload (generated) nên
-- cột lọc / CHECK luôn trùng với dữ liệu UI đọc.
CREATE TABLE verdicts (
    id                       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    payload                  jsonb NOT NULL CONSTRAINT ck_verdicts_payload CHECK (jsonb_typeof(payload) = 'object'),
    run_id                   text GENERATED ALWAYS AS (payload ->> 'run_id') STORED NOT NULL
                             REFERENCES runs (run_id),
    cluster_id               text GENERATED ALWAYS AS (payload ->> 'cluster_id') STORED NOT NULL
                             REFERENCES clusters (cluster_id),
    path                     text GENERATED ALWAYS AS (payload ->> 'path') STORED NOT NULL,
    label                    text GENERATED ALWAYS AS (payload ->> 'label') STORED NOT NULL,
    priority                 text GENERATED ALWAYS AS (payload ->> 'priority') STORED,
    confidence               numeric GENERATED ALWAYS AS ((payload ->> 'confidence')::numeric) STORED,
    family                   text GENERATED ALWAYS AS (payload ->> 'family') STORED,
    policy_version           integer GENERATED ALWAYS AS ((payload ->> 'policy_version')::integer) STORED,
    matched_row              integer GENERATED ALWAYS AS ((payload ->> 'matched_row')::integer) STORED,
    close_suggestion_allowed boolean GENERATED ALWAYS AS ((payload ->> 'close_suggestion_allowed')::boolean)
                             STORED NOT NULL,
    action_type              text GENERATED ALWAYS AS (payload -> 'recommended_action' ->> 'type') STORED NOT NULL,
    requires_approval        text GENERATED ALWAYS AS (payload -> 'recommended_action' ->> 'requires_approval')
                             STORED NOT NULL,
    downgraded_from          text GENERATED ALWAYS AS (payload ->> 'downgraded_from') STORED,
    verifier                 text GENERATED ALWAYS AS (payload ->> 'verifier') STORED NOT NULL,
    model                    text GENERATED ALWAYS AS (payload ->> 'model') STORED,
    cost_usd                 numeric GENERATED ALWAYS AS ((payload ->> 'cost_usd')::numeric) STORED NOT NULL,
    latency_ms               integer GENERATED ALWAYS AS ((payload ->> 'latency_ms')::integer) STORED NOT NULL,
    trace_id                 text GENERATED ALWAYS AS (payload ->> 'trace_id') STORED,
    created_at               timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT ux_verdicts_run_cluster UNIQUE (run_id, cluster_id),  -- một verdict cho mỗi (run, cụm)
    CONSTRAINT ux_verdicts_id_cluster UNIQUE (id, cluster_id),       -- đích FK kép của approvals

    -- giá trị liệt kê
    CONSTRAINT ck_verdicts_path CHECK (path IN ('family', 'out_of_family')),
    CONSTRAINT ck_verdicts_label CHECK (label IN ('TP', 'FP', 'BTP', 'NEEDS_EVIDENCE')),
    CONSTRAINT ck_verdicts_priority CHECK (priority IN ('CRITICAL', 'HIGH', 'LOW')),
    CONSTRAINT ck_verdicts_verifier CHECK (verifier IN ('pass', 'fail', 'skipped')),
    CONSTRAINT ck_verdicts_downgraded_from CHECK (downgraded_from IN ('TP', 'FP', 'BTP')),
    CONSTRAINT ck_verdicts_action_type
        CHECK (action_type IN ('close', 'escalate', 'block_ip', 'lock_account', 'none')),
    CONSTRAINT ck_verdicts_requires_approval CHECK (requires_approval IN ('tier1', 'tier2')),

    -- plan 3.5: path quyết định trường nào bắt buộc / phải null
    CONSTRAINT ck_verdicts_family_path CHECK (
        path <> 'family'
        OR (confidence IS NULL AND family IS NOT NULL AND policy_version IS NOT NULL AND matched_row IS NOT NULL)
    ),
    CONSTRAINT ck_verdicts_out_of_family_path CHECK (
        path <> 'out_of_family'
        OR (confidence IS NOT NULL AND family IS NULL AND policy_version IS NULL AND matched_row IS NULL
            AND NOT close_suggestion_allowed)
    ),

    -- A1.2 mục 2: priority theo nhãn
    CONSTRAINT ck_verdicts_tp_has_priority CHECK (label <> 'TP' OR priority IS NOT NULL),
    CONSTRAINT ck_verdicts_benign_no_priority CHECK (label NOT IN ('FP', 'BTP') OR priority IS NULL),

    -- R11: chỉ NEEDS_EVIDENCE mới có downgraded_from
    CONSTRAINT ck_verdicts_downgrade_label CHECK (downgraded_from IS NULL OR label = 'NEEDS_EVIDENCE'),

    -- R12: gợi ý đóng
    CONSTRAINT ck_verdicts_no_close_tp_needs_evidence
        CHECK (label NOT IN ('TP', 'NEEDS_EVIDENCE') OR NOT close_suggestion_allowed),
    CONSTRAINT ck_verdicts_close_iff_action CHECK (close_suggestion_allowed = (action_type = 'close')),
    CONSTRAINT ck_verdicts_close_conditions CHECK (
        NOT close_suggestion_allowed OR (path = 'family' AND label IN ('FP', 'BTP') AND verifier = 'pass')
    ),
    CONSTRAINT ck_verdicts_destructive_needs_tier2
        CHECK (action_type NOT IN ('block_ip', 'lock_account') OR requires_approval = 'tier2'),

    -- miền giá trị số
    CONSTRAINT ck_verdicts_confidence_range CHECK (confidence BETWEEN 0 AND 1),
    CONSTRAINT ck_verdicts_cost CHECK (cost_usd >= 0),
    CONSTRAINT ck_verdicts_latency CHECK (latency_ms >= 0),
    CONSTRAINT ck_verdicts_policy_version CHECK (policy_version >= 1),
    CONSTRAINT ck_verdicts_matched_row CHECK (matched_row >= 1)
);
CREATE INDEX ix_verdicts_label ON verdicts (label);
CREATE INDEX ix_verdicts_family ON verdicts (family, policy_version);
CREATE INDEX ix_verdicts_cluster ON verdicts (cluster_id);

-- verdict_evidence — bảng phụ do trigger ghi (0002) từ evidence_refs ∪ fact_slots.*.evidence
-- ∪ answers[*].evidence. FK bảo đảm verdict chỉ trích evidence cùng run VÀ cùng cụm.
CREATE TABLE verdict_evidence (
    verdict_id  bigint NOT NULL REFERENCES verdicts (id),
    run_id      text NOT NULL,
    cluster_id  text NOT NULL,
    evidence_id text NOT NULL,
    PRIMARY KEY (verdict_id, evidence_id),
    CONSTRAINT fk_verdict_evidence_ledger FOREIGN KEY (run_id, cluster_id, evidence_id)
        REFERENCES evidence (run_id, cluster_id, evidence_id)
);
CREATE INDEX ix_verdict_evidence_ledger ON verdict_evidence (run_id, cluster_id, evidence_id);

-- =====================================================================
-- Nhóm 2 — Thao tác của người (C2.x)
-- =====================================================================

-- routing_decisions — D9: routing engine (C1.4) ghi {run_id, cluster_id, route, rule_applied}.
-- Hợp đồng contracts/routing_decision.json (hạn 20/11) đổi gì thì sửa bằng migration mới.
CREATE TABLE routing_decisions (
    run_id       text NOT NULL,
    cluster_id   text NOT NULL,
    route        text NOT NULL CONSTRAINT ck_routing_decisions_route CHECK (route IN ('tier1', 'tier2')),
    rule_applied text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, cluster_id),
    CONSTRAINT fk_routing_decisions_verdict FOREIGN KEY (run_id, cluster_id)
        REFERENCES verdicts (run_id, cluster_id)
);

-- feedback — C2.2. cluster_id, rule_id, family, policy_version, matched_row do trigger (0002)
-- chép từ verdict + cluster, ghi đè giá trị người gửi, để thống kê tỉ lệ sửa nhãn không sai.
CREATE TABLE feedback (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    verdict_id     bigint NOT NULL REFERENCES verdicts (id),
    user_id        uuid NOT NULL REFERENCES users (id),
    action         text NOT NULL CONSTRAINT ck_feedback_action CHECK (action IN ('accept', 'override', 'escalate')),
    human_label    text CONSTRAINT ck_feedback_human_label CHECK (human_label IN ('TP', 'FP', 'BTP')),
    human_priority text CONSTRAINT ck_feedback_human_priority CHECK (human_priority IN ('CRITICAL', 'HIGH', 'LOW')),
    reason         text,
    cluster_id     text NOT NULL REFERENCES clusters (cluster_id),
    rule_id        text NOT NULL,
    family         text,
    policy_version integer,
    matched_row    integer,
    created_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ck_feedback_override_label CHECK (action <> 'override' OR human_label IS NOT NULL),
    CONSTRAINT ck_feedback_tp_priority CHECK (human_label IS DISTINCT FROM 'TP' OR human_priority IS NOT NULL),
    CONSTRAINT ck_feedback_benign_no_priority CHECK (human_label NOT IN ('FP', 'BTP') OR human_priority IS NULL)
);
CREATE INDEX ix_feedback_family ON feedback (family, policy_version);
CREATE INDEX ix_feedback_rule ON feedback (rule_id);
CREATE INDEX ix_feedback_verdict ON feedback (verdict_id);

-- approvals — hành động cần người duyệt. Kiểm "người duyệt đủ tier" làm ở API (C2.1).
CREATE TABLE approvals (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    verdict_id    bigint,                              -- null khi người tự yêu cầu
    cluster_id    text NOT NULL REFERENCES clusters (cluster_id),
    action_type   text NOT NULL CONSTRAINT ck_approvals_action_type
                  CHECK (action_type IN ('close', 'block_ip', 'lock_account', 'escalate')),
    target        text,                                -- token IP / tài khoản, không bao giờ là giá trị gốc
    required_tier text NOT NULL CONSTRAINT ck_approvals_required_tier CHECK (required_tier IN ('tier1', 'tier2')),
    status        text NOT NULL DEFAULT 'pending'
                  CONSTRAINT ck_approvals_status CHECK (status IN ('pending', 'approved', 'rejected')),
    requested_by  uuid REFERENCES users (id),          -- null khi agent đề xuất
    decided_by    uuid REFERENCES users (id),
    decided_at    timestamptz,
    reason        text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    -- verdict_id và cluster_id không được trỏ về hai verdict khác nhau (chỉ kiểm khi verdict_id khác null)
    CONSTRAINT fk_approvals_verdict_cluster FOREIGN KEY (verdict_id, cluster_id)
        REFERENCES verdicts (id, cluster_id),
    CONSTRAINT ck_approvals_destructive_tier2
        CHECK (action_type NOT IN ('block_ip', 'lock_account') OR required_tier = 'tier2'),
    CONSTRAINT ck_approvals_decided
        CHECK (status = 'pending' OR (decided_by IS NOT NULL AND decided_at IS NOT NULL))
);
CREATE INDEX ix_approvals_status ON approvals (status, required_tier);

-- =====================================================================
-- Nhóm 3 — Policy và cấu hình
-- =====================================================================

-- policy_versions — C3.2: feedback → gợi ý sửa policy → Lead duyệt → tăng phiên bản.
CREATE TABLE policy_versions (
    family       text NOT NULL,
    version      integer NOT NULL CONSTRAINT ck_policy_versions_version CHECK (version >= 1),
    content_yaml text NOT NULL,
    sha256       text NOT NULL CONSTRAINT ck_policy_versions_sha256 CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    status       text NOT NULL DEFAULT 'draft'
                 CONSTRAINT ck_policy_versions_status CHECK (status IN ('draft', 'approved', 'retired')),
    source       text NOT NULL CONSTRAINT ck_policy_versions_source CHECK (source IN ('manual', 'suggested')),
    created_by   uuid REFERENCES users (id),
    approved_by  uuid REFERENCES users (id),
    approved_at  timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (family, version),
    CONSTRAINT ck_policy_versions_sha256_matches
        CHECK (sha256 = encode(sha256(convert_to(content_yaml, 'UTF8')), 'hex')),
    CONSTRAINT ck_policy_versions_approved
        CHECK (status <> 'approved' OR (approved_by IS NOT NULL AND approved_at IS NOT NULL))
);
-- mỗi family tối đa một bản đang hiệu lực
CREATE UNIQUE INDEX ux_policy_versions_one_approved ON policy_versions (family) WHERE status = 'approved';

-- suppression_rules — D1.8 (Dương duyệt). Đồng bộ với config/suppression.yaml.
CREATE TABLE suppression_rules (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule_id            text NOT NULL,
    suricata_signature text,                           -- null nếu không phải rule 86601
    reason             text NOT NULL,
    conditions         jsonb NOT NULL DEFAULT '{}'
                       CONSTRAINT ck_suppression_rules_conditions CHECK (jsonb_typeof(conditions) = 'object'),
    version            integer NOT NULL DEFAULT 1 CONSTRAINT ck_suppression_rules_version CHECK (version >= 1),
    active             boolean NOT NULL DEFAULT true,
    approved_by        uuid REFERENCES users (id),
    approved_at        timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ux_suppression_rules_active
    ON suppression_rules (rule_id, coalesce(suricata_signature, '')) WHERE active;

-- incidents + incident_clusters — khung cho Correlation (D2.1, Dương chỉnh sau).
CREATE TABLE incidents (
    incident_id text PRIMARY KEY,
    first_ts    timestamptz NOT NULL,
    last_ts     timestamptz NOT NULL,
    hosts       text[] NOT NULL DEFAULT '{}',
    tactics     text[] NOT NULL DEFAULT '{}',              -- sắp theo kill-chain
    severity    text,
    status      text NOT NULL DEFAULT 'open'
                CONSTRAINT ck_incidents_status CHECK (status IN ('open', 'investigating', 'closed')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ck_incidents_ts_order CHECK (last_ts >= first_ts)
);

CREATE TABLE incident_clusters (
    incident_id text NOT NULL REFERENCES incidents (incident_id) ON DELETE CASCADE,
    cluster_id  text NOT NULL REFERENCES clusters (cluster_id),
    position    integer NOT NULL CONSTRAINT ck_incident_clusters_position CHECK (position >= 1),
    PRIMARY KEY (incident_id, cluster_id)
);
CREATE INDEX ix_incident_clusters_cluster ON incident_clusters (cluster_id);

-- =====================================================================
-- Nhóm 4 — Bảo mật và kiểm toán
-- =====================================================================

-- pseudonym_map — token → giá trị gốc ĐÃ MÃ HOÁ ở phía ứng dụng (Fernet). Postgres không thấy
-- giá trị gốc. lookup_hash = HMAC-SHA256(key riêng, kind:value.casefold()) để tra "đã có token chưa"
-- (Fernet ngẫu nhiên hoá nên không tra được theo bản mã). Chỉ tier2 giải mã — kiểm ở API.
CREATE TABLE pseudonym_map (
    token              text PRIMARY KEY CONSTRAINT ck_pseudonym_map_token CHECK (length(token) > 0),
    kind               text NOT NULL
                       CONSTRAINT ck_pseudonym_map_kind CHECK (kind IN ('IP', 'HOST', 'USER', 'EMAIL', 'PHONE')),
    lookup_hash        bytea NOT NULL CONSTRAINT ux_pseudonym_map_lookup_hash UNIQUE,
    original_encrypted bytea NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now()
);

-- audit_log — CHỈ GHI THÊM. Do trigger (0002) ghi; người thực hiện lấy từ SET LOCAL app.actor_*.
CREATE TABLE audit_log (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ts          timestamptz NOT NULL DEFAULT now(),
    actor_id    uuid,                                  -- không FK: log còn khi user bị xoá
    actor_role  text CONSTRAINT ck_audit_log_actor_role CHECK (actor_role IN ('tier1', 'tier2', 'admin', 'system')),
    action      text NOT NULL CONSTRAINT ck_audit_log_action CHECK (action IN ('INSERT', 'UPDATE', 'DELETE')),
    entity_type text NOT NULL,
    entity_id   text NOT NULL,
    before      jsonb,
    after       jsonb,
    request_id  text
);
CREATE INDEX ix_audit_log_entity ON audit_log (entity_type, entity_id);
CREATE INDEX ix_audit_log_ts ON audit_log (ts);
