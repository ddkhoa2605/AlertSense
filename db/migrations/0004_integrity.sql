-- C1.1 — 0004: toàn vẹn giữa các bản ghi và chặn sửa nguồn gốc eval.
-- Theo review PR #82 (Khoa) mục 1, 3, 5, 6, 7, 10 và docs/contracts_decisions.md R16, R17:
--   1. Run và cụm phải cùng split, cùng cluster_config_version (R17.1).
--   2. Verdict family dùng đúng run.policy_versions[family] (R17.2).
--   3. Câu hỏi của evidence / answers thuộc template hoặc policy có trong run (R17.5).
--   4. runs chỉ được ghi finished_at một lần; clusters chỉ được đổi cột hàng đợi.
--   5. Cột của runs / clusters phải khớp payload.
--   6. Số trong payload verdict ép an toàn: 8400.0 nhận là 8400; 8400.5 hay "abc" bị CHECK từ chối
--      thay vì lỗi ép kiểu (API ra 500) (R17.7).
--   7. Payload verdict / run không có khoá lạ (ví dụ route, D9); schema_version major 1 (R16).
--   8. Slot / câu trả lời đã có kết luận phải có bằng chứng (R12).
--   9. Approval close cho verdict chỉ được tạo khi verdict cho phép gợi ý đóng.
-- Chưa kiểm ở DB: matched_row <= số dòng entailment (cần đọc YAML policy) — app kiểm bằng
-- src/agents/triage/contracts.py:check_run_consistency.

-- =====================================================================
-- 0. Hàm tiện ích (IMMUTABLE để dùng trong CHECK / generated column)
-- =====================================================================

-- Số trong JSON -> numeric, không bao giờ ném lỗi ép kiểu. Nhận cả chuỗi có dạng số ("8400") để cột
-- generated có giá trị; ck_verdicts_payload_types (0003) vẫn từ chối chuỗi. Không phải số -> NULL.
CREATE FUNCTION jsonb_to_numeric(j jsonb) RETURNS numeric
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE
        WHEN jsonb_typeof(j) = 'number'
             OR (jsonb_typeof(j) = 'string' AND (j #>> '{}') ~ '^\s*-?[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]{1,3})?\s*$')
        THEN (j #>> '{}')::numeric
    END
$$;

-- Số nguyên: nhận 8400 và 8400.0; NULL nếu không phải số, có phần lẻ, hoặc tràn int4.
CREATE FUNCTION jsonb_to_int(j jsonb) RETURNS integer
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE
        WHEN jsonb_to_numeric(j) = trunc(jsonb_to_numeric(j))
             AND jsonb_to_numeric(j) BETWEEN -2147483648 AND 2147483647
        THEN jsonb_to_numeric(j)::integer
    END
$$;

-- Mọi khoá của object nằm trong danh sách cho phép (additionalProperties: false).
CREATE FUNCTION jsonb_keys_within(j jsonb, allowed text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN jsonb_typeof(j) = 'object'
                THEN coalesce((SELECT bool_and(k = ANY (allowed)) FROM jsonb_object_keys(j) AS k), true)
                ELSE false END
$$;

-- Map {tên: số nguyên >= 1}, ví dụ policy_versions / template_versions của run.
CREATE FUNCTION jsonb_version_map(j jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN jsonb_typeof(j) = 'object'
                THEN coalesce((SELECT bool_and(jsonb_to_int(v) >= 1) FROM jsonb_each(j) AS e(k, v)), true)
                ELSE false END
$$;

-- Chuỗi ISO 8601 -> timestamptz; NULL nếu không đọc được (không ném lỗi trong CHECK).
CREATE FUNCTION jsonb_to_ts(j jsonb) RETURNS timestamptz
LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    IF jsonb_typeof(j) IS DISTINCT FROM 'string' THEN
        RETURN NULL;
    END IF;
    RETURN (j #>> '{}')::timestamptz;
EXCEPTION WHEN others THEN
    RETURN NULL;
END
$$;

CREATE FUNCTION schema_version_major1(j jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT jsonb_typeof(j) = 'string' AND (j #>> '{}') ~ '^1(\.[0-9]+\.[0-9]+)?$'
$$;

-- R12: slot khác UNRESOLVED và câu trả lời khác UNKNOWN phải trích ít nhất một evidence.
-- Chỉ xét slot / câu trả lời có evidence là mảng; sai hình dạng do derive_verdict_evidence (0003) báo.
CREATE FUNCTION verdict_resolved_items_cited(p jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT NOT EXISTS (
        SELECT 1
        FROM jsonb_each(CASE WHEN jsonb_typeof(p -> 'fact_slots') = 'object' THEN p -> 'fact_slots'
                             ELSE '{}'::jsonb END) AS slot
        WHERE jsonb_typeof(slot.value) = 'object'
          AND (slot.value ->> 'value') IS DISTINCT FROM 'UNRESOLVED'
          AND jsonb_typeof(slot.value -> 'evidence') = 'array'
          AND jsonb_array_length(slot.value -> 'evidence') = 0
    ) AND NOT EXISTS (
        SELECT 1
        FROM jsonb_array_elements(jsonb_array_or_empty(p -> 'answers')) AS answer
        WHERE jsonb_typeof(answer) = 'object'
          AND (answer ->> 'answer') IS DISTINCT FROM 'UNKNOWN'
          AND jsonb_typeof(answer -> 'evidence') = 'array'
          AND jsonb_array_length(answer -> 'evidence') = 0
    )
$$;

-- =====================================================================
-- 1. verdicts: cột số tách từ payload bằng hàm ép an toàn (thay ::numeric / ::integer của 0001)
--    PG 16 chưa có ALTER COLUMN SET EXPRESSION nên DROP rồi ADD lại, kèm các ràng buộc phụ thuộc.
-- =====================================================================
DROP INDEX ix_verdicts_family;
ALTER TABLE verdicts
    DROP COLUMN confidence CASCADE,
    DROP COLUMN policy_version CASCADE,
    DROP COLUMN matched_row CASCADE,
    DROP COLUMN cost_usd CASCADE,
    DROP COLUMN latency_ms CASCADE;

ALTER TABLE verdicts
    ADD COLUMN confidence     numeric GENERATED ALWAYS AS (jsonb_to_numeric(payload -> 'confidence')) STORED,
    ADD COLUMN policy_version integer GENERATED ALWAYS AS (jsonb_to_int(payload -> 'policy_version')) STORED,
    ADD COLUMN matched_row    integer GENERATED ALWAYS AS (jsonb_to_int(payload -> 'matched_row')) STORED,
    ADD COLUMN cost_usd       numeric GENERATED ALWAYS AS (jsonb_to_numeric(payload -> 'cost_usd')) STORED,
    ADD COLUMN latency_ms     integer GENERATED ALWAYS AS (jsonb_to_int(payload -> 'latency_ms')) STORED;

CREATE INDEX ix_verdicts_family ON verdicts (family, policy_version);

ALTER TABLE verdicts
    -- các ràng buộc của 0001 bị CASCADE xoá cùng cột, khai báo lại y nguyên tên
    ADD CONSTRAINT ck_verdicts_family_path CHECK (
        path <> 'family'
        OR (confidence IS NULL AND family IS NOT NULL AND policy_version IS NOT NULL AND matched_row IS NOT NULL)
    ),
    ADD CONSTRAINT ck_verdicts_out_of_family_path CHECK (
        path <> 'out_of_family'
        OR (confidence IS NOT NULL AND family IS NULL AND policy_version IS NULL AND matched_row IS NULL
            AND NOT close_suggestion_allowed)
    ),
    ADD CONSTRAINT ck_verdicts_confidence_range CHECK (confidence BETWEEN 0 AND 1),
    ADD CONSTRAINT ck_verdicts_cost CHECK (cost_usd >= 0),
    ADD CONSTRAINT ck_verdicts_latency CHECK (latency_ms >= 0),
    ADD CONSTRAINT ck_verdicts_policy_version CHECK (policy_version >= 1),
    ADD CONSTRAINT ck_verdicts_matched_row CHECK (matched_row >= 1),
    ALTER COLUMN cost_usd SET NOT NULL,
    -- latency_ms để ck_verdicts_integer_fields bắt (báo đúng tên ràng buộc thay vì NOT NULL)

    -- R17.7: trường integer là số thì phải nguyên (8400.0 được, 8400.5 thì không).
    -- Sai kiểu (chuỗi, thiếu khoá) để ck_verdicts_payload_types / _required_keys của 0003 báo.
    ADD CONSTRAINT ck_verdicts_integer_fields CHECK (
        (jsonb_type_or_missing(payload -> 'policy_version') <> 'number' OR policy_version IS NOT NULL)
        AND (jsonb_type_or_missing(payload -> 'matched_row') <> 'number' OR matched_row IS NOT NULL)
        AND (jsonb_type_or_missing(payload -> 'latency_ms') <> 'number' OR latency_ms IS NOT NULL)
    ),
    -- R16 + additionalProperties: false (khoá route của D9 không còn hợp lệ)
    ADD CONSTRAINT ck_verdicts_schema_version CHECK (schema_version_major1(payload -> 'schema_version')),
    ADD CONSTRAINT ck_verdicts_payload_keys CHECK (
        jsonb_keys_within(payload, ARRAY[
            'schema_version', 'run_id', 'cluster_id', 'path', 'label', 'priority', 'confidence',
            'family', 'policy_version', 'matched_row', 'fact_slots', 'answers', 'reasoning',
            'evidence_refs', 'unanswered_required', 'recommended_action', 'close_suggestion_allowed',
            'downgraded_from', 'verifier', 'model', 'cost_usd', 'latency_ms', 'trace_id'
        ])
    ),
    -- R12: đã kết luận thì phải có bằng chứng
    ADD CONSTRAINT ck_verdicts_resolved_cited CHECK (verdict_resolved_items_cited(payload));

-- =====================================================================
-- 2. runs: cột khớp payload, payload đúng hình dạng; chỉ ghi finished_at một lần
-- =====================================================================
ALTER TABLE runs
    ADD CONSTRAINT ck_runs_schema_version CHECK (schema_version_major1(payload -> 'schema_version')),
    ADD CONSTRAINT ck_runs_payload_keys CHECK (
        jsonb_keys_within(payload, ARRAY[
            'schema_version', 'run_id', 'config', 'split', 'git_sha', 'git_tag', 'cluster_config_version',
            'context_tag', 'policy_versions', 'template_versions', 'prompt_hashes', 'model', 'temperature',
            'repeat_index', 'started_at', 'finished_at'
        ])
    ),
    ADD CONSTRAINT ck_runs_payload_maps CHECK (
        jsonb_version_map(payload -> 'policy_versions')
        AND jsonb_version_map(payload -> 'template_versions')
        AND jsonb_typeof(payload -> 'prompt_hashes') = 'object'
    ),
    ADD CONSTRAINT ck_runs_payload_matches CHECK (
        payload ->> 'run_id' IS NOT DISTINCT FROM run_id
        AND payload ->> 'config' IS NOT DISTINCT FROM config
        AND payload ->> 'split' IS NOT DISTINCT FROM split
        AND payload ->> 'git_sha' IS NOT DISTINCT FROM git_sha
        AND payload ->> 'git_tag' IS NOT DISTINCT FROM git_tag
        AND payload ->> 'cluster_config_version' IS NOT DISTINCT FROM cluster_config_version
        AND payload ->> 'context_tag' IS NOT DISTINCT FROM context_tag
        AND payload ->> 'model' IS NOT DISTINCT FROM model
        AND jsonb_to_numeric(payload -> 'temperature') IS NOT DISTINCT FROM temperature
        AND jsonb_to_int(payload -> 'repeat_index') IS NOT DISTINCT FROM repeat_index
        AND jsonb_to_ts(payload -> 'started_at') IS NOT DISTINCT FROM started_at
        AND jsonb_to_ts(payload -> 'finished_at') IS NOT DISTINCT FROM finished_at
    );

CREATE FUNCTION runs_only_finish() RETURNS trigger
LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Bảng runs chỉ ghi thêm: không được DELETE run %', OLD.run_id
            USING HINT = 'Run là nguồn gốc của kết quả eval; tạo run mới thay vì sửa.';
    END IF;
    IF OLD.finished_at IS NOT NULL
       OR (to_jsonb(NEW) - 'finished_at' - 'payload') IS DISTINCT FROM (to_jsonb(OLD) - 'finished_at' - 'payload')
       OR (NEW.payload - 'finished_at') IS DISTINCT FROM (OLD.payload - 'finished_at') THEN
        RAISE EXCEPTION 'run %: chỉ được ghi finished_at một lần, không sửa trường khác', OLD.run_id
            USING HINT = 'Run là nguồn gốc của kết quả eval; tạo run mới thay vì sửa.';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER trg_runs_only_finish BEFORE UPDATE OR DELETE ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_only_finish();
CREATE TRIGGER trg_runs_no_truncate BEFORE TRUNCATE ON runs
    FOR EACH STATEMENT EXECUTE FUNCTION forbid_change();

-- =====================================================================
-- 3. clusters: kịch bản ↔ split (R17: split suy từ scenario theo SPLIT_OF của B1.3),
--    cột khớp payload, chỉ đổi được cột hàng đợi
-- =====================================================================
CREATE TABLE scenario_splits (
    scenario text PRIMARY KEY CONSTRAINT ck_scenario_splits_scenario CHECK (scenario ~ '^[a-z]+$'),
    split    text NOT NULL CONSTRAINT ck_scenario_splits_split CHECK (split IN ('dev', 'val', 'test')),
    CONSTRAINT ux_scenario_splits UNIQUE (scenario, split)
);
-- Khớp src/ingest/normalize.py:SPLIT_OF. Thêm kịch bản (ví dụ connector Wazuh thật) = INSERT thêm dòng.
INSERT INTO scenario_splits (scenario, split) VALUES
    ('russellmitchell', 'dev'), ('shaw', 'dev'),
    ('santos', 'val'),
    ('fox', 'test'), ('harrison', 'test'), ('wardbeck', 'test'), ('wheeler', 'test'), ('wilson', 'test');

ALTER TABLE clusters
    ADD CONSTRAINT fk_clusters_scenario_split FOREIGN KEY (scenario, split)
        REFERENCES scenario_splits (scenario, split),
    ADD CONSTRAINT ck_clusters_scenario_in_id CHECK (starts_with(cluster_id, 'cl-' || scenario || '-')),
    ADD CONSTRAINT ck_clusters_schema_version CHECK (schema_version_major1(payload -> 'schema_version')),
    ADD CONSTRAINT ck_clusters_payload_matches CHECK (
        payload ->> 'cluster_id' IS NOT DISTINCT FROM cluster_id
        AND payload ->> 'cluster_config_version' IS NOT DISTINCT FROM cluster_config_version
        AND payload ->> 'scenario' IS NOT DISTINCT FROM scenario
        AND payload ->> 'split' IS NOT DISTINCT FROM split
        AND payload -> 'key' ->> 'rule_id' IS NOT DISTINCT FROM rule_id
        AND payload -> 'key' ->> 'host' IS NOT DISTINCT FROM host
        AND payload -> 'key' ->> 'src_ip' IS NOT DISTINCT FROM src_ip
        AND jsonb_to_int(payload -> 'alert_count') IS NOT DISTINCT FROM alert_count
        AND jsonb_to_ts(payload -> 'first_ts') IS NOT DISTINCT FROM first_ts
        AND jsonb_to_ts(payload -> 'last_ts') IS NOT DISTINCT FROM last_ts
    );

CREATE FUNCTION clusters_only_queue_changes() RETURNS trigger
LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF (to_jsonb(NEW) - 'queue_status' - 'assigned_to' - 'updated_at')
       IS DISTINCT FROM (to_jsonb(OLD) - 'queue_status' - 'assigned_to' - 'updated_at') THEN
        RAISE EXCEPTION 'cụm %: chỉ được đổi queue_status / assigned_to', OLD.cluster_id
            USING HINT = 'Nội dung cụm đến từ pre-triage (B1.4); đổi cấu hình cụm thì nạp vào DB mới.';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER trg_clusters_only_queue_changes BEFORE UPDATE ON clusters
    FOR EACH ROW EXECUTE FUNCTION clusters_only_queue_changes();

-- =====================================================================
-- 4. R17.1 / R17.2 / R17.5 trên evidence và verdicts.
--    AFTER INSERT để đọc được cột generated của verdicts; trigger FK (RI_*) chạy trước theo tên.
-- =====================================================================
CREATE FUNCTION check_run_scope() RETURNS trigger
LANGUAGE plpgsql SET search_path = public AS $$
DECLARE
    r       runs%ROWTYPE;
    c       clusters%ROWTYPE;
    owners  text[];
    q       text;
BEGIN
    SELECT * INTO r FROM runs WHERE run_id = NEW.run_id;
    SELECT * INTO c FROM clusters WHERE cluster_id = NEW.cluster_id;
    IF r.run_id IS NULL OR c.cluster_id IS NULL THEN
        RETURN NULL;  -- FK đã báo lỗi
    END IF;

    IF r.split <> c.split OR r.cluster_config_version <> c.cluster_config_version THEN
        RAISE EXCEPTION 'R17.1: % của run % (split %, cụm %) gắn vào cụm % (split %, cụm %)',
            TG_TABLE_NAME, r.run_id, r.split, r.cluster_config_version,
            c.cluster_id, c.split, c.cluster_config_version
            USING ERRCODE = 'check_violation', TABLE = TG_TABLE_NAME, CONSTRAINT = 'r17_1_run_cluster_scope';
    END IF;

    owners := ARRAY(SELECT jsonb_object_keys(r.payload -> 'policy_versions'))
           || ARRAY(SELECT jsonb_object_keys(r.payload -> 'template_versions'));

    IF TG_TABLE_NAME = 'evidence' THEN
        q := split_part(NEW.question_id, '#', 1);
        IF NOT q = ANY (owners) THEN
            RAISE EXCEPTION 'R17.5: câu hỏi % thuộc % không có trong template_versions / policy_versions của run %',
                NEW.question_id, q, r.run_id
                USING ERRCODE = 'check_violation', TABLE = 'evidence', CONSTRAINT = 'r17_5_question_owner';
        END IF;
        RETURN NULL;
    END IF;

    -- verdicts
    IF NEW.path = 'family'
       AND jsonb_to_int(r.payload -> 'policy_versions' -> NEW.family) IS DISTINCT FROM NEW.policy_version THEN
        RAISE EXCEPTION 'R17.2: verdict % dùng %@%, run % ghi policy_versions[%] = %',
            NEW.cluster_id, NEW.family, NEW.policy_version, r.run_id, NEW.family,
            coalesce(r.payload -> 'policy_versions' ->> NEW.family, 'không có')
            USING ERRCODE = 'check_violation', TABLE = 'verdicts', CONSTRAINT = 'r17_2_policy_version';
    END IF;
    SELECT split_part(answer ->> 'question_id', '#', 1) INTO q
      FROM jsonb_array_elements(jsonb_array_or_empty(NEW.payload -> 'answers')) AS answer
     WHERE NOT split_part(answer ->> 'question_id', '#', 1) = ANY (owners)
     LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'R17.5: verdict % trả lời câu hỏi của % không có trong run %', NEW.cluster_id, q, r.run_id
            USING ERRCODE = 'check_violation', TABLE = 'verdicts', CONSTRAINT = 'r17_5_question_owner';
    END IF;
    RETURN NULL;
END
$$;

CREATE TRIGGER trg_evidence_run_scope AFTER INSERT ON evidence
    FOR EACH ROW EXECUTE FUNCTION check_run_scope();
CREATE TRIGGER trg_verdicts_run_scope AFTER INSERT ON verdicts
    FOR EACH ROW EXECUTE FUNCTION check_run_scope();

-- =====================================================================
-- 5. approvals: agent chỉ đề xuất close khi verdict cho phép gợi ý đóng (R12)
-- =====================================================================
CREATE FUNCTION approvals_close_allowed() RETURNS trigger
LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF NEW.action_type = 'close' AND NEW.verdict_id IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM verdicts WHERE id = NEW.verdict_id AND close_suggestion_allowed) THEN
        RAISE EXCEPTION 'approval close cho verdict % trong khi verdict không cho phép gợi ý đóng', NEW.verdict_id
            USING ERRCODE = 'check_violation', TABLE = 'approvals', CONSTRAINT = 'ck_approvals_close_allowed';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER trg_approvals_close_allowed BEFORE INSERT OR UPDATE ON approvals
    FOR EACH ROW EXECUTE FUNCTION approvals_close_allowed();
