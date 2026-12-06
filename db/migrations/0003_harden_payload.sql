-- C1.1 — Vá lớp bảo vệ thứ hai theo final review:
--   1. Cột generated phải khớp đúng KIỂU JSON mà UI đọc (chuỗi "false" là truthy trong JS).
--   2. Trường trích dẫn sai hình dạng không được coi là "không trích gì".
--   3. Trường feedback chép từ verdict không sửa tay được bằng UPDATE.
--   4. Evidence khác FOUND nhận JSON null (psycopg Jsonb(None)) và lưu thành SQL NULL.

-- =====================================================================
-- 1. verdicts: đủ khoá bắt buộc của contracts/verdict.json, đúng kiểu JSON
-- =====================================================================
CREATE FUNCTION jsonb_type_or_missing(j jsonb) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
    SELECT coalesce(jsonb_typeof(j), 'missing')
$$;

ALTER TABLE verdicts
    ADD CONSTRAINT ck_verdicts_payload_required_keys CHECK (
        payload ?& ARRAY[
            'schema_version', 'run_id', 'cluster_id', 'path', 'label', 'priority', 'confidence',
            'family', 'policy_version', 'matched_row', 'fact_slots', 'answers', 'reasoning',
            'evidence_refs', 'unanswered_required', 'recommended_action', 'close_suggestion_allowed',
            'downgraded_from', 'verifier', 'model', 'cost_usd', 'latency_ms', 'trace_id'
        ]
    ),
    ADD CONSTRAINT ck_verdicts_payload_types CHECK (
        jsonb_type_or_missing(payload -> 'run_id') = 'string'
        AND jsonb_type_or_missing(payload -> 'cluster_id') = 'string'
        AND jsonb_type_or_missing(payload -> 'path') = 'string'
        AND jsonb_type_or_missing(payload -> 'label') = 'string'
        AND jsonb_type_or_missing(payload -> 'verifier') = 'string'
        AND jsonb_type_or_missing(payload -> 'priority') IN ('string', 'null')
        AND jsonb_type_or_missing(payload -> 'family') IN ('string', 'null')
        AND jsonb_type_or_missing(payload -> 'downgraded_from') IN ('string', 'null')
        AND jsonb_type_or_missing(payload -> 'model') IN ('string', 'null')
        AND jsonb_type_or_missing(payload -> 'trace_id') IN ('string', 'null')
        AND jsonb_type_or_missing(payload -> 'confidence') IN ('number', 'null')
        AND jsonb_type_or_missing(payload -> 'policy_version') IN ('number', 'null')
        AND jsonb_type_or_missing(payload -> 'matched_row') IN ('number', 'null')
        AND jsonb_type_or_missing(payload -> 'cost_usd') = 'number'
        AND jsonb_type_or_missing(payload -> 'latency_ms') = 'number'
        AND jsonb_type_or_missing(payload -> 'close_suggestion_allowed') = 'boolean'
        AND jsonb_type_or_missing(payload -> 'recommended_action') = 'object'
        AND jsonb_type_or_missing(payload -> 'recommended_action' -> 'type') = 'string'
        AND jsonb_type_or_missing(payload -> 'recommended_action' -> 'requires_approval') = 'string'
    ),
    -- hình dạng trường trích dẫn; fact_slots theo path (plan 3.5)
    ADD CONSTRAINT ck_verdicts_citation_shapes CHECK (
        jsonb_type_or_missing(payload -> 'evidence_refs') = 'array'
        AND jsonb_type_or_missing(payload -> 'answers') = 'array'
        AND CASE payload ->> 'path'
                WHEN 'family' THEN jsonb_type_or_missing(payload -> 'fact_slots') = 'object'
                WHEN 'out_of_family' THEN jsonb_type_or_missing(payload -> 'fact_slots') = 'null'
                ELSE true
            END
    );

-- =====================================================================
-- 2. verdict_evidence: evidence của slot / câu trả lời phải là mảng (không âm thầm bỏ qua)
-- =====================================================================
CREATE OR REPLACE FUNCTION derive_verdict_evidence() RETURNS trigger
LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM jsonb_each(CASE WHEN jsonb_typeof(NEW.payload -> 'fact_slots') = 'object'
                                      THEN NEW.payload -> 'fact_slots' ELSE '{}'::jsonb END) AS slot
        WHERE jsonb_type_or_missing(slot.value) <> 'object'
           OR jsonb_type_or_missing(slot.value -> 'evidence') <> 'array'
    ) OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(jsonb_array_or_empty(NEW.payload -> 'answers')) AS answer
        WHERE jsonb_type_or_missing(answer) <> 'object'
           OR jsonb_type_or_missing(answer -> 'evidence') <> 'array'
    ) THEN
        RAISE EXCEPTION 'verdict %/%: evidence của fact_slots / answers phải là mảng ID', NEW.run_id, NEW.cluster_id
            USING ERRCODE = 'check_violation', TABLE = 'verdicts', CONSTRAINT = 'ck_verdicts_citation_shapes';
    END IF;

    INSERT INTO verdict_evidence (verdict_id, run_id, cluster_id, evidence_id)
    SELECT NEW.id, NEW.run_id, NEW.cluster_id, ref
    FROM (
        SELECT jsonb_array_elements_text(jsonb_array_or_empty(NEW.payload -> 'evidence_refs')) AS ref
        UNION
        SELECT jsonb_array_elements_text(slot.value -> 'evidence')
        FROM jsonb_each(CASE WHEN jsonb_typeof(NEW.payload -> 'fact_slots') = 'object'
                             THEN NEW.payload -> 'fact_slots' ELSE '{}'::jsonb END) AS slot
        UNION
        SELECT jsonb_array_elements_text(answer -> 'evidence')
        FROM jsonb_array_elements(jsonb_array_or_empty(NEW.payload -> 'answers')) AS answer
    ) AS refs;
    RETURN NULL;
END
$$;

-- =====================================================================
-- 3. feedback: chép lại trường thống kê ở MỌI lần UPDATE, không chỉ khi verdict_id đổi
-- =====================================================================
DROP TRIGGER trg_feedback_copy_verdict_fields ON feedback;
CREATE TRIGGER trg_feedback_copy_verdict_fields BEFORE INSERT OR UPDATE ON feedback
    FOR EACH ROW EXECUTE FUNCTION feedback_copy_verdict_fields();

-- =====================================================================
-- 4. evidence: JSON null → SQL NULL trước khi kiểm (FOUND với null vẫn bị từ chối)
-- =====================================================================
CREATE FUNCTION evidence_normalize_value() RETURNS trigger
LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF NEW.value = 'null'::jsonb THEN
        NEW.value := NULL;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER trg_evidence_normalize_value BEFORE INSERT ON evidence
    FOR EACH ROW EXECUTE FUNCTION evidence_normalize_value();
