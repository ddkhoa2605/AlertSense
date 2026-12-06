-- C1.1 — Trigger: chỉ ghi thêm, verdict_evidence.
-- Thiết kế: docs/superpowers/specs/2026-11-17-c1.1-postgres-schema-design.md (mục 7)

-- =====================================================================
-- 1. Chỉ ghi thêm: chặn UPDATE / DELETE (theo dòng) và TRUNCATE (theo câu lệnh)
-- =====================================================================
CREATE FUNCTION forbid_change() RETURNS trigger
LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    RAISE EXCEPTION 'Bảng % chỉ ghi thêm: không được %', TG_TABLE_NAME, TG_OP
        USING HINT = 'Ledger / verdict / audit là bất biến. Ghi bản ghi mới thay vì sửa.';
END
$$;

CREATE TRIGGER trg_evidence_append_only BEFORE UPDATE OR DELETE ON evidence
    FOR EACH ROW EXECUTE FUNCTION forbid_change();
CREATE TRIGGER trg_evidence_no_truncate BEFORE TRUNCATE ON evidence
    FOR EACH STATEMENT EXECUTE FUNCTION forbid_change();

CREATE TRIGGER trg_verdicts_append_only BEFORE UPDATE OR DELETE ON verdicts
    FOR EACH ROW EXECUTE FUNCTION forbid_change();
CREATE TRIGGER trg_verdicts_no_truncate BEFORE TRUNCATE ON verdicts
    FOR EACH STATEMENT EXECUTE FUNCTION forbid_change();

-- verdict_evidence suy ra từ verdict (bất biến) nên cũng bất biến.
CREATE TRIGGER trg_verdict_evidence_append_only BEFORE UPDATE OR DELETE ON verdict_evidence
    FOR EACH ROW EXECUTE FUNCTION forbid_change();
CREATE TRIGGER trg_verdict_evidence_no_truncate BEFORE TRUNCATE ON verdict_evidence
    FOR EACH STATEMENT EXECUTE FUNCTION forbid_change();

-- =====================================================================
-- 2. verdict_evidence: tách mọi evidence ID mà verdict trích dẫn.
--    ID không có trong ledger của cùng run + cùng cụm ⇒ FK báo lỗi ⇒ cả verdict bị huỷ.
-- =====================================================================
CREATE FUNCTION jsonb_array_or_empty(j jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN jsonb_typeof(j) = 'array' THEN j ELSE '[]'::jsonb END
$$;

CREATE FUNCTION derive_verdict_evidence() RETURNS trigger
LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    INSERT INTO verdict_evidence (verdict_id, run_id, cluster_id, evidence_id)
    SELECT NEW.id, NEW.run_id, NEW.cluster_id, ref
    FROM (
        SELECT jsonb_array_elements_text(jsonb_array_or_empty(NEW.payload -> 'evidence_refs')) AS ref
        UNION
        SELECT jsonb_array_elements_text(jsonb_array_or_empty(slot.value -> 'evidence'))
        FROM jsonb_each(CASE WHEN jsonb_typeof(NEW.payload -> 'fact_slots') = 'object'
                             THEN NEW.payload -> 'fact_slots' ELSE '{}'::jsonb END) AS slot
        UNION
        SELECT jsonb_array_elements_text(jsonb_array_or_empty(answer -> 'evidence'))
        FROM jsonb_array_elements(jsonb_array_or_empty(NEW.payload -> 'answers')) AS answer
    ) AS refs;
    RETURN NULL;
END
$$;

CREATE TRIGGER trg_verdicts_derive_evidence AFTER INSERT ON verdicts
    FOR EACH ROW EXECUTE FUNCTION derive_verdict_evidence();

-- =====================================================================
-- 3. feedback: chép trường thống kê từ verdict + cluster (ghi đè giá trị người gửi)
-- =====================================================================
CREATE FUNCTION feedback_copy_verdict_fields() RETURNS trigger
LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    SELECT v.cluster_id, c.rule_id, v.family, v.policy_version, v.matched_row
      INTO NEW.cluster_id, NEW.rule_id, NEW.family, NEW.policy_version, NEW.matched_row
      FROM verdicts v JOIN clusters c ON c.cluster_id = v.cluster_id
     WHERE v.id = NEW.verdict_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'feedback trỏ tới verdict % không tồn tại', NEW.verdict_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER trg_feedback_copy_verdict_fields BEFORE INSERT OR UPDATE OF verdict_id ON feedback
    FOR EACH ROW EXECUTE FUNCTION feedback_copy_verdict_fields();

-- =====================================================================
-- 4. clusters.updated_at tự cập nhật
-- =====================================================================
CREATE FUNCTION touch_updated_at() RETURNS trigger
LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END
$$;

CREATE TRIGGER trg_clusters_touch BEFORE UPDATE ON clusters
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- =====================================================================
-- 5. Audit: ghi before / after cho các bảng do người thao tác.
--    Đối số trigger = tên các cột khoá; entity_id = giá trị nối bằng ':'.
--    Người thực hiện: SET LOCAL app.actor_id / app.actor_role / app.request_id (API đặt).
--    Thiếu actor ⇒ actor_role = 'system' (seed, script).
--    Không bao giờ ghi password_hash, original_encrypted; bỏ payload / doc_ids cho gọn.
-- =====================================================================
CREATE FUNCTION audit_row() RETURNS trigger
LANGUAGE plpgsql SET search_path = public AS $$
DECLARE
    old_row  jsonb := CASE WHEN TG_OP IN ('UPDATE', 'DELETE') THEN to_jsonb(OLD) END;
    new_row  jsonb := CASE WHEN TG_OP IN ('INSERT', 'UPDATE') THEN to_jsonb(NEW) END;
    key_row  jsonb := coalesce(new_row, old_row);
    actor    text  := nullif(current_setting('app.actor_id', true), '');
    keys     text[] := '{}';
    i        integer;
BEGIN
    FOR i IN 0 .. TG_NARGS - 1 LOOP
        keys := keys || (key_row ->> TG_ARGV[i]);
    END LOOP;

    INSERT INTO audit_log (actor_id, actor_role, action, entity_type, entity_id, before, after, request_id)
    VALUES (
        actor::uuid,
        coalesce(nullif(current_setting('app.actor_role', true), ''), CASE WHEN actor IS NULL THEN 'system' END),
        TG_OP,
        TG_TABLE_NAME,
        array_to_string(keys, ':'),
        old_row - 'password_hash' - 'original_encrypted' - 'payload' - 'doc_ids',
        new_row - 'password_hash' - 'original_encrypted' - 'payload' - 'doc_ids',
        nullif(current_setting('app.request_id', true), '')
    );
    RETURN NULL;
END
$$;

CREATE TRIGGER trg_users_audit AFTER INSERT OR UPDATE OR DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION audit_row('id');
CREATE TRIGGER trg_feedback_audit AFTER INSERT OR UPDATE OR DELETE ON feedback
    FOR EACH ROW EXECUTE FUNCTION audit_row('id');
CREATE TRIGGER trg_approvals_audit AFTER INSERT OR UPDATE OR DELETE ON approvals
    FOR EACH ROW EXECUTE FUNCTION audit_row('id');
CREATE TRIGGER trg_policy_versions_audit AFTER INSERT OR UPDATE OR DELETE ON policy_versions
    FOR EACH ROW EXECUTE FUNCTION audit_row('family', 'version');
CREATE TRIGGER trg_suppression_rules_audit AFTER INSERT OR UPDATE OR DELETE ON suppression_rules
    FOR EACH ROW EXECUTE FUNCTION audit_row('id');
CREATE TRIGGER trg_routing_decisions_audit AFTER INSERT OR UPDATE OR DELETE ON routing_decisions
    FOR EACH ROW EXECUTE FUNCTION audit_row('run_id', 'cluster_id');
CREATE TRIGGER trg_pseudonym_map_audit AFTER INSERT OR UPDATE OR DELETE ON pseudonym_map
    FOR EACH ROW EXECUTE FUNCTION audit_row('token');
-- clusters: chỉ khi trạng thái hàng đợi / người nhận đổi (nạp cụm hàng loạt không sinh log)
CREATE TRIGGER trg_clusters_audit AFTER UPDATE OF queue_status, assigned_to ON clusters
    FOR EACH ROW
    WHEN (OLD.queue_status IS DISTINCT FROM NEW.queue_status OR OLD.assigned_to IS DISTINCT FROM NEW.assigned_to)
    EXECUTE FUNCTION audit_row('cluster_id');

-- audit_log bất biến
CREATE TRIGGER trg_audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION forbid_change();
CREATE TRIGGER trg_audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION forbid_change();
