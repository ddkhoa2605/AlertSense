-- C1.1 — 0005: role ứng dụng không sở hữu bảng, audit không giả được, xem giá trị gốc có dấu vết.
-- Theo review PR #82 (Khoa) mục 2 và 4.
--
-- Vấn đề: app kết nối bằng user sở hữu bảng (superuser trong Docker) nên vượt được mọi lớp bảo vệ:
--   SET session_replication_role = replica; ALTER TABLE ... DISABLE TRIGGER; INSERT INTO audit_log giả;
--   SELECT original_encrypted không để lại dấu vết.
-- Cách sửa:
--   1. Role nhóm alertsense_app (NOLOGIN, không sở hữu gì). API / agent đăng nhập bằng user thuộc role
--      này (db/README.md). Chỉ migration chạy bằng user chủ.
--   2. Quyền tối thiểu: ledger / verdict / audit chỉ INSERT hoặc không gì cả; UPDATE theo từng cột.
--   3. Trigger ghi vào bảng app không có quyền (verdict_evidence, audit_log) chạy SECURITY DEFINER.
--   4. Audit: thao tác của người phải có actor_id, và role khai báo phải khớp users.role.
--   5. reveal_pseudonym(token): chỉ user tier2 đang hoạt động, và mỗi lần xem ghi audit REVEAL.

-- =====================================================================
-- 1. Role (role là đối tượng của cả cluster Postgres: tạo nếu chưa có)
-- =====================================================================
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'alertsense_app') THEN
        CREATE ROLE alertsense_app NOLOGIN;
    END IF;
END
$$;

-- =====================================================================
-- 2. Quyền. Bảng mới ở migration sau phải GRANT tường minh (không dùng DEFAULT PRIVILEGES).
-- =====================================================================
GRANT USAGE ON SCHEMA public TO alertsense_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO alertsense_app;

GRANT SELECT ON users, runs, clusters, evidence, verdicts, verdict_evidence, routing_decisions, feedback,
                approvals, policy_versions, suppression_rules, incidents, incident_clusters, audit_log,
                scenario_splits, schema_migrations
    TO alertsense_app;

-- Ghi thêm (evidence / verdicts / routing_decisions không bao giờ được UPDATE / DELETE)
GRANT INSERT ON users, runs, clusters, evidence, verdicts, routing_decisions, feedback, approvals,
                policy_versions, suppression_rules, incidents, incident_clusters
    TO alertsense_app;

-- Sửa: chỉ các cột nghiệp vụ cần đổi
GRANT UPDATE (finished_at, payload) ON runs TO alertsense_app;            -- trigger chỉ cho ghi finished_at
GRANT UPDATE (queue_status, assigned_to) ON clusters TO alertsense_app;
GRANT UPDATE (email, display_name, role, password_hash, active) ON users TO alertsense_app;
GRANT UPDATE (action, human_label, human_priority, reason) ON feedback TO alertsense_app;
GRANT UPDATE (status, decided_by, decided_at, reason) ON approvals TO alertsense_app;
GRANT UPDATE (status, approved_by, approved_at) ON policy_versions TO alertsense_app;
GRANT UPDATE (reason, conditions, active, approved_by, approved_at) ON suppression_rules TO alertsense_app;
-- Correlation (D2.1) còn là khung: Dương siết lại khi chốt thiết kế
GRANT UPDATE, DELETE ON incidents, incident_clusters TO alertsense_app;

-- pseudonym_map: không đọc được bản mã; xem giá trị gốc chỉ qua reveal_pseudonym()
GRANT SELECT (token, kind, lookup_hash, created_at) ON pseudonym_map TO alertsense_app;
GRANT INSERT (token, kind, lookup_hash, original_encrypted) ON pseudonym_map TO alertsense_app;

-- =====================================================================
-- 3. Trigger ghi vào bảng app không có quyền: chạy bằng quyền của chủ migration
-- =====================================================================
ALTER FUNCTION derive_verdict_evidence() SECURITY DEFINER;
ALTER FUNCTION audit_row() SECURITY DEFINER;

-- =====================================================================
-- 4. Audit: thao tác của người có actor_id; role khớp users.role
-- =====================================================================
ALTER TABLE audit_log
    DROP CONSTRAINT ck_audit_log_action,
    ADD CONSTRAINT ck_audit_log_action CHECK (action IN ('INSERT', 'UPDATE', 'DELETE', 'REVEAL')),
    ADD CONSTRAINT ck_audit_log_actor_required CHECK (
        actor_role IS NOT NULL AND (actor_role = 'system' OR actor_id IS NOT NULL)
    );

CREATE OR REPLACE FUNCTION audit_row() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
    old_row   jsonb := CASE WHEN TG_OP IN ('UPDATE', 'DELETE') THEN to_jsonb(OLD) END;
    new_row   jsonb := CASE WHEN TG_OP IN ('INSERT', 'UPDATE') THEN to_jsonb(NEW) END;
    key_row   jsonb := coalesce(new_row, old_row);
    actor     text  := nullif(current_setting('app.actor_id', true), '');
    v_role    text  := nullif(current_setting('app.actor_role', true), '');
    real_role text;
    keys      text[] := '{}';
    i         integer;
BEGIN
    FOR i IN 0 .. TG_NARGS - 1 LOOP
        keys := keys || (key_row ->> TG_ARGV[i]);
    END LOOP;

    IF actor IS NULL AND v_role IS NULL THEN
        v_role := 'system';                                  -- seed, script, migration
    END IF;
    -- role khai báo phải khớp role thật của user (role lạ để ck_audit_log_actor_role báo)
    IF actor IS NOT NULL AND v_role IN ('tier1', 'tier2', 'admin') THEN
        SELECT u.role INTO real_role FROM users u WHERE u.id = actor::uuid;
        IF real_role IS DISTINCT FROM v_role THEN
            RAISE EXCEPTION 'audit: app.actor_role = % nhưng user % có role %', v_role, actor,
                coalesce(real_role, 'không tồn tại')
                USING ERRCODE = 'check_violation', TABLE = 'audit_log', CONSTRAINT = 'ck_audit_log_actor_matches_user';
        END IF;
    END IF;

    INSERT INTO audit_log (actor_id, actor_role, action, entity_type, entity_id, before, after, request_id)
    VALUES (
        actor::uuid,
        v_role,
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

-- =====================================================================
-- 5. Xem giá trị gốc (MVP 9: chỉ Tier-2). Trả bản mã; API giải mã bằng key Fernet của guard D1.1.
-- =====================================================================
CREATE FUNCTION reveal_pseudonym(p_token text) RETURNS bytea
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
    actor     text := nullif(current_setting('app.actor_id', true), '');
    real_role text;
    secret    bytea;
BEGIN
    IF actor IS NOT NULL THEN
        SELECT u.role INTO real_role FROM users u WHERE u.id = actor::uuid AND u.active;
    END IF;
    IF real_role IS DISTINCT FROM 'tier2' THEN
        RAISE EXCEPTION 'Chỉ Tier-2 đang hoạt động được xem giá trị gốc (actor %)', coalesce(actor, 'trống')
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT original_encrypted INTO secret FROM pseudonym_map WHERE token = p_token;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Không có token %', p_token USING ERRCODE = 'no_data_found';
    END IF;

    INSERT INTO audit_log (actor_id, actor_role, action, entity_type, entity_id, request_id)
    VALUES (actor::uuid, 'tier2', 'REVEAL', 'pseudonym_map', p_token,
            nullif(current_setting('app.request_id', true), ''));
    RETURN secret;
END
$$;

REVOKE ALL ON FUNCTION reveal_pseudonym(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reveal_pseudonym(text) TO alertsense_app;
