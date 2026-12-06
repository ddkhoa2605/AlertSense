-- C1.4: routing_decisions khớp contracts/routing_decision.json (D9, R19).
-- 1. rule_applied chỉ nhận tên quy tắc của engine (src/routing/engine.py); route khớp quy tắc.
-- 2. thresholds: ngưỡng dùng khi định tuyến, để tái lập quyết định sau khi admin đổi ngưỡng.
-- 3. Phòng thủ nhiều lớp: DB đối chiếu với verdict, không cho đi vòng hai quy tắc quan trọng nhất:
--    verdict đề xuất chặn IP / khoá tài khoản phải vào Tier-2 (quy tắc 1);
--    chỉ verdict family có close_suggestion_allowed mới được gợi ý đóng (quy tắc 5).

ALTER TABLE routing_decisions
    ADD COLUMN thresholds jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD CONSTRAINT ck_routing_decisions_rule CHECK (rule_applied IN (
        'approval_action', 'injection_suspect', 'high_severity', 'needs_evidence',
        'out_of_family_low_confidence', 'close_suggestion', 'default'
    )),
    ADD CONSTRAINT ck_routing_decisions_route_rule CHECK (
        (route = 'tier1') = (rule_applied IN ('close_suggestion', 'default'))
    ),
    ADD CONSTRAINT ck_routing_decisions_thresholds CHECK (jsonb_typeof(thresholds) = 'object');
-- Bản ghi cũ (nếu có) giữ '{}'; bản ghi mới phải ghi ngưỡng.
ALTER TABLE routing_decisions ALTER COLUMN thresholds DROP DEFAULT;

CREATE FUNCTION routing_matches_verdict() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v verdicts%ROWTYPE;
BEGIN
    SELECT * INTO v FROM verdicts WHERE run_id = NEW.run_id AND cluster_id = NEW.cluster_id;
    IF NOT FOUND THEN
        RETURN NEW;  -- fk_routing_decisions_verdict báo lỗi
    END IF;
    IF v.action_type IN ('block_ip', 'lock_account') AND NEW.route = 'tier1' THEN
        RAISE EXCEPTION 'cụm %: verdict đề xuất % phải vào Tier-2 (quy tắc 1)', NEW.cluster_id, v.action_type
            USING ERRCODE = 'check_violation', TABLE = 'routing_decisions',
                  CONSTRAINT = 'routing_approval_action_tier2';
    END IF;
    IF NEW.rule_applied = 'close_suggestion' AND NOT (v.close_suggestion_allowed AND v.path = 'family') THEN
        RAISE EXCEPTION 'cụm %: verdict không cho phép gợi ý đóng (quy tắc 5)', NEW.cluster_id
            USING ERRCODE = 'check_violation', TABLE = 'routing_decisions',
                  CONSTRAINT = 'routing_close_requires_verdict';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER trg_routing_matches_verdict BEFORE INSERT OR UPDATE ON routing_decisions
    FOR EACH ROW EXECUTE FUNCTION routing_matches_verdict();
