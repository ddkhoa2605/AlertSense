-- R36 (contracts/verdict.json): verdict thêm khoá tuỳ chọn `ne_reason` (lý do NEEDS_EVIDENCE có cấu trúc: code, slots, rounds).
-- ck_verdicts_payload_keys (0004) cấm khoá lạ trong payload, nên không có migration này thì API triage KHÔNG lưu được verdict mới.
-- Thay ràng buộc đó bằng bản có thêm 'ne_reason', cộng một ràng buộc hình dạng: ne_reason là object / null / vắng mặt, và khi là
-- object thì label phải là NEEDS_EVIDENCE (khớp allOf của verdict.json). Evidence không đổi cột: `error_code` chỉ nằm trong
-- ledger.jsonl của lần chạy, không lưu vào bảng evidence (INSERT dùng danh sách cột tường minh).

ALTER TABLE verdicts DROP CONSTRAINT ck_verdicts_payload_keys;
ALTER TABLE verdicts ADD CONSTRAINT ck_verdicts_payload_keys CHECK (
    jsonb_keys_within(payload, ARRAY[
        'schema_version', 'run_id', 'cluster_id', 'path', 'label', 'priority', 'confidence',
        'family', 'policy_version', 'matched_row', 'fact_slots', 'answers', 'reasoning',
        'evidence_refs', 'unanswered_required', 'recommended_action', 'close_suggestion_allowed',
        'downgraded_from', 'verifier', 'model', 'cost_usd', 'latency_ms', 'trace_id', 'ne_reason'
    ])
);
ALTER TABLE verdicts ADD CONSTRAINT ck_verdicts_ne_reason_shape CHECK (
    jsonb_type_or_missing(payload -> 'ne_reason') IN ('object', 'null', 'missing')
    AND (jsonb_type_or_missing(payload -> 'ne_reason') <> 'object' OR label = 'NEEDS_EVIDENCE')
);
