-- C6.2 (R26, contracts/routing_decision.json): quy tắc routing mới `cost_cap`.
-- Vượt trần chi phí LLM ngày (config/llm_budget.yaml) thì API triage bằng bộ trích tất định và cụm vào hàng đợi
-- người Tier-1, không có gợi ý đóng. Thay hai ràng buộc của 0007; trigger routing_matches_verdict giữ nguyên:
-- verdict chặn IP / khoá tài khoản vẫn không vào Tier-1 (quy tắc approval_action đứng trước cost_cap trong engine).
-- Số 0009: 0008 là của PR #127 (evidence SKIPPED_BUDGET); merge PR này sau #127.

ALTER TABLE routing_decisions
    DROP CONSTRAINT ck_routing_decisions_rule,
    DROP CONSTRAINT ck_routing_decisions_route_rule,
    ADD CONSTRAINT ck_routing_decisions_rule CHECK (rule_applied IN (
        'approval_action', 'injection_suspect', 'high_severity', 'needs_evidence',
        'out_of_family_low_confidence', 'cost_cap', 'close_suggestion', 'default'
    )),
    ADD CONSTRAINT ck_routing_decisions_route_rule CHECK (
        (route = 'tier1') = (rule_applied IN ('cost_cap', 'close_suggestion', 'default'))
    );
