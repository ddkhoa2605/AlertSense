-- R21 (contracts/evidence.json): status thêm SKIPPED_BUDGET, câu hỏi bị bỏ vì hết ngân sách điều tra
-- (8 câu hỏi / 12 tool call / 20 giây). Entry này không gọi tool nên giữ hình dạng "khác FOUND"
-- của ck_evidence_found_shape: không source, không value, untrusted = false.

ALTER TABLE evidence DROP CONSTRAINT ck_evidence_status;
ALTER TABLE evidence ADD CONSTRAINT ck_evidence_status
    CHECK (status IN ('FOUND', 'NONE', 'ERROR', 'TIMEOUT', 'SKIPPED_BUDGET'));
