-- R18: contracts/run.json thêm effort; run.temperature có thể là null.
-- Giữ effort trong payload để tương thích các run cũ không có trường này.
ALTER TABLE runs
    DROP CONSTRAINT ck_runs_payload_keys,
    ADD CONSTRAINT ck_runs_payload_keys CHECK (
        jsonb_keys_within(payload, ARRAY[
            'schema_version', 'run_id', 'config', 'split', 'git_sha', 'git_tag', 'cluster_config_version',
            'context_tag', 'policy_versions', 'template_versions', 'prompt_hashes', 'model', 'temperature',
            'effort', 'repeat_index', 'started_at', 'finished_at'
        ])
    ),
    ADD CONSTRAINT ck_runs_effort CHECK (
        payload -> 'effort' IN ('"low"'::jsonb, '"medium"'::jsonb, '"high"'::jsonb,
                               '"xhigh"'::jsonb, '"max"'::jsonb, 'null'::jsonb)
    );
