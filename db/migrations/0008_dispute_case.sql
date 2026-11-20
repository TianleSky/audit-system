-- 迁移 0008: 争议单 dispute_case(方案 §十二)
DO $migration$
BEGIN
    CREATE TABLE IF NOT EXISTS dispute_case (
        dispute_id VARCHAR(36) PRIMARY KEY,
        task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        target_type VARCHAR(30) NOT NULL DEFAULT '',
        target_id VARCHAR(36) NOT NULL DEFAULT '',
        endpoint_id INTEGER REFERENCES endpoints(id) ON DELETE CASCADE,
        source_agent VARCHAR(50) NOT NULL DEFAULT '',
        challenged_agent VARCHAR(50) NOT NULL DEFAULT '',
        original_conclusion JSONB,
        review_conclusion JSONB,
        conflict_type VARCHAR(50) NOT NULL DEFAULT '',
        missing_evidence JSONB NOT NULL DEFAULT '[]',
        required_action VARCHAR(50) NOT NULL DEFAULT '',
        retry_count INTEGER NOT NULL DEFAULT 0,
        status VARCHAR(20) NOT NULL DEFAULT 'open',
        final_resolution TEXT NOT NULL DEFAULT '',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_dispute_task ON dispute_case(task_id);
    CREATE INDEX IF NOT EXISTS idx_dispute_status ON dispute_case(task_id, status);
END $migration$;
