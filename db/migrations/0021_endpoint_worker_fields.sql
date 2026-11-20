-- 迁移 0021: 固定 DB Worker Pool 所需字段(方案 §7.1)
-- endpoint_audit_task 扩展:worker 租约领取 + 源码提取统计 + 规划结果
DO $migration$
BEGIN
    ALTER TABLE endpoint_audit_task
        ADD COLUMN IF NOT EXISTS worker_id VARCHAR(100),
        ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS next_retry_at TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS source_status VARCHAR(20) NOT NULL DEFAULT 'pending',
        ADD COLUMN IF NOT EXISTS source_error TEXT NOT NULL DEFAULT '',
        ADD COLUMN IF NOT EXISTS source_block_count INTEGER NOT NULL DEFAULT 0,
        ADD COLUMN IF NOT EXISTS source_char_count INTEGER NOT NULL DEFAULT 0,
        ADD COLUMN IF NOT EXISTS selected_types JSONB NOT NULL DEFAULT '[]'::jsonb;

    CREATE INDEX IF NOT EXISTS idx_eat_claim
        ON endpoint_audit_task(task_id, status, endpoint_id);
END $migration$;
