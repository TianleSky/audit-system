-- 迁移 0009: 漏洞审计子任务队列 endpoint_audit_task(方案 §五/§十六,断点续跑+失败接口报告)
DO $migration$
BEGIN
    CREATE TABLE IF NOT EXISTS endpoint_audit_task (
        id BIGSERIAL PRIMARY KEY,
        task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
        status VARCHAR(20) NOT NULL DEFAULT 'pending',
        attempts INTEGER NOT NULL DEFAULT 0,
        error TEXT NOT NULL DEFAULT '',
        started_at TIMESTAMPTZ,
        finished_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT uq_eat_task_endpoint UNIQUE (task_id, endpoint_id)
    );
    CREATE INDEX IF NOT EXISTS idx_eat_task_status ON endpoint_audit_task(task_id, status);
END $migration$;
