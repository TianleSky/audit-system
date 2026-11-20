-- 迁移 0002:任务自动退避重试(7x24 自愈)
-- 对应稳定性目标:stuck/failed 任务在达最大次数前自动重排队,带指数退避。
-- 幂等:可重复执行。

BEGIN;

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS retry_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS max_retries INTEGER NOT NULL DEFAULT 2;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS next_retry_at TIMESTAMPTZ;

-- 便于重试扫描:按 (status, next_retry_at) 检索待重试任务
CREATE INDEX IF NOT EXISTS idx_tasks_retry ON tasks (status, next_retry_at);

COMMIT;
