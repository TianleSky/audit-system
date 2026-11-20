-- 迁移 0014: 任务降级完成状态 degraded
DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_enum e
        JOIN pg_type t ON e.enumtypid = t.oid
        WHERE t.typname = 'task_status_enum' AND e.enumlabel = 'degraded'
    ) THEN
        ALTER TYPE task_status_enum ADD VALUE 'degraded';
    END IF;
END $migration$;
