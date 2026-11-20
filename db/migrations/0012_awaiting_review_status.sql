-- 迁移 0012: 任务阶段间暂停状态 awaiting_review
DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_enum e
        JOIN pg_type t ON e.enumtypid = t.oid
        WHERE t.typname = 'task_status_enum' AND e.enumlabel = 'awaiting_review'
    ) THEN
        ALTER TYPE task_status_enum ADD VALUE 'awaiting_review';
    END IF;
END $migration$;
