-- 迁移 0007: 接口功能汇总表
-- 幂等:可重复执行。

CREATE TABLE IF NOT EXISTS interface_summary (
    id SERIAL PRIMARY KEY,
    task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    function_tag VARCHAR(100) NOT NULL,
    module_tag VARCHAR(100) NOT NULL DEFAULT '',
    endpoint_ids JSONB NOT NULL DEFAULT '[]',
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(task_id, function_tag)
);
