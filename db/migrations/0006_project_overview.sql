-- 迁移 0006: 项目概览表
-- 幂等:可重复执行。

CREATE TABLE IF NOT EXISTS project_overview (
    id SERIAL PRIMARY KEY,
    task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    project_type_desc TEXT NOT NULL DEFAULT '',
    main_modules JSONB NOT NULL DEFAULT '[]',
    tech_frameworks JSONB NOT NULL DEFAULT '[]',
    business_domain TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(task_id)
);
