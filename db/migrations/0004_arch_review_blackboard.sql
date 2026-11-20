-- 迁移 0004:架构后复审字段 + 黑板防护事实表
-- 对应方案 §九(架构后复审落库) + §一(黑板门控事实持久化)。
-- 幂等:可重复执行。

BEGIN;

-- review_target_type_enum 增补 filter
ALTER TYPE review_target_type_enum ADD VALUE IF NOT EXISTS 'filter';

-- endpoints 架构复审字段
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_review_status VARCHAR(30);
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_effective BOOLEAN;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_bypass_risk BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_review_reason TEXT;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_review_evidence JSONB;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_review_evidence_grade VARCHAR(20);

-- security_profile 过滤复审字段
ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS filter_review_status VARCHAR(30);
ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS filter_effective BOOLEAN;
ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS filter_scope JSONB;
ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS filter_review_reason TEXT;
ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS filter_review_evidence JSONB;
ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS filter_review_evidence_grade VARCHAR(20);

-- 黑板防护事实
CREATE TABLE IF NOT EXISTS blackboard_facts (
    id VARCHAR(64) PRIMARY KEY,
    task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind VARCHAR(50) NOT NULL,
    name VARCHAR(300) NOT NULL DEFAULT '',
    written_by VARCHAR(50) NOT NULL DEFAULT '',
    conclusion TEXT NOT NULL DEFAULT '',
    scope_endpoint_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    scope_param_names JSONB NOT NULL DEFAULT '[]'::jsonb,
    scope_vuln_types JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence_grade VARCHAR(20) NOT NULL DEFAULT 'weak',
    evidence_ref JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_blackboard_task ON blackboard_facts(task_id);

COMMIT;
