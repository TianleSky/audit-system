-- 0024 鉴权决策 V2 数据契约(改造文档 §5.1/§5.2/§5.3/§14.5/§17/§22.1)
--
-- 顺序要求:
-- 1. 先建 ENUM TYPE(新库 baseline 已含,这里补旧库)。
-- 2. 建 endpoint_auth_decisions / llm_call_attempts。
-- 3. 幂等增列。
-- 4. 历史 auth 安全降级(§22.1):必须在 ck_endpoint_auth_proof 约束生效之前执行,
--    否则历史 auth 行会违反新约束。
-- 5. 最后加 ck_endpoint_auth_proof 硬约束。

-- 1) 新内部状态 ENUM:旧库整个 TYPE 缺失,用 DO 块幂等补建;新库 baseline enum_create_sql 已创建。
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'auth_analysis_state_enum') THEN
        CREATE TYPE auth_analysis_state_enum AS ENUM ('proved', 'incomplete', 'failed', 'conflicted');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'auth_mode_enum') THEN
        CREATE TYPE auth_mode_enum AS ENUM ('mandatory', 'optional', 'conditional', 'bypassable', 'none');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'auth_evidence_grade_enum') THEN
        CREATE TYPE auth_evidence_grade_enum AS ENUM ('complete', 'partial', 'none', 'conflict');
    END IF;
END
$$;

-- 2) 不可变鉴权决策表(§5.3)
CREATE TABLE IF NOT EXISTS endpoint_auth_decisions (
    id UUID PRIMARY KEY,
    task_id VARCHAR(100) NOT NULL,
    endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    supersedes_id UUID REFERENCES endpoint_auth_decisions(id),
    auth_status auth_status_enum NOT NULL,
    analysis_state VARCHAR(20) NOT NULL,
    auth_mode VARCHAR(20) NOT NULL,
    reason_code VARCHAR(64) NOT NULL,
    decision_source VARCHAR(40) NOT NULL,
    evidence_grade VARCHAR(20) NOT NULL,
    evidence_version VARCHAR(30) NOT NULL,
    evidence_bundle JSONB NOT NULL,
    source_commit VARCHAR(64) NOT NULL DEFAULT '',
    analyzer_version VARCHAR(64) NOT NULL DEFAULT '',
    config_snapshot_hash VARCHAR(64) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_decisions_endpoint
    ON endpoint_auth_decisions(task_id, endpoint_id, created_at DESC);

-- 3) 逐物理 LLM 请求记账表(§14.5)
CREATE TABLE IF NOT EXISTS llm_call_attempts (
    id UUID PRIMARY KEY,
    task_id VARCHAR(100) NOT NULL,
    run_id INTEGER,
    endpoint_id INTEGER,
    logical_call_id UUID NOT NULL,
    attempt_no INTEGER NOT NULL,
    agent_role VARCHAR(40) NOT NULL,
    caller VARCHAR(100) NOT NULL,
    provider VARCHAR(40) NOT NULL,
    model VARCHAR(100) NOT NULL,
    provider_request_id VARCHAR(200) NOT NULL DEFAULT '',
    prompt_hash VARCHAR(64) NOT NULL,
    response_hash VARCHAR(64) NOT NULL DEFAULT '',
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    finish_reason VARCHAR(40) NOT NULL DEFAULT '',
    http_status INTEGER,
    error_kind VARCHAR(50) NOT NULL DEFAULT '',
    retriable BOOLEAN NOT NULL DEFAULT FALSE,
    elapsed_ms INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_llm_call_attempts_task ON llm_call_attempts(task_id, created_at);

-- 4) endpoints 鉴权决策摘要字段(§5.2)
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_analysis_state VARCHAR(20) NOT NULL DEFAULT 'incomplete';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_mode VARCHAR(20) NOT NULL DEFAULT 'none';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_reason_code VARCHAR(64) NOT NULL DEFAULT 'analysis_not_completed';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_evidence_grade VARCHAR(20) NOT NULL DEFAULT 'none';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_decision_source VARCHAR(40) NOT NULL DEFAULT 'default_unauth';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_decision_id UUID REFERENCES endpoint_auth_decisions(id) ON DELETE SET NULL;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_analyzer_version VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_source_commit VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_analyzed_at TIMESTAMPTZ;

-- tasks 任务级执行租约 fencing(§17.5)
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS execution_epoch BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS lease_token UUID;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS cancel_requested_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS hard_deadline_at TIMESTAMPTZ;

-- endpoint_audit_task attempt fencing(§17.4)
ALTER TABLE endpoint_audit_task ADD COLUMN IF NOT EXISTS attempt_id UUID;
ALTER TABLE endpoint_audit_task ADD COLUMN IF NOT EXISTS lease_token UUID;
ALTER TABLE endpoint_audit_task ADD COLUMN IF NOT EXISTS heartbeat_at TIMESTAMPTZ;

-- 5) 历史 auth 安全降级(§22.1):先快照原始状态到决策表(可审计),再投影 unauth。
-- 所有历史 auth 都视为 legacy 未验证,除非具有 V2 完整证据(version='auth_evidence_v2')。
INSERT INTO endpoint_auth_decisions (
    id, task_id, endpoint_id, auth_status, analysis_state, auth_mode,
    reason_code, decision_source, evidence_grade, evidence_version, evidence_bundle
)
SELECT
    gen_random_uuid(),
    e.task_id,
    e.id,
    'unauth'::auth_status_enum,
    'incomplete',
    'conditional',
    'legacy_unverified',
    'migration_safety_projection',
    'none',
    'legacy_snapshot',
    jsonb_build_object(
        'version', 'legacy_snapshot',
        'legacy_auth_status', 'auth',
        'legacy_auth_type', COALESCE(e.auth_type, ''),
        'legacy_auth_methods', COALESCE(e.auth_methods, '[]'::jsonb),
        'legacy_auth_evidence', COALESCE(e.auth_evidence, '{}'::jsonb)
    )
FROM endpoints e
WHERE e.auth_status::text = 'auth'
  AND (
      e.auth_evidence IS NULL
      OR e.auth_evidence->>'version' IS DISTINCT FROM 'auth_evidence_v2'
  );

UPDATE endpoints
SET auth_status = 'unauth',
    auth_analysis_state = 'incomplete',
    auth_mode = 'conditional',
    auth_reason_code = 'legacy_unverified',
    auth_evidence_grade = 'none',
    auth_decision_source = 'migration_safety_projection'
WHERE auth_status::text = 'auth'
  AND (
      auth_evidence IS NULL
      OR auth_evidence->>'version' IS DISTINCT FROM 'auth_evidence_v2'
  );

-- 6) auth 证明硬约束(§5.2):auth 必须同时满足 proved+mandatory+complete+decision 引用,
-- 否则数据库层直接拒绝写入。必须在历史降级之后添加。
ALTER TABLE endpoints DROP CONSTRAINT IF EXISTS ck_endpoint_auth_proof;
ALTER TABLE endpoints ADD CONSTRAINT ck_endpoint_auth_proof CHECK (
    auth_status::text = 'unauth'
    OR (
        auth_analysis_state = 'proved'
        AND auth_mode = 'mandatory'
        AND auth_evidence_grade = 'complete'
        AND auth_decision_id IS NOT NULL
    )
);
