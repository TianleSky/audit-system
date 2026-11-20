-- Migration 0016: agent_artifacts table for unified I/O contract (P2-1)
DO $migration$
BEGIN
    CREATE TABLE IF NOT EXISTS agent_artifacts (
        id UUID PRIMARY KEY,
        task_id VARCHAR(100) NOT NULL,
        phase VARCHAR(50) NOT NULL,
        agent VARCHAR(50) NOT NULL,
        artifact_type VARCHAR(50) NOT NULL,
        artifact_key VARCHAR(200) NOT NULL DEFAULT '',
        status VARCHAR(30) NOT NULL,
        schema_version VARCHAR(30) NOT NULL DEFAULT 'agent_io_v1',
        result_json JSONB NOT NULL DEFAULT '{}'::jsonb,
        evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
        errors JSONB NOT NULL DEFAULT '[]'::jsonb,
        quality_flags JSONB NOT NULL DEFAULT '[]'::jsonb,
        next_action VARCHAR(50) NOT NULL DEFAULT 'continue',
        consumable_by JSONB NOT NULL DEFAULT '[]'::jsonb,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_agent_artifacts_task_phase
        ON agent_artifacts(task_id, phase);

    CREATE INDEX IF NOT EXISTS idx_agent_artifacts_task_type
        ON agent_artifacts(task_id, artifact_type);

    CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_artifact_key
        ON agent_artifacts(task_id, phase, agent, artifact_type, artifact_key);
END $migration$;
