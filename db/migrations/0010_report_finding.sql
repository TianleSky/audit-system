-- 迁移 0010: 结构化推修 finding report_finding(方案 §十五 打分/推修字段)
DO $migration$
BEGIN
    CREATE TABLE IF NOT EXISTS report_finding (
        id SERIAL PRIMARY KEY,
        task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        vulnerability_id VARCHAR(36) REFERENCES vulnerabilities(id) ON DELETE CASCADE,
        endpoint_id INTEGER,
        vuln_type VARCHAR(100) NOT NULL DEFAULT '',
        business_risk_score INTEGER NOT NULL DEFAULT 0,
        business_risk_level VARCHAR(20) NOT NULL DEFAULT '',
        repair_priority VARCHAR(20) NOT NULL DEFAULT '',
        push_fix_ready BOOLEAN NOT NULL DEFAULT FALSE,
        push_fix_reason TEXT NOT NULL DEFAULT '',
        business_impact_summary TEXT NOT NULL DEFAULT '',
        affected_business_scope TEXT NOT NULL DEFAULT '',
        recommended_fix TEXT NOT NULL DEFAULT '',
        evidence_refs JSONB NOT NULL DEFAULT '[]',
        review_log_refs JSONB NOT NULL DEFAULT '[]',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_report_finding_task ON report_finding(task_id);
END $migration$;
