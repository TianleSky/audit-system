-- 迁移 0001:复审留痕表 review_log + 终审字段 + 新增 ENUM
-- 对应方案修订:证据完整度(§四)、复审留痕(§七/§九/§十二)、漏洞成熟度(§三)。
-- 幂等:可重复执行。旧库升级或全新库均可用。

BEGIN;

-- ── 新增 ENUM(IF NOT EXISTS 需 PostgreSQL 12+;此处用 DO 块兼容)──
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'evidence_grade_enum') THEN
        CREATE TYPE evidence_grade_enum AS ENUM ('complete', 'partial', 'weak', 'conflict');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'review_stage_enum') THEN
        CREATE TYPE review_stage_enum AS ENUM ('arch_review', 'final_review');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'review_target_type_enum') THEN
        CREATE TYPE review_target_type_enum AS ENUM ('interface', 'auth', 'vulnerability');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'vuln_maturity_enum') THEN
        CREATE TYPE vuln_maturity_enum AS ENUM ('stable', 'experimental');
    END IF;
END$$;

-- ── vulnerabilities 终审字段 ──
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS maturity vuln_maturity_enum NOT NULL DEFAULT 'stable';
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS original_severity severity_enum;
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS final_severity severity_enum;
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS evidence_grade evidence_grade_enum;
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sensitive_data_impact BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS business_impact TEXT NOT NULL DEFAULT '';
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS risk_adjustment_reason TEXT NOT NULL DEFAULT '';

-- ── review_log(append-only)──
CREATE TABLE IF NOT EXISTS review_log (
    id UUID PRIMARY KEY,
    task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    stage review_stage_enum NOT NULL,
    target_type review_target_type_enum NOT NULL,
    target_id VARCHAR(36) NOT NULL,
    endpoint_id INTEGER REFERENCES endpoints(id) ON DELETE CASCADE,
    field_changed VARCHAR(100) NOT NULL DEFAULT '',
    original_value TEXT NOT NULL DEFAULT '',
    revised_value TEXT NOT NULL DEFAULT '',
    verdict VARCHAR(50) NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    evidence_ref JSONB,
    evidence_grade evidence_grade_enum,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_review_log_task ON review_log(task_id);
CREATE INDEX IF NOT EXISTS idx_review_log_target ON review_log(target_type, target_id);
CREATE INDEX IF NOT EXISTS idx_review_log_task_stage ON review_log(task_id, stage);

-- ── append-only 保护:禁止 UPDATE / DELETE ──
CREATE OR REPLACE FUNCTION review_log_append_only() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'review_log is append-only: % not allowed', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_review_log_no_update ON review_log;
CREATE TRIGGER trg_review_log_no_update
    BEFORE UPDATE OR DELETE ON review_log
    FOR EACH ROW EXECUTE FUNCTION review_log_append_only();

COMMIT;
