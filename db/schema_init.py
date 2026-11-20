"""数据库 schema 初始化:CREATE TYPE + 建表 + 约束 + 索引 + 部分唯一索引。

对应文档 §5。PostgreSQL ENUM 用原生 CREATE TYPE 强制,应用层 pydantic 双重校验。
使用原生 DDL 而非 ORM create_all,确保 ENUM/部分唯一索引/ON DELETE 行为精确。
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from db.enums import ENUM_TYPE_MAP

# ENUM 创建语句(顺序:被依赖的先建)
ENUM_DDL = "\n".join(
    f"CREATE TYPE {type_name} AS ENUM ({', '.join(repr(m.value) for m in enum_cls)});"
    if False else  # 占位,实际用下面
    ""
    for enum_cls, type_name in ENUM_TYPE_MAP.items()
)


def enum_create_sql() -> list[str]:
    """生成所有 CREATE TYPE 语句。"""
    stmts = []
    for enum_cls, type_name in ENUM_TYPE_MAP.items():
        values = ", ".join(f"'{m.value}'" for m in enum_cls)
        stmts.append(f"CREATE TYPE {type_name} AS ENUM ({values});")
    return stmts


# 表结构 DDL(与 ORM 模型一致,精确控制约束)
TABLE_DDL = [
    # report_templates 先建(tasks 外键引用它)
    """
    CREATE TABLE IF NOT EXISTS report_templates (
        id SERIAL PRIMARY KEY,
        template_key VARCHAR(100) NOT NULL,
        name VARCHAR(200) NOT NULL DEFAULT '',
        format report_format_enum NOT NULL DEFAULT 'markdown',
        engine VARCHAR(50) NOT NULL DEFAULT 'jinja2',
        body TEXT NOT NULL DEFAULT '',
        variables_schema JSONB,
        is_default BOOLEAN NOT NULL DEFAULT FALSE,
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT uq_template_key UNIQUE (template_key)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS tasks (
        id VARCHAR(36) PRIMARY KEY,
        repo_path TEXT NOT NULL,
        repo_type repo_type_enum NOT NULL,
        audit_mode audit_mode_enum NOT NULL,
        project_type VARCHAR(10) NOT NULL DEFAULT 'toc',
        is_public BOOLEAN NOT NULL DEFAULT TRUE,
        has_auth BOOLEAN NOT NULL DEFAULT FALSE,
        target_interfaces JSONB NOT NULL DEFAULT '[]'::jsonb,
        vuln_types JSONB NOT NULL DEFAULT '[]'::jsonb,
        gateway_auth gateway_auth_status NOT NULL DEFAULT 'unknown',
        audit_plan JSONB,
        report_template_id INTEGER REFERENCES report_templates(id) ON DELETE SET NULL,
        max_iterations INTEGER NOT NULL DEFAULT 2000,
        timeout_seconds INTEGER NOT NULL DEFAULT 7200,
        hard_deadline_seconds INTEGER NOT NULL DEFAULT 28800,
        max_endpoints INTEGER NOT NULL DEFAULT 5000,
        max_llm_calls INTEGER NOT NULL DEFAULT 100000,
        max_tool_calls INTEGER NOT NULL DEFAULT 500000,
        max_tool_calls_per_endpoint INTEGER NOT NULL DEFAULT 2000,
        max_cost_cents INTEGER NOT NULL DEFAULT 500000,
        status task_status_enum NOT NULL DEFAULT 'pending',
        current_phase VARCHAR(20),
        failed_phase VARCHAR(20),
        last_successful_phase VARCHAR(20),
        lease_owner VARCHAR(100),
        lease_expires_at TIMESTAMPTZ,
        worker_heartbeat_at TIMESTAMPTZ,
        event_sequence BIGINT NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS endpoints (
        id SERIAL PRIMARY KEY,
        task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        http_method VARCHAR(10) NOT NULL,
        path VARCHAR(500) NOT NULL,
        controller VARCHAR(300) NOT NULL DEFAULT '',
        function_name VARCHAR(300) NOT NULL DEFAULT '',
        file_path TEXT NOT NULL DEFAULT '',
        start_line INTEGER,
        end_line INTEGER,
        auth_status auth_status_enum NOT NULL DEFAULT 'unauth',
        auth_type VARCHAR(100) NOT NULL DEFAULT '',
        auth_methods JSONB DEFAULT '[]'::jsonb,
        auth_evidence JSONB,
        inputs JSONB DEFAULT '[]'::jsonb,
        outputs JSONB,
        security_annotations JSONB DEFAULT '[]'::jsonb,
        auth_reflection_status reflection_status_enum,
        auth_reflection_feedback JSONB,
        description TEXT NOT NULL DEFAULT '',
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT uq_endpoint_task_method_path UNIQUE (task_id, http_method, path)
    );
    CREATE INDEX IF NOT EXISTS idx_endpoints_task ON endpoints(task_id);
    """,
    """
    CREATE TABLE IF NOT EXISTS security_profile (
        id SERIAL PRIMARY KEY,
        task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        auth_framework VARCHAR(200) NOT NULL DEFAULT '',
        auth_mechanism VARCHAR(200) NOT NULL DEFAULT '',
        auth_methods JSONB DEFAULT '[]'::jsonb,
        tech_stack JSONB DEFAULT '[]'::jsonb,
        has_global_input_filter BOOLEAN NOT NULL DEFAULT FALSE,
        has_global_output_filter BOOLEAN NOT NULL DEFAULT FALSE,
        input_filter_conclusion JSONB,
        output_filter_conclusion JSONB,
        summary TEXT NOT NULL DEFAULT '',
        reflection_status reflection_status_enum,
        reflection_feedback JSONB,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT uq_security_profile_task UNIQUE (task_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS vulnerabilities (
        id VARCHAR(36) PRIMARY KEY,
        task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
        vuln_type VARCHAR(100) NOT NULL,
        vuln_name TEXT NOT NULL DEFAULT '',
        severity severity_enum NOT NULL DEFAULT 'medium',
        business_description TEXT NOT NULL DEFAULT '',
        description TEXT NOT NULL DEFAULT '',
        proof JSONB DEFAULT '[]'::jsonb,
        exploit_conditions TEXT NOT NULL DEFAULT '',
        poc TEXT NOT NULL DEFAULT '',
        fix_suggestion TEXT NOT NULL DEFAULT '',
        evidence JSONB DEFAULT '[]'::jsonb,
        status vuln_status_enum NOT NULL DEFAULT 'open',
        reflection_status reflection_status_enum,
        reflection_feedback JSONB,
        reflection_verdict reflection_verdict_enum,
        tp_confidence INTEGER NOT NULL DEFAULT 0,
        fp_confidence INTEGER NOT NULL DEFAULT 0,
        false_positive_reason TEXT NOT NULL DEFAULT '',
        confidence_breakdown JSONB,
        boundary_status VARCHAR(32) NOT NULL DEFAULT 'not_applicable',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT uq_vuln_task_endpoint_type UNIQUE (task_id, endpoint_id, vuln_type)
    );
    CREATE INDEX IF NOT EXISTS idx_vuln_task ON vulnerabilities(task_id);
    CREATE INDEX IF NOT EXISTS idx_vuln_endpoint ON vulnerabilities(endpoint_id);
    """,
    """
    CREATE TABLE IF NOT EXISTS reports (
        id SERIAL PRIMARY KEY,
        task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        template_id INTEGER REFERENCES report_templates(id) ON DELETE SET NULL,
        format report_format_enum NOT NULL DEFAULT 'markdown',
        content TEXT NOT NULL DEFAULT '',
        generated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS agent_runs (
        id SERIAL PRIMARY KEY,
        task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        agent_role agent_role_enum NOT NULL,
        parent_run_id INTEGER REFERENCES agent_runs(id) ON DELETE CASCADE,
        endpoint_id INTEGER REFERENCES endpoints(id) ON DELETE CASCADE,
        target_type reflection_target_type_enum,
        target_id VARCHAR(36),
        rounds INTEGER NOT NULL DEFAULT 0,
        token_usage INTEGER NOT NULL DEFAULT 0,
        status agent_run_status_enum NOT NULL DEFAULT 'created',
        error_msg TEXT NOT NULL DEFAULT '',
        started_at TIMESTAMPTZ,
        finished_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS idx_agent_runs_task ON agent_runs(task_id);
    """,
    """
    CREATE TABLE IF NOT EXISTS llm_calls (
        id SERIAL PRIMARY KEY,
        task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        agent_role agent_role_enum NOT NULL,
        run_id INTEGER REFERENCES agent_runs(id) ON DELETE CASCADE,
        endpoint_id INTEGER,
        model VARCHAR(100) NOT NULL DEFAULT '',
        input_tokens INTEGER NOT NULL DEFAULT 0,
        output_tokens INTEGER NOT NULL DEFAULT 0,
        elapsed_ms INTEGER NOT NULL DEFAULT 0,
        caller VARCHAR(100) NOT NULL DEFAULT '',
        is_error BOOLEAN NOT NULL DEFAULT FALSE,
        error TEXT NOT NULL DEFAULT '',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_llm_calls_task ON llm_calls(task_id);
    """,
    """
    CREATE TABLE IF NOT EXISTS agent_events (
        id UUID PRIMARY KEY,
        task_id VARCHAR(36) NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        sequence BIGINT NOT NULL,
        event_type VARCHAR(50) NOT NULL,
        agent_name agent_name_enum NOT NULL,
        phase phase_enum,
        message TEXT,
        metadata JSONB,
        tool_name VARCHAR(100),
        tool_input JSONB,
        tool_output JSONB,
        tool_duration_ms INTEGER,
        finding_id VARCHAR(36),
        target_type reflection_target_type_enum,
        target_id VARCHAR(36),
        tokens_used INTEGER,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT uq_agent_events_task_seq UNIQUE (task_id, sequence)
    );
    CREATE INDEX IF NOT EXISTS idx_agent_events_task_seq ON agent_events(task_id, sequence);
    CREATE INDEX IF NOT EXISTS idx_agent_events_finding ON agent_events(finding_id) WHERE finding_id IS NOT NULL;
    CREATE INDEX IF NOT EXISTS idx_agent_events_task_phase ON agent_events(task_id, phase) WHERE phase IS NOT NULL;
    """,
    # review_log:复审留痕(append-only,方案 §七/§九/§十二修订)
    """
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
    """,
    """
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
    """,
    """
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
    """,
    # endpoint_auth_decisions:不可变鉴权决策表(V2 §5.3)
    """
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
    """,
    # llm_call_attempts:逐物理 LLM 请求 append-only 记账(V2 §14.5)
    """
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
    """,
]

# ENUM 增补(旧库升级;新库由 enum_create_sql 已含全部值)
ENUM_ALTER_DDL = [
    "ALTER TYPE review_target_type_enum ADD VALUE IF NOT EXISTS 'filter';",
    "ALTER TYPE agent_name_enum ADD VALUE IF NOT EXISTS 'endpoint_auditor';",
    "ALTER TYPE agent_name_enum ADD VALUE IF NOT EXISTS 'asset_mapping';",
    "ALTER TYPE agent_name_enum ADD VALUE IF NOT EXISTS 'arch_audit';",
    "ALTER TYPE agent_name_enum ADD VALUE IF NOT EXISTS 'summary';",
    "ALTER TYPE vuln_status_enum ADD VALUE IF NOT EXISTS 'deferred';",
    "ALTER TYPE task_status_enum ADD VALUE IF NOT EXISTS 'degraded';",
]

# vulnerabilities 终审字段(方案 §十二),幂等 ADD COLUMN
ALTER_DDL = [
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS maturity vuln_maturity_enum NOT NULL DEFAULT 'stable';",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS vuln_name TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS business_description TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS proof JSONB DEFAULT '[]'::jsonb;",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS exploit_conditions TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS poc TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS fix_suggestion TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS original_severity severity_enum;",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS final_severity severity_enum;",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS evidence_grade evidence_grade_enum;",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sensitive_data_impact BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS business_impact TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS risk_adjustment_reason TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS tp_confidence INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS fp_confidence INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS false_positive_reason TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS confidence_breakdown JSONB;",
    # 任务自动退避重试(7x24 自愈):stuck/failed 达最大次数前自动重排队
    "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS retry_count INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS max_retries INTEGER NOT NULL DEFAULT 2;",
    "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS next_retry_at TIMESTAMPTZ;",
    "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS target_interfaces JSONB NOT NULL DEFAULT '[]'::jsonb;",
    "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS gateway_auth gateway_auth_status NOT NULL DEFAULT 'unknown';",
    # 架构后复审字段(方案 §九)
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_review_status VARCHAR(30);",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_effective BOOLEAN;",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_bypass_risk BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_review_reason TEXT;",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_review_evidence JSONB;",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_review_evidence_grade VARCHAR(20);",
    "ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS filter_review_status VARCHAR(30);",
    "ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS filter_effective BOOLEAN;",
    "ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS filter_scope JSONB;",
    "ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS filter_review_reason TEXT;",
    "ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS filter_review_evidence JSONB;",
    "ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS filter_review_evidence_grade VARCHAR(20);",
    # ?????????(?? ???)
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS max_final_risk_level VARCHAR(20);",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS has_confirmed_vulnerability BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS has_sensitive_data_leak BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS has_access_control_risk BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS has_quality_issue BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS final_review_status VARCHAR(30);",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS final_review_summary TEXT NOT NULL DEFAULT '';",
    # ???????????(?? ???)
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS risk_adjustment_evidence JSONB;",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS quality_issue_flag BOOLEAN NOT NULL DEFAULT FALSE;",
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS quality_issue_reason TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS security_annotations JSONB DEFAULT '[]'::jsonb;",
    "UPDATE endpoints SET auth_status = 'unauth' WHERE auth_status::text NOT IN ('auth', 'unauth');",
    "ALTER TABLE endpoints ALTER COLUMN auth_status SET DEFAULT 'unauth';",
    "ALTER TABLE endpoints DROP CONSTRAINT IF EXISTS ck_endpoints_auth_status_two_state;",
    "ALTER TABLE endpoints ADD CONSTRAINT ck_endpoints_auth_status_two_state CHECK (auth_status::text IN ('auth', 'unauth'));",
    "ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS auth_methods JSONB DEFAULT '[]'::jsonb;",
    # ── V2 鉴权决策摘要字段(§5.2,旧库幂等增列)──
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_analysis_state VARCHAR(20) NOT NULL DEFAULT 'incomplete';",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_mode VARCHAR(20) NOT NULL DEFAULT 'none';",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_reason_code VARCHAR(64) NOT NULL DEFAULT 'analysis_not_completed';",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_evidence_grade VARCHAR(20) NOT NULL DEFAULT 'none';",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_decision_source VARCHAR(40) NOT NULL DEFAULT 'default_unauth';",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_decision_id UUID REFERENCES endpoint_auth_decisions(id) ON DELETE SET NULL;",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_analyzer_version VARCHAR(64) NOT NULL DEFAULT '';",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_source_commit VARCHAR(64) NOT NULL DEFAULT '';",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS auth_analyzed_at TIMESTAMPTZ;",
    # ── V2 任务级执行租约 fencing(§17.5)──
    "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS execution_epoch BIGINT NOT NULL DEFAULT 0;",
    "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS lease_token UUID;",
    "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS cancel_requested_at TIMESTAMPTZ;",
    "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS hard_deadline_at TIMESTAMPTZ;",
    # ── V2 子任务 attempt fencing(§17.4)──
    "ALTER TABLE endpoint_audit_task ADD COLUMN IF NOT EXISTS attempt_id UUID;",
    "ALTER TABLE endpoint_audit_task ADD COLUMN IF NOT EXISTS lease_token UUID;",
    "ALTER TABLE endpoint_audit_task ADD COLUMN IF NOT EXISTS heartbeat_at TIMESTAMPTZ;",
    # ── auth 证明硬约束(§5.2):auth 必须被完整证明,否则 DB 层拒绝写入 ──
    "ALTER TABLE endpoints DROP CONSTRAINT IF EXISTS ck_endpoint_auth_proof;",
    "ALTER TABLE endpoints ADD CONSTRAINT ck_endpoint_auth_proof CHECK ("
    "auth_status::text = 'unauth' OR ("
    "auth_analysis_state = 'proved' AND auth_mode = 'mandatory' "
    "AND auth_evidence_grade = 'complete' AND auth_decision_id IS NOT NULL));",
]

# 默认模板部分唯一索引(全局唯一 is_default=true)
POST_INDEX_DDL = [
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_default_template "
    "ON report_templates(is_default) WHERE is_default = TRUE;",
    "CREATE INDEX IF NOT EXISTS idx_blackboard_task ON blackboard_facts(task_id);",
]

# vulnerabilities evidence 去重函数(§5 D1,upsert 时合并+去重+截断)
DEDUPE_FUNCTION_DDL = """
CREATE OR REPLACE FUNCTION dedupe_and_cap_evidence(existing JSONB, incoming JSONB, cap INTEGER)
RETURNS JSONB AS $$
DECLARE
    merged JSONB;
    seen text[];
    result JSONB := '[]'::jsonb;
    item JSONB;
    h text;
BEGIN
    merged := existing || incoming;
    FOR item IN SELECT jsonb_array_elements(merged)
    LOOP
        h := item->>'evidence_hash';
        IF h IS NULL OR NOT (h = ANY(seen)) THEN
            IF h IS NOT NULL THEN seen := array_append(seen, h); END IF;
            result := result || jsonb_build_array(item);
            EXIT WHEN jsonb_array_length(result) >= cap;
        END IF;
    END LOOP;
    RETURN result;
END;
$$ LANGUAGE plpgsql IMMUTABLE;
"""

# review_log append-only 保护:禁止 UPDATE / DELETE(方案 §七 复审留痕不可篡改)
REVIEW_LOG_GUARD_DDL = """
CREATE OR REPLACE FUNCTION review_log_append_only() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'review_log is append-only: % not allowed', TG_OP;
END;
$$ LANGUAGE plpgsql;
"""

REVIEW_LOG_GUARD_TRIGGER = [
    "DROP TRIGGER IF EXISTS trg_review_log_no_update ON review_log;",
    "CREATE TRIGGER trg_review_log_no_update "
    "BEFORE UPDATE OR DELETE ON review_log "
    "FOR EACH ROW EXECUTE FUNCTION review_log_append_only();",
]


async def init_schema(engine: AsyncEngine) -> None:
    """创建所有 ENUM TYPE + 表 + 索引。幂等,可对已存在的库重复执行。

    CREATE TYPE 无 IF NOT EXISTS,已存在会报错;在同一事务里报错会污染整个事务
    (asyncpg InFailedSQLTransactionError)。因此每条 CREATE TYPE 用 SAVEPOINT 包裹,
    单条失败只回滚该 savepoint,不影响后续 DDL——这样对旧库/新库都能安全重跑。
    """
    async with engine.begin() as conn:
        # ENUM:逐条 savepoint,已存在则回滚该 savepoint 继续
        for stmt in enum_create_sql():
            try:
                async with conn.begin_nested():
                    await conn.execute(text(stmt))
            except Exception:
                pass  # TYPE 已存在
        # 表
        for stmt in TABLE_DDL:
            for s in stmt.strip().split(";"):
                s = s.strip()
                if s:
                    await conn.execute(text(s))
        # ENUM 增补值(旧库升级;savepoint 防重复)
        for stmt in ENUM_ALTER_DDL:
            try:
                async with conn.begin_nested():
                    await conn.execute(text(stmt))
            except Exception:
                pass
        # 幂等增列(旧库升级)
        for stmt in ALTER_DDL:
            await conn.execute(text(stmt))
        for stmt in POST_INDEX_DDL:
            await conn.execute(text(stmt))
        # evidence 去重函数
        await conn.execute(text(DEDUPE_FUNCTION_DDL))
        # review_log append-only 保护(函数 + 触发器)
        await conn.execute(text(REVIEW_LOG_GUARD_DDL))
        for stmt in REVIEW_LOG_GUARD_TRIGGER:
            await conn.execute(text(stmt))


async def drop_all_enums(engine: AsyncEngine) -> None:
    """测试用:删除所有 ENUM TYPE(需先 DROP 表)。"""
    async with engine.begin() as conn:
        for type_name in ENUM_TYPE_MAP.values():
            try:
                await conn.execute(text(f"DROP TYPE IF EXISTS {type_name} CASCADE"))
            except Exception:
                pass
