"""M3 数据库层测试(纯 Python 部分,不依赖真实 PostgreSQL)。"""

import json
from pathlib import Path

import pytest

from db.catalog import (
    VulnCatalog,
    get_catalog,
    load_catalog,
    resolve_task_vuln_catalog,
    validate_audit_plan_types,
)
from db.enums import (
    ENUM_TYPE_MAP,
    AuthStatus,
    Severity,
    TaskStatus,
    VulnStatus,
    coerce_enum,
)
from db.schemas import (
    AuditPlan,
    EvidenceItem,
    compute_evidence_hash,
    validate_jsonb,
)


# ── enums.py ──

class TestEnums:
    def test_auth_status_values(self):
        assert {e.value for e in AuthStatus} == {"auth", "unauth"}

    def test_severity_order_independent(self):
        assert Severity.CRITICAL.value == "critical"

    def test_task_status_completeness(self):
        vals = {e.value for e in TaskStatus}
        assert "recon_running" in vals and "stuck" in vals and "cancelled" in vals
        assert "degraded" in vals

    def test_enum_type_map_covers_all(self):
        # 15 基础 ENUM + 4 复审/证据 ENUM(evidence_grade/review_stage/review_target_type/vuln_maturity)
        # + 3 V2 鉴权决策 ENUM(auth_analysis_state/auth_mode/auth_evidence_grade)
        assert len(ENUM_TYPE_MAP) == 22

    def test_coerce_enum_valid(self):
        assert coerce_enum("high", Severity) == Severity.HIGH
        assert coerce_enum(Severity.LOW, Severity) == Severity.LOW

    def test_coerce_enum_invalid(self):
        assert coerce_enum("bogus", Severity) is None
        assert coerce_enum(None, Severity) is None


# ── schemas.py ──

class TestAuditPlan:
    def test_valid_plan(self):
        p = AuditPlan.model_validate({
            "selected_types": ["sqli", "idor"],
            "skipped_types": [{"type": "deserialization", "reason": "无入口"}],
        })
        assert p.selected_types == ["sqli", "idor"]
        assert p.skipped_types[0].reason == "无入口"

    def test_empty_selected_rejected(self):
        with pytest.raises(Exception):
            AuditPlan.model_validate({"selected_types": []})


class TestEvidenceItem:
    def test_hash_computation_stable(self):
        h1 = compute_evidence_hash("t1", 42, "sqli", "/a.java", 10, "jdbc", "code")
        h2 = compute_evidence_hash("t1", 42, "sqli", "/a.java", 10, "jdbc", "code")
        assert h1 == h2 and len(h1) == 64

    def test_hash_differs_on_whitespace(self):
        # normalized whitespace
        h1 = compute_evidence_hash("t1", 1, "s", "f", 1, "k", "a b")
        h2 = compute_evidence_hash("t1", 1, "s", "f", 1, "k", "a  b")
        assert h1 == h2  # 多空格归一
        h3 = compute_evidence_hash("t1", 1, "s", "f", 1, "k", "ab")
        assert h1 != h3

    def test_evidence_item_requires_hash(self):
        with pytest.raises(Exception):
            EvidenceItem(evidence_hash="short")
        EvidenceItem(evidence_hash="abcdef1234567890", sink_key="k")


class TestValidateJsonb:
    def test_dict_input(self):
        p = validate_jsonb(AuditPlan, {"selected_types": ["sqli"]})
        assert isinstance(p, AuditPlan)

    def test_json_string_input(self):
        p = validate_jsonb(AuditPlan, '{"selected_types": ["sqli"]}')
        assert isinstance(p, AuditPlan)

    def test_invalid_returns_none(self):
        assert validate_jsonb(AuditPlan, {"selected_types": []}) is None
        assert validate_jsonb(AuditPlan, "not json") is None
        assert validate_jsonb(AuditPlan, None) is None


# ── catalog.py ──

class TestCatalog:
    def test_load_seed_catalog(self):
        cat = load_catalog(Path("data/vuln_catalog.json"))
        assert cat.count == 19
        assert cat.has("sqli")
        assert cat.has("csrf")
        assert cat.has("info_leak")
        assert cat.get("sqli").name

    def test_missing_file_returns_empty(self, tmp_path):
        cat = load_catalog(tmp_path / "nope.json")
        assert cat.count == 0
        assert cat.errors

    def test_validate_audit_plan_types(self, monkeypatch):
        cat = load_catalog(Path("data/vuln_catalog.json"))
        import db.catalog as mod
        monkeypatch.setattr(mod, "_catalog", cat)
        valid, invalid = validate_audit_plan_types(["sqli", "idor", "bogus"])
        assert invalid == ["bogus"]
        assert "sqli" in valid

    def test_get_catalog_singleton(self):
        c1 = get_catalog()
        c2 = get_catalog()
        assert c1 is c2

    def test_resolve_task_vuln_catalog_full_when_empty(self):
        full = resolve_task_vuln_catalog()
        assert len(full) == get_catalog().count
        assert all(item["source"] == "catalog" for item in full)

    def test_resolve_task_vuln_catalog_filters_known_types(self):
        selected = resolve_task_vuln_catalog(["sqli", "idor"])
        assert [item["id"] for item in selected] == ["sqli", "idor"]
        assert selected[0]["description"]

    def test_resolve_task_vuln_catalog_passthrough_unknown_types(self):
        selected = resolve_task_vuln_catalog(["payment_bypass"])
        assert len(selected) == 1
        assert selected[0]["id"] == "payment_bypass"
        assert selected[0]["source"] == "user_input"
        assert "用户指定检测目标" in selected[0]["description"]

    def test_resolve_task_vuln_catalog_mixed_known_and_adhoc(self):
        selected = resolve_task_vuln_catalog("SQLI；made_up")
        assert [item["id"] for item in selected] == ["sqli", "made_up"]
        assert selected[0]["source"] == "catalog"
        assert selected[1]["source"] == "user_input"


# ── models.py 导入与结构校验(不需 DB)──

class TestModels:
    def test_import_models(self):
        from db.models import (
            AgentEvent,
            AgentRun,
            Base,
            Endpoint,
            LLMCall,
            Report,
            ReportTemplate,
            SecurityProfile,
            Task,
            Vulnerability,
        )
        assert Task.__tablename__ == "tasks"
        assert "vuln_types" in Task.__table__.c
        assert Endpoint.__tablename__ == "endpoints"
        assert Vulnerability.__tablename__ == "vulnerabilities"
        assert AgentEvent.__tablename__ == "agent_events"

    def test_table_count(self):
        from db.models import Base
        # 核心表(已移除 sink_points)+ contract artifacts + review/blackboard/overview/dispute/endpoint audit tables
        # + V2 鉴权决策表(endpoint_auth_decisions / llm_call_attempts)
        assert len(Base.metadata.tables) == 19
        assert "agent_artifacts" in Base.metadata.tables
        assert "endpoint_auth_decisions" in Base.metadata.tables
        assert "llm_call_attempts" in Base.metadata.tables

    def test_unique_constraints_present(self):
        from db.models import Base
        eps = Base.metadata.tables["endpoints"].constraints
        uqs = [c for c in eps if c.__class__.__name__ == "UniqueConstraint"]
        assert any(
            tuple(c.columns) for c in uqs
        )

    def test_vuln_unique_constraint(self):
        from db.models import Base
        t = Base.metadata.tables["vulnerabilities"]
        uq_cols = []
        for c in t.constraints:
            if c.__class__.__name__ == "UniqueConstraint":
                uq_cols = [col.name for col in c.columns]
        assert uq_cols == ["task_id", "endpoint_id", "vuln_type"]
        for col in (
            "business_description", "exploit_conditions", "fix_suggestion",
            "tp_confidence", "fp_confidence", "false_positive_reason",
            "confidence_breakdown",
        ):
            assert col in t.c


# ── schema_init DDL 生成(不需 DB)──

class TestSchemaInit:
    def test_enum_create_sql_count(self):
        from db.schema_init import enum_create_sql
        stmts = enum_create_sql()
        assert len(stmts) == 22
        assert "auth_status_enum" in stmts[0]

    def test_table_ddl_present(self):
        from db.schema_init import TABLE_DDL
        joined = "\n".join(TABLE_DDL)
        for t in ("tasks", "endpoints", "vulnerabilities", "agent_events",
                  "report_templates", "security_profile",
                  "reports", "agent_runs", "llm_calls", "blackboard_facts"):
            assert f"CREATE TABLE IF NOT EXISTS {t}" in joined

    def test_partial_unique_index_for_default_template(self):
        from db.schema_init import POST_INDEX_DDL
        assert any("WHERE is_default = TRUE" in s for s in POST_INDEX_DDL)

    def test_dedupe_function_ddl(self):
        from db.schema_init import DEDUPE_FUNCTION_DDL
        assert "dedupe_and_cap_evidence" in DEDUPE_FUNCTION_DDL
