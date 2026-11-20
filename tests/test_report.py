"""M9 报告生成 Agent 测试。"""

import json
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from agents.report_agent import (
    ReportAgent,
    ReportOutput,
    select_template,
    report_insert_sql,
    report_cleanup_sql,
)
from core.llm import LLMResponse, Message
from core.report_renderer import (
    ReportContext,
    SEED_TEMPLATES,
    build_report_context,
    render_template,
    _queue_summary,
    _severity_icon,
    _verdict_label,
)


# ── report_context 组装 ──

class TestReportContext:
    def test_build_with_data(self):
        task = {"repo_path": "/repo", "audit_mode": "full_project", "project_type": "toc"}
        endpoints = [
            {"id": 1, "http_method": "GET", "path": "/api/users",
             "auth_status": "auth", "controller": "Ctrl", "function_name": "list",
             "file_path": "Ctrl.java", "start_line": 10, "end_line": 20},
            {"id": 2, "http_method": "POST", "path": "/api/login",
             "auth_status": "unauth", "controller": "Auth", "function_name": "login",
             "file_path": "Auth.java", "start_line": 5, "end_line": 15},
        ]
        vulns = [
            {"id": "v1", "endpoint_id": 1, "vuln_type": "sqli", "severity": "high",
             "status": "open", "reflection_verdict": "agree",
             "evidence": [{"file_path": "Dao.java", "line": 45, "code_snippet": "exec", "taint_flow": "id->exec"}]},
            {"id": "v2", "endpoint_id": 1, "vuln_type": "idor", "severity": "medium",
             "status": "open", "reflection_verdict": "disagree_keep",
             "reflection_feedback": {"suggestion": "建议复核"}},
            {"id": "v3", "endpoint_id": 2, "vuln_type": "xss", "severity": "low",
             "status": "false_positive", "reflection_verdict": None},
        ]
        sp = {"auth_framework": "Spring Security", "tech_stack": ["spring", "jwt"],
              "has_global_input_filter": True, "has_global_output_filter": False,
              "summary": "有 XSS 过滤"}

        ctx = build_report_context(task, endpoints, vulns, sp)
        assert ctx.task["repo_path"] == "/repo"
        assert len(ctx.endpoints) == 2
        # 漏洞按 endpoint 分组
        assert len(ctx.endpoints[0]["vulnerabilities"]) == 2
        assert len(ctx.endpoints[1]["vulnerabilities"]) == 1
        # 摘要
        assert ctx.summary["total_endpoints"] == 2
        assert ctx.summary["total_vulnerabilities"] == 3
        assert ctx.summary["by_severity"]["high"] == 1
        assert ctx.summary["by_vuln_type"]["sqli"] == 1
        assert ctx.summary["reflection"]["agree"] == 1

    def test_build_empty(self):
        ctx = build_report_context({}, [], [], None)
        assert ctx.summary["total_endpoints"] == 0
        assert ctx.summary["total_vulnerabilities"] == 0
        assert ctx.endpoints == []


# ── 过滤器 ──

class TestFilters:
    def test_severity_icon(self):
        assert _severity_icon("critical") != _severity_icon("low")
        assert _severity_icon("bogus") == "⚪"

    def test_verdict_label(self):
        assert "确认" in _verdict_label("agree")
        assert "修正" in _verdict_label("disagree_modify")
        assert "争议" in _verdict_label("disagree_keep")
        assert "未反思" in _verdict_label(None)


# ── 模板渲染 ──

class TestRender:
    def test_render_default(self):
        ctx = build_report_context(
            {"repo_path": "/r", "audit_mode": "full_project", "project_type": "toc"},
            [{"id": 1, "http_method": "GET", "path": "/x", "auth_status": "auth",
              "controller": "C", "function_name": "f", "file_path": "C.java",
              "start_line": 1, "end_line": 5, "vulnerabilities": []}],
            [],
            {"auth_framework": "Spring", "tech_stack": ["spring"],
             "has_global_input_filter": True, "has_global_output_filter": False, "summary": ""},
        )
        tpl = SEED_TEMPLATES["default"]["body"]
        content = render_template(tpl, ctx)
        assert "/r" in content
        assert "GET /x" in content
        assert "Spring" in content
        assert "有" in content  # has_global_input_filter

    def test_render_with_vulns(self):
        ctx = build_report_context(
            {"repo_path": "/r"},
            [{"id": 1, "http_method": "POST", "path": "/api", "auth_status": "unauth",
              "controller": "C", "function_name": "f", "file_path": "C.java",
              "start_line": 1, "end_line": 5}],
            [{"id": "v1", "endpoint_id": 1, "vuln_type": "sqli", "severity": "high",
              "vuln_name": "SQL注入", "business_description": "用户查询接口",
              "description": "用户查询接口存在 SQL 注入",
              "proof": [{"file_path": "D.java", "line": 10, "code_snippet": "exec", "explanation": "拼接 SQL"}],
              "exploit_conditions": "伪造 id 参数",
              "poc": "GET /api?id=1' OR '1'='1",
              "fix_suggestion": "使用参数化查询",
              "status": "open", "reflection_verdict": "agree",
              "evidence": [{"file_path": "D.java", "line": 10, "code_snippet": "exec", "taint_flow": "t"}]}],
            None,
        )
        content = render_template(SEED_TEMPLATES["default"]["body"], ctx)
        assert "SQL注入" in content
        assert "漏洞POC" in content
        assert "用户查询接口" in content
        assert "伪造 id 参数" in content
        assert "使用参数化查询" in content
        assert "GET /api" in content
        assert "D.java:10" in content

    def test_render_executive(self):
        ctx = build_report_context(
            {"repo_path": "/r"}, [], [], None,
        )
        content = render_template(SEED_TEMPLATES["executive"]["body"], ctx)
        assert "摘要" in content or "概览" in content

    def test_render_sarif_json(self):
        ctx = build_report_context(
            {"repo_path": "/r"},
            [{"id": 1, "http_method": "GET", "path": "/x", "auth_status": "auth",
              "controller": "C", "function_name": "f", "file_path": "C.java",
              "start_line": 5, "end_line": 10},
             {"id": 2, "http_method": "POST", "path": "/y", "auth_status": "auth",
              "controller": "D", "function_name": "g", "file_path": "src/Quoted\"File.java",
              "start_line": 12, "end_line": 14}],
            [{"id": "v1", "endpoint_id": 1, "vuln_type": "sqli", "severity": "high",
              "status": "open", "description": "SQL injection", "reflection_verdict": None},
             {"id": "v2", "endpoint_id": 2, "vuln_type": "xss", "severity": "medium",
              "vuln_name": "Stored \"XSS\"", "status": "open",
              "description": "line1\nline2 with \"quotes\"", "reflection_verdict": None}],
            None,
        )
        content = render_template(SEED_TEMPLATES["sarif"]["body"], ctx)
        data = json.loads(content)
        assert data["version"] == "2.1.0"
        results = data["runs"][0]["results"]
        assert len(results) == 2
        assert results[1]["message"]["text"] == 'Stored "XSS": line1\nline2 with "quotes"'
        assert results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == 'src/Quoted"File.java'

    def test_render_missing_var_no_crash(self):
        """模板变量缺失不崩溃。"""
        ctx = ReportContext(task={"repo_path": "/r"})
        content = render_template("{{ task.repo_path }} {{ missing_var }}", ctx)
        assert "/r" in content


# ── 模板选择 ──

class TestSelectTemplate:
    def test_task_bound(self):
        templates = [
            {"id": 1, "template_key": "default", "is_default": True, "enabled": True},
            {"id": 2, "template_key": "exec", "is_default": False, "enabled": True},
        ]
        t = select_template(templates, task_template_id=2)
        assert t["template_key"] == "exec"

    def test_fallback_default(self):
        templates = [
            {"id": 1, "template_key": "default", "is_default": True, "enabled": True},
            {"id": 2, "template_key": "exec", "is_default": False, "enabled": True},
        ]
        t = select_template(templates, task_template_id=999)  # 不存在
        assert t["template_key"] == "default"

    def test_disabled_skipped(self):
        templates = [
            {"id": 1, "template_key": "default", "is_default": True, "enabled": False},
            {"id": 2, "template_key": "exec", "is_default": False, "enabled": True},
        ]
        t = select_template(templates, task_template_id=1)  # 禁用 → 回退
        assert t["template_key"] == "exec"

    def test_empty(self):
        assert select_template([], None) is None

    def test_all_disabled(self):
        templates = [{"id": 1, "template_key": "x", "is_default": True, "enabled": False}]
        assert select_template(templates, None) is None


# ── ReportAgent ──

def _mock_llm():
    async def fake_chat(messages, **kw):
        return LLMResponse(message=Message(role="assistant", content="ok"),
                           model="mock")
    mock = MagicMock()
    mock.chat = fake_chat
    return mock


class TestReportAgent:
    @pytest.mark.asyncio
    async def test_generate(self):
        llm = _mock_llm()
        agent = ReportAgent(llm=llm, task_id="t1")
        task = {"repo_path": "/r", "audit_mode": "full_project", "project_type": "toc"}
        endpoints = [{"id": 1, "http_method": "GET", "path": "/x", "auth_status": "auth",
                      "controller": "C", "function_name": "f", "file_path": "C.java",
                      "start_line": 1, "end_line": 5}]
        output = await agent.generate(task, endpoints, [], None,
                                       template=SEED_TEMPLATES["default"])
        assert output is not None
        assert "/r" in output.content
        assert output.format == "markdown"

    @pytest.mark.asyncio
    async def test_generate_no_template(self):
        llm = _mock_llm()
        agent = ReportAgent(llm=llm, task_id="t1")
        output = await agent.generate({}, [], [], None, template=None)
        assert output is None

    @pytest.mark.asyncio
    async def test_generate_from_db_data(self):
        llm = _mock_llm()
        agent = ReportAgent(llm=llm, task_id="t1")
        task = {"repo_path": "/r", "report_template_id": None}
        endpoints = [{"id": 1, "http_method": "GET", "path": "/x", "auth_status": "auth",
                      "controller": "C", "function_name": "f", "file_path": "C.java",
                      "start_line": 1, "end_line": 5}]
        templates = [{"id": 1, **SEED_TEMPLATES["default"]}]
        output = await agent.generate_from_db_data(task, endpoints, [], None, templates)
        assert output is not None
        assert output.template_key == "default"

    @pytest.mark.asyncio
    async def test_generate_from_db_does_not_write_report_finding(self, monkeypatch):
        class Result:
            def __init__(self, rows=None):
                self._rows = rows or []

            def first(self):
                return self._rows[0] if self._rows else None

            def fetchall(self):
                return self._rows

        class FakeSession:
            def __init__(self):
                self.sql = []

            async def execute(self, stmt, params=None):
                sql = str(stmt)
                self.sql.append(sql)
                assert "report_finding" not in sql
                if "FROM tasks WHERE id = :tid" in sql:
                    return Result([
                        (
                            "t1", "/r", "full_project", "toc", True, False,
                            "unknown", {}, None,
                        )
                    ])
                return Result([])

        fake = FakeSession()

        @asynccontextmanager
        async def fake_scope():
            yield fake

        monkeypatch.setattr("db.session.session_scope", fake_scope)
        llm = _mock_llm()
        agent = ReportAgent(llm=llm, task_id="t1")
        output = await agent.generate_from_db(
            "t1",
            [{"id": 1, **SEED_TEMPLATES["default"]}],
        )

        assert output is not None
        assert output.template_key == "default"
        assert all("report_finding" not in sql for sql in fake.sql)

    @pytest.mark.asyncio
    async def test_generate_from_db_loads_final_review_fields(self, monkeypatch):
        class Result:
            def __init__(self, rows=None):
                self._rows = rows or []

            def first(self):
                return self._rows[0] if self._rows else None

            def fetchall(self):
                return self._rows

        class FakeSession:
            async def execute(self, stmt, params=None):
                sql = str(stmt)
                assert "report_finding" not in sql
                if "FROM tasks WHERE id = :tid" in sql:
                    return Result([
                        (
                            "t1", "/r", "full_project", "toc", True, False,
                            "unknown", {}, None,
                        )
                    ])
                if "FROM endpoints WHERE task_id = :tid" in sql:
                    return Result([
                        (
                            7, "GET", "/api/users", "UserCtrl", "list",
                            "Ctrl.java", 10, 20,
                            "auth", "jwt", '["jwt"]', '{"rule":"auth"}',
                            '[{"name":"id"}]', '{"json":true}', "list users",
                            True, False, "confirmed", "high", True, True,
                            False, True, "completed", "review summary",
                        )
                    ])
                if "FROM vulnerabilities WHERE task_id = :tid" in sql:
                    return Result([
                        (
                            "v1", 7, "sqli", "medium", "SQL injection",
                            "user search", "unsafe query", "[]", "id param",
                            "", "use parameters", "[]", "confirmed",
                            "confirmed", '{"suggestion":"ok"}',
                            "high", "medium", "complete", "stable",
                            True, "business impact text",
                            "risk reason text", '[{"file_path":"Dao.java","line":42}]',
                            True, "quality reason text", "disagree_modify",
                            91, 4, "not fp", '{"metric_scores":{"sink":95}}',
                        )
                    ])
                return Result([])

        fake = FakeSession()

        @asynccontextmanager
        async def fake_scope():
            yield fake

        monkeypatch.setattr("db.session.session_scope", fake_scope)
        llm = _mock_llm()
        agent = ReportAgent(llm=llm, task_id="t1")

        output = await agent.generate_from_db(
            "t1",
            [{"id": 1, **SEED_TEMPLATES["default"]}],
        )

        assert output is not None
        assert "Ctrl.java:10-20" in output.content
        assert "review summary" in output.content
        assert "证据等级: complete" in output.content
        assert "等级调整: medium -> high" in output.content
        assert "置信度: TP 91 / FP 4" in output.content
        assert "risk reason text" in output.content
        assert "business impact text" in output.content
        assert "quality reason text" in output.content

    def test_export_to_file(self, tmp_path):
        llm = _mock_llm()
        agent = ReportAgent(llm=llm, task_id="t1")
        output = ReportOutput(content="# Report", format="markdown")
        fpath = agent.export_to_file(output, str(tmp_path))
        assert Path(fpath).exists()
        assert Path(fpath).read_text(encoding="utf-8") == "# Report"

    def test_insert_sql(self):
        sql = report_insert_sql()
        assert "INSERT INTO reports" in sql

    def test_cleanup_sql(self):
        sql = report_cleanup_sql()
        assert "DELETE FROM reports" in sql


# ── 种子模板完整性 ──

class TestSeedTemplates:
    def test_default_is_default(self):
        assert SEED_TEMPLATES["default"]["is_default"] is True

    def test_all_have_body(self):
        for key, tpl in SEED_TEMPLATES.items():
            assert tpl["body"], f"{key} 缺 body"
            assert tpl["format"] in ("markdown", "html", "json")
            assert tpl["engine"] == "jinja2"

    def test_sarif_is_json(self):
        assert SEED_TEMPLATES["sarif"]["format"] == "json"

    def test_all_renderable(self):
        """种子模板都能渲染(空数据不崩)。"""
        ctx = build_report_context({"repo_path": "/r"}, [], [], None)
        for key, tpl in SEED_TEMPLATES.items():
            content = render_template(tpl["body"], ctx)
            assert content  # 非空


# ?? ??????:??? ?????? ??

class TestSummarySection15:
    def test_summary_has_section15_fields(self):
        """_build_summary ???? ??? ???????"""
        from core.report_renderer import _build_summary
        summary = _build_summary([], [])
        required = {
            "total_endpoints", "audited_endpoints", "total_vulnerabilities",
            "confirmed_count", "false_positive_count", "deferred_count",
            "by_severity", "by_vuln_type", "by_status", "reflection",
            "unauth_endpoints", "ineffective_auth_endpoints", "bypass_endpoints",
            "sensitive_leak_endpoints", "quality_issue_endpoints",
            "access_control_risk_endpoints", "experimental_results",
            "experimental_count",
        }
        assert required <= set(summary.keys()), f"missing: {required - set(summary.keys())}"

    def test_summary_counts_confirmed_false_positive_deferred(self):
        """? status ????/??/??????"""
        from core.report_renderer import _build_summary
        vulns = [
            {"status": "confirmed", "vuln_type": "sqli", "severity": "high"},
            {"status": "confirmed", "vuln_type": "xss", "severity": "medium"},
            {"status": "false_positive", "vuln_type": "idor", "severity": "high"},
            {"status": "deferred", "vuln_type": "rce", "severity": "critical"},
        ]
        summary = _build_summary(vulns, [])
        assert summary["confirmed_count"] == 2
        assert summary["false_positive_count"] == 1
        assert summary["deferred_count"] == 1

    def test_summary_endpoint_auth_risk_counts(self):
        """???/????/????????"""
        from core.report_renderer import _build_summary
        endpoints = [
            {"auth_status": "unauth", "auth_effective": False, "auth_bypass_risk": True},
            {"auth_status": "auth", "auth_effective": False, "auth_bypass_risk": False},
            {"auth_status": "auth", "auth_effective": True, "auth_bypass_risk": False},
        ]
        summary = _build_summary([], endpoints)
        assert summary["unauth_endpoints"] == 1
        assert summary["ineffective_auth_endpoints"] == 2
        assert summary["bypass_endpoints"] == 1

    def test_summary_sensitive_leak_and_quality_issue(self):
        """?????? + ?????????"""
        from core.report_renderer import _build_summary
        endpoints = [
            {"has_sensitive_data_leak": True, "has_quality_issue": False},
            {"has_sensitive_data_leak": False, "has_quality_issue": True},
            {"has_sensitive_data_leak": True, "has_quality_issue": True},
        ]
        summary = _build_summary([], endpoints)
        assert summary["sensitive_leak_endpoints"] == 2
        assert summary["quality_issue_endpoints"] == 2

    def test_summary_experimental_results_separated(self):
        """??????????????"""
        from core.report_renderer import _build_summary
        vulns = [
            {"vuln_type": "sqli", "severity": "high", "status": "open", "maturity": "stable"},
            {"vuln_type": "business_logic", "severity": "medium", "status": "open", "maturity": "experimental"},
            {"vuln_type": "race_condition", "severity": "low", "status": "open", "maturity": "experimental"},
        ]
        summary = _build_summary(vulns, [])
        assert summary["experimental_count"] == 2
        assert len(summary["experimental_results"]) == 2

    def test_summary_audited_endpoints_count(self):
        """?????? = ? final_review_status ? auth_review_status ????"""
        from core.report_renderer import _build_summary
        endpoints = [
            {"final_review_status": "completed"},
            {"auth_review_status": "confirmed"},
            {},  # ???
        ]
        summary = _build_summary([], endpoints)
        assert summary["audited_endpoints"] == 2

    def test_default_template_renders_section15_fields(self):
        """??????? ??? ??????"""
        from core.report_renderer import build_report_context, render_template, SEED_TEMPLATES
        ctx = build_report_context(
            {"repo_path": "/r", "audit_mode": "full_project", "project_type": "toc"},
            [{"id": 1, "http_method": "GET", "path": "/x", "auth_status": "unauth",
              "auth_effective": False, "auth_bypass_risk": True,
              "has_sensitive_data_leak": True, "has_quality_issue": True,
              "controller": "C", "function_name": "f", "file_path": "C.java",
              "start_line": 1, "end_line": 5}],
            [{"id": "v1", "endpoint_id": 1, "vuln_type": "sqli", "severity": "high",
              "status": "confirmed", "maturity": "stable", "reflection_verdict": "agree",
              "evidence": []}],
            None,
        )
        content = render_template(SEED_TEMPLATES["default"]["body"], ctx)
        assert "1" in content  # confirmed count


# ── M4b 队列统计 ──

class TestQueueSummary:
    def test_queue_summary_with_data(self):
        stats = {
            "counts": {"success": 3, "failed": 1, "pending": 1},
            "failed": [{"endpoint_id": 9, "path": "/a", "error": "boom"}],
        }
        result = _queue_summary(stats)
        assert result["queue_total"] == 5
        assert result["queue_success"] == 3
        assert result["queue_incomplete"] == 2
        assert result["queue_failed"] == 1
        assert len(result["failed_endpoints"]) == 1
        assert result["failed_endpoints"][0]["path"] == "/a"

    def test_queue_summary_none(self):
        result = _queue_summary(None)
        assert result["queue_total"] == 0
        assert result["queue_success"] == 0
        assert result["queue_incomplete"] == 0
        assert result["queue_failed"] == 0
        assert result["failed_endpoints"] == []


class TestBuildReportContextQueueStats:
    def test_with_audit_task_stats(self):
        task = {
            "repo_path": "/r",
            "audit_task_stats": {
                "counts": {"success": 2, "failed": 1, "pending": 1},
                "failed": [{"endpoint_id": 5, "path": "/fail", "error": "timeout"}],
            },
        }
        ctx = build_report_context(task, [], [], None)
        assert ctx.summary["queue_success"] == 2
        assert ctx.summary["queue_failed"] == 1
        assert ctx.summary["queue_total"] == 4
        assert ctx.summary["queue_incomplete"] == 2
        assert len(ctx.summary["failed_endpoints"]) == 1

    def test_without_audit_task_stats(self):
        ctx = build_report_context({"repo_path": "/r"}, [], [], None)
        assert ctx.summary["queue_total"] == 0
        assert ctx.summary["queue_success"] == 0
        assert ctx.summary["queue_failed"] == 0
        assert ctx.summary["queue_incomplete"] == 0
        assert ctx.summary["failed_endpoints"] == []


class TestQueueSummaryTemplate:
    def test_renders_failed_endpoints(self):
        task = {
            "repo_path": "/r", "audit_mode": "full_project", "project_type": "toc",
            "audit_task_stats": {
                "counts": {"success": 1, "failed": 1},
                "failed": [{"endpoint_id": 42, "path": "/broken", "error": "LLM timeout"}],
            },
        }
        ctx = build_report_context(task, [], [], None)
        content = render_template(SEED_TEMPLATES["default"]["body"], ctx)
        assert "未完成/失败接口" in content
        assert "/broken" in content
        assert "LLM timeout" in content
        assert "42" in content

    def test_renders_no_failed_endpoints(self):
        ctx = build_report_context({"repo_path": "/r"}, [], [], None)
        content = render_template(SEED_TEMPLATES["default"]["body"], ctx)
        assert "_无未完成/失败接口_" in content


class TestReportFindingsContext:
    def test_build_context_with_findings_disputes_overview(self):
        task = {
            "repo_path": "/r",
            "report_findings": [
                {
                    "vuln_type": "sqli",
                    "repair_priority": "P1",
                    "business_risk_level": "high",
                    "business_risk_score": 70,
                    "push_fix_ready": True,
                    "push_fix_reason": "就绪",
                    "business_impact_summary": "SQL注入",
                    "affected_business_scope": "GET /x (C.f)",
                    "recommended_fix": "参数化",
                }
            ],
            "disputes": [
                {
                    "dispute_id": "d1",
                    "target_type": "vulnerability",
                    "endpoint_id": 1,
                    "conflict_type": "severity",
                    "required_action": "manual_review",
                    "status": "open",
                }
            ],
            "overview": {
                "business_domain": "电商",
                "project_type_desc": "ToC Web",
                "summary": "项目概览摘要",
            },
        }
        ctx = build_report_context(task, [], [], None)
        assert len(ctx.findings) == 1
        assert ctx.findings[0]["vuln_type"] == "sqli"
        assert len(ctx.disputes) == 1
        assert ctx.overview["business_domain"] == "电商"

    def test_default_template_renders_new_sections(self):
        task = {
            "repo_path": "/r",
            "audit_mode": "full_project",
            "project_type": "toc",
            "report_findings": [
                {
                    "vuln_type": "sqli",
                    "repair_priority": "P1",
                    "business_risk_level": "high",
                    "business_risk_score": 70,
                    "push_fix_ready": True,
                    "push_fix_reason": "就绪",
                    "business_impact_summary": "SQL注入风险",
                    "affected_business_scope": "GET /api (Ctrl.fn)",
                    "recommended_fix": "参数化查询",
                }
            ],
            "disputes": [
                {
                    "dispute_id": "disp-1",
                    "target_type": "vuln",
                    "endpoint_id": 2,
                    "conflict_type": "evidence",
                    "required_action": "retry",
                    "status": "open",
                }
            ],
            "overview": {
                "business_domain": "金融",
                "project_type_desc": "B2B",
                "summary": "核心业务系统",
            },
        }
        ctx = build_report_context(task, [], [], None)
        content = render_template(SEED_TEMPLATES["default"]["body"], ctx)
        assert "项目概览" in content
        assert "金融" in content
        assert "可直接推修漏洞" in content
        assert "参数化查询" in content
        assert "争议 / 待人工复核" in content
        assert "disp-1" in content

    def test_default_template_empty_placeholders(self):
        ctx = build_report_context(
            {"repo_path": "/r", "audit_mode": "full_project", "project_type": "toc"},
            [], [], None,
        )
        content = render_template(SEED_TEMPLATES["default"]["body"], ctx)
        assert "可直接推修漏洞" not in content
        assert "_无争议或待人工复核项_" in content
