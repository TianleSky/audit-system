"""漏洞等级由 LLM 判定 — 回归测试。"""

import json

from agents.audit_context import build_business_data_json, build_task_scope_plan
from agents.endpoint_auditor import (
    EndpointContext,
    Finding,
    build_endpoint_planning_prompt,
    build_endpoint_prompt,
    parse_findings,
)
from agents.severity_rubric import SEVERITY_RUBRIC, display_severity


def test_business_data_excludes_source_code_and_catalog():
    """business_data 不再嵌入 source_code 与 vuln_catalog(源码由 EndpointSourceContext 承载,目录由 planner 独立传入)。"""
    endpoint = {"id": 1, "http_method": "GET", "path": "/api/x", "auth_status": "unauth"}
    catalog = [{"id": "sqli", "name": "SQL Injection", "description": "SQLi"}]
    bdata = build_business_data_json(endpoint, catalog, {})
    assert "source_code" not in bdata
    assert "vuln_catalog" not in bdata
    assert bdata["endpoint"]["path"] == "/api/x"


def test_planning_prompt_has_no_severity_anchor():
    # §8.3:源码不再内联 EndpointContext,由 EndpointSourceContext 承载;
    # planning prompt 不依赖 handler 源码。
    ctx = EndpointContext(method="GET", path="/api/x")
    prompt = build_endpoint_planning_prompt(ctx, [{"id": "sqli", "name": "SQL Injection"}])
    assert "SQL Injection" in prompt
    assert "(high)" not in prompt
    assert "(critical)" not in prompt
    assert "(medium)" not in prompt


def test_audit_prompt_includes_severity_rubric():
    ctx = EndpointContext(
        method="GET",
        path="/api/x",
        business_data={"auth": {"auth_status": "unauth"}},
    )
    prompt = build_endpoint_prompt(ctx, ["sqli"])
    assert "severity_rationale" in prompt
    assert "漏洞等级判定标准" in prompt
    assert SEVERITY_RUBRIC.strip()[:20] in prompt


def test_parse_findings_preserves_llm_severity_and_rationale():
    output = json.dumps({
        "findings": [{
            "vuln_type": "sqli",
            "severity": "critical",
            "severity_rationale": "公网未授权，可读取全表",
            "description": "SQL 注入",
        }],
    })
    findings = parse_findings(output, task_id="t1", endpoint_id=1)
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert findings[0].severity_rationale == "公网未授权，可读取全表"


def test_display_severity_prefers_final_severity():
    f = Finding(vuln_type="sqli", severity="medium", final_severity="high")
    assert display_severity(f) == "high"


def test_build_task_scope_plan_has_no_priority():
    plan = build_task_scope_plan([{"id": "sqli", "name": "SQLi"}])
    assert plan["selected_types"] == ["sqli"]
    assert "priority" not in plan
