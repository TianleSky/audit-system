"""架构审计 Agent 测试。"""

import json
from unittest.mock import MagicMock

import pytest

from agents.arch_audit_agent import (
    ArchAuditAgent,
    build_auth_scan_prompt,
    build_phase3_prompt,
)
from agents.prompt_safety import UNTRUSTED_CODE_NOTICE
from agents.recon_common import (
    EndpointData,
    SecurityProfileData,
    dicts_to_endpoints,
    endpoint_to_params,
    endpoint_upsert_sql,
    merge_auth_into_endpoints,
    parse_auth_results,
    parse_security_profile,
    profile_to_params,
    security_profile_upsert_sql,
)
from core.llm import LLMResponse, Message


class TestPrompts:
    def test_auth_scan_prompt(self):
        p = build_auth_scan_prompt([EndpointData(http_method="GET", path="/x")])
        assert "阶段2a" in p
        assert "接口列表" not in p

    def test_auth_scan_prompt_supports_java_php_python(self):
        p = build_auth_scan_prompt([EndpointData(http_method="GET", path="/x")])
        assert "Java" in p
        assert "PHP" in p
        assert "Python" in p
        assert "非穷举" in p

    def test_auth_scan_prompt_method_security_not_java_only(self):
        p = build_auth_scan_prompt([EndpointData(http_method="GET", path="/x")])
        assert "不限于 Java 注解机制" in p

    def test_auth_scan_prompt_ignores_gateway_auth(self):
        p = build_auth_scan_prompt(
            [EndpointData(http_method="GET", path="/x")],
            task_attrs={"project_type": "toc", "is_public": True, "gateway_auth": "authenticated"},
        )
        assert "gateway_auth" not in p
        assert "网关鉴权" not in p

    def test_phase3_prompt(self):
        p = build_phase3_prompt()
        assert "has_global_input_filter" in p and "tech_stack" in p

    def test_phase3_prompt_supports_java_php_python(self):
        p = build_phase3_prompt()
        assert "Java" in p
        assert "PHP" in p
        assert "Python" in p
        assert "非穷举" in p

    def test_phase3_prompt_with_hints(self):
        p = build_phase3_prompt({"spring-boot": "2.7"})
        assert "spring-boot" in p

    def test_system_prompt_supports_three_languages(self):
        agent = ArchAuditAgent(llm=MagicMock(), task_id="t1")
        system_text = "".join(m.content for m in agent.context.system_messages)
        assert "Java" in system_text
        assert "PHP" in system_text
        assert "Python" in system_text

    def test_phase2b_receives_auth_inventory(self):
        """Phase 2a 清单(含 FastAPI dependency)注入 Phase 2b prompt。"""
        agent = ArchAuditAgent(llm=MagicMock(), task_id="t1")
        agent.auth_scan = {
            "auth_framework": "FastAPI",
            "auth_mechanism": "OAuth2 dependency",
            "method_security_enabled": True,
            "auth_methods_found": [
                {"type": "dependency", "location": "deps.py:10", "is_effective": True}
            ],
            "auth_annotations": [],
            "url_coverage": [],
        }
        agent.endpoints = [EndpointData(http_method="GET", path="/api/items")]
        prompt = agent._build_endpoint_auth_prompt()
        assert "全局鉴权清单" in prompt
        assert "dependency" in prompt
        assert "auth_status" in prompt
        assert "auth|unauth" in prompt


class TestParseAuth:
    def test_parse_valid(self):
        output = json.dumps([
            {"path": "/api/users", "method": "GET", "auth_status": "auth",
             "auth_description": "校验 JWT Bearer Token",
             "auth_type": "JWT", "auth_methods": [{"type": "header"}]},
        ])
        results = parse_auth_results(output)
        assert len(results) == 1
        assert results[0]["auth_status"] == "auth"
        assert results[0]["auth_evidence"]["auth_description"] == "校验 JWT Bearer Token"

    def test_invalid_status_downgrades(self):
        output = json.dumps([{"path": "/x", "method": "GET", "auth_status": "bogus"}])
        results = parse_auth_results(output)
        assert results[0]["auth_status"] == "unauth"


class TestMergeAuth:
    def test_merge(self):
        eps = [
            EndpointData(http_method="GET", path="/api/users"),
            EndpointData(http_method="POST", path="/api/login"),
        ]
        auth = [
            {"method": "GET", "path": "/api/users", "auth_status": "auth", "auth_type": "JWT",
             "auth_description": "校验 JWT Bearer Token"},
            {"method": "POST", "path": "/api/login", "auth_status": "unauth"},
        ]
        merged = merge_auth_into_endpoints(eps, auth)
        assert merged[0].auth_status == "auth"
        assert merged[0].auth_evidence["auth_description"] == "校验 JWT Bearer Token"
        assert merged[1].auth_status == "unauth"


class TestParseProfile:
    def test_parse_valid(self):
        output = json.dumps({
            "auth_framework": "Spring Security",
            "tech_stack": ["spring"],
            "has_global_input_filter": True,
        })
        sp = parse_security_profile(output)
        assert sp is not None
        assert sp.auth_framework == "Spring Security"


class TestDBParams:
    def test_endpoint_params(self):
        ep = EndpointData(
            http_method="GET", path="/api/users", auth_status="auth",
            auth_methods=[{"type": "header"}],
            auth_evidence={"auth_description": "校验登录态 Session", "file_path": "Security.java", "line": 10},
        )
        params = endpoint_to_params("task_1", ep)
        assert params["auth_status"] == "auth"
        assert json.loads(params["auth_methods"]) == [{"type": "header"}]
        assert json.loads(params["auth_evidence"])["auth_description"] == "校验登录态 Session"

    def test_endpoint_params_downgrades_invalid_auth_status(self):
        ep = EndpointData(http_method="GET", path="/legacy", auth_status="unknown")
        params = endpoint_to_params("task_1", ep)
        assert params["auth_status"] == "unauth"

    def test_dicts_to_endpoints_downgrades_invalid_auth_status(self):
        eps = dicts_to_endpoints([
            {"http_method": "GET", "path": "/legacy", "auth_status": "unknown"},
        ])
        assert eps[0].auth_status == "unauth"

    def test_profile_params(self):
        sp = SecurityProfileData(auth_framework="Spring Security", tech_stack=["spring"])
        params = profile_to_params("task_1", sp)
        assert params["auth_framework"] == "Spring Security"

    def test_upsert_sql_contains_on_conflict(self):
        assert "ON CONFLICT" in endpoint_upsert_sql()
        assert "ON CONFLICT" in security_profile_upsert_sql()


def _mock_llm_with_responses(responses):
    calls = {"i": 0}

    async def fake_chat(messages, tools=None, temperature=0.2, max_tokens=16384):
        i = calls["i"]
        calls["i"] += 1
        r = responses[i] if i < len(responses) else responses[-1]
        return LLMResponse(message=Message(role="assistant", content=r),
                           input_tokens=10, output_tokens=20, model="mock")
    mock = MagicMock()
    mock.chat = fake_chat
    return mock


class TestArchAuditAgentFlow:
    @pytest.mark.asyncio
    async def test_phase2_auth(self):
        auth_scan = json.dumps({
            "auth_framework": "jwt", "auth_mechanism": "JWT token",
            "auth_methods_found": [{"type": "jwt", "location": "Interceptor.java:10"}],
            "summary": "JWT auth",
        })
        auth_judge = json.dumps([
            {"path": "/api/users", "method": "GET", "auth_status": "auth", "auth_type": "JWT"},
        ])
        llm = _mock_llm_with_responses([
            f"Final Answer: {auth_scan}",
            f"Final Answer: {auth_judge}",
        ])
        agent = ArchAuditAgent(llm=llm, task_id="t1", repo_path="/repo")
        endpoints = [EndpointData(http_method="GET", path="/api/users")]
        await agent.run_phase2a_auth_scan()
        agent.endpoints = endpoints
        eps = await agent.run_phase2b_endpoint_auth()
        assert eps[0].auth_status == "auth"
        assert eps[0].auth_type == "JWT"

    @pytest.mark.asyncio
    async def test_phase3_filter(self):
        llm = _mock_llm_with_responses([
            "Final Answer: " + json.dumps({
                "auth_framework": "Spring Security", "tech_stack": ["spring"],
                "has_global_input_filter": True, "has_global_output_filter": False,
            }),
        ])
        agent = ArchAuditAgent(llm=llm, task_id="t1", repo_path="/repo")
        sp = await agent.run_phase3_filter()
        assert sp is not None
        assert sp.auth_framework == "Spring Security"

    @pytest.mark.asyncio
    async def test_run_full_arch_audit(self):
        auth_scan = json.dumps({"auth_framework": "none", "auth_methods_found": [], "summary": "no auth"})
        auth_judge = json.dumps([{"path": "/x", "method": "GET", "auth_status": "unauth"}])
        profile_data = json.dumps({
            "auth_framework": "None", "tech_stack": ["spring"],
            "has_global_input_filter": False,
        })
        llm = _mock_llm_with_responses([
            f"Final Answer: {auth_scan}",
            f"Final Answer: {auth_judge}",
            f"Final Answer: {profile_data}",
        ])
        agent = ArchAuditAgent(llm=llm, task_id="t1", repo_path="/repo")
        endpoints = [EndpointData(http_method="GET", path="/x")]
        sp = await agent.run(endpoints)
        assert sp is not None
        assert agent.endpoints[0].auth_status == "unauth"

    @pytest.mark.asyncio
    async def test_phase2b_skipped_without_endpoints(self):
        llm = _mock_llm_with_responses([])
        agent = ArchAuditAgent(llm=llm, task_id="t1", repo_path="/repo")
        eps = await agent.run_phase2b_endpoint_auth()
        assert eps == []


class TestPromptSafety:
    def test_system_prompt_contains_untrusted_notice(self):
        agent = ArchAuditAgent(llm=MagicMock(), task_id="t1")
        system_text = "".join(m.content for m in agent.context.system_messages)
        assert "【安全隔离声明】" in system_text
        assert UNTRUSTED_CODE_NOTICE in system_text


class TestArchAuditAgentIdentity:
    def test_role_is_arch_audit(self):
        agent = ArchAuditAgent(llm=MagicMock(), task_id="t1")
        assert agent.role == "arch_audit"
