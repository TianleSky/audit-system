"""phase2b 规则引擎接入(H5.5)测试。"""

import json
import math
from unittest.mock import MagicMock

import pytest

from agents.arch_audit_agent import ArchAuditAgent, _PHASE2B_BATCH_SIZE
from agents.recon_common import EndpointData
from core.config import AgentConfig
from core.llm import LLMResponse, Message


def _auth_scan_with_protect() -> dict:
    return {
        "auth_framework": "Spring Security",
        "auth_methods_found": [{"type": "filter", "location": "SecurityConfig.java:10"}],
        "auth_annotations": [
            {
                "annotation_names": ["PreAuthorize"],
                "enforced_by": "Spring @EnableMethodSecurity",
                "is_effective": True,
                "ineffective_reason": "",
                "evidence": {"file": "SecurityConfig.java", "line": 5},
            }
        ],
        "url_coverage": [
            {
                "mechanism": "SpringSecurity",
                "protect_patterns": ["/api/protected/**"],
                "whitelist_patterns": ["/api/public/**"],
                "is_effective": True,
                "evidence": {"file": "SecurityConfig.java", "line": 42},
            }
        ],
        "method_security_enabled": True,
        "summary": "JWT + method security",
    }


def _mock_llm_recording_prompts(responses: list[str] | None = None):
    """记录每次 run() 收到的 user prompt(首条 user 消息内容)。"""
    prompts: list[str] = []
    calls = {"i": 0}
    responses = responses or []

    async def fake_chat(messages, tools=None, temperature=0.2, max_tokens=16384):
        i = calls["i"]
        calls["i"] += 1
        for m in messages:
            if getattr(m, "role", None) == "user":
                prompts.append(m.content)
                break
        r = responses[i] if i < len(responses) else (
            responses[-1] if responses else "Final Answer: []"
        )
        return LLMResponse(
            message=Message(role="assistant", content=r),
            input_tokens=10,
            output_tokens=20,
            model="mock",
        )

    mock = MagicMock()
    mock.chat = fake_chat
    mock.prompts = prompts
    mock.call_count = lambda: calls["i"]
    return mock


def _patch_rule_engine_flag(monkeypatch, enabled: bool):
    cfg = AgentConfig(auth_rule_engine_enabled=enabled)
    monkeypatch.setattr("agents.arch_audit_agent.get_config", lambda: cfg)


class TestPhase2bRuleEngineEnabled:
    @pytest.mark.asyncio
    async def test_confident_endpoints_skip_llm(self, monkeypatch):
        _patch_rule_engine_flag(monkeypatch, True)
        llm = _mock_llm_recording_prompts()
        agent = ArchAuditAgent(llm=llm, task_id="t1", repo_path="/repo")
        agent.auth_scan = _auth_scan_with_protect()
        agent.endpoints = [
            EndpointData(http_method="GET", path="/api/protected/users"),
        ]
        eps = await agent.run_phase2b_endpoint_auth()
        assert eps[0].auth_status == "auth"
        assert eps[0].auth_type == "URL规则"
        assert llm.call_count() == 0

    @pytest.mark.asyncio
    async def test_llm_only_receives_unknown_endpoints(self, monkeypatch):
        _patch_rule_engine_flag(monkeypatch, True)
        unknown_judge = json.dumps([
            {
                "path": "/api/other",
                "method": "GET",
                "auth_status": "unauth",
                "auth_type": "无",
            }
        ])
        llm = _mock_llm_recording_prompts([f"Final Answer: {unknown_judge}"])
        agent = ArchAuditAgent(llm=llm, task_id="t1", repo_path="/repo")
        agent.auth_scan = _auth_scan_with_protect()
        agent.endpoints = [
            EndpointData(
                http_method="GET",
                path="/api/protected/users",
                controller="UserController",
                function_name="list",
            ),
            EndpointData(
                http_method="GET",
                path="/api/other",
                controller="OtherController",
                function_name="misc",
            ),
        ]
        eps = await agent.run_phase2b_endpoint_auth()
        assert eps[0].auth_status == "auth"
        assert eps[0].auth_type == "URL规则"
        assert eps[1].auth_status == "unauth"
        assert llm.call_count() == 1
        assert "/api/protected/users" not in llm.prompts[0]
        assert "/api/other" in llm.prompts[0]
        assert "OtherController.misc" in llm.prompts[0]

    @pytest.mark.asyncio
    async def test_annotation_confident_without_llm(self, monkeypatch):
        _patch_rule_engine_flag(monkeypatch, True)
        llm = _mock_llm_recording_prompts()
        agent = ArchAuditAgent(llm=llm, task_id="t1", repo_path="/repo")
        agent.auth_scan = _auth_scan_with_protect()
        agent.endpoints = [
            EndpointData(
                http_method="POST",
                path="/api/custom",
                security_annotations=[
                    {"name": "PreAuthorize", "args": "hasRole('USER')",
                     "level": "method", "line": 5},
                ],
            ),
        ]
        eps = await agent.run_phase2b_endpoint_auth()
        assert eps[0].auth_status == "auth"
        assert eps[0].auth_type == "注解"
        assert llm.call_count() == 0


class TestPhase2bRuleEngineDisabled:
    @pytest.mark.asyncio
    async def test_full_endpoints_in_prompt_single_llm_call(self, monkeypatch):
        _patch_rule_engine_flag(monkeypatch, False)
        auth_judge = json.dumps([
            {"path": "/api/a", "method": "GET", "auth_status": "auth", "auth_type": "JWT"},
            {"path": "/api/b", "method": "POST", "auth_status": "unauth"},
        ])
        llm = _mock_llm_recording_prompts([f"Final Answer: {auth_judge}"])
        agent = ArchAuditAgent(llm=llm, task_id="t1", repo_path="/repo")
        agent.auth_scan = _auth_scan_with_protect()
        agent.endpoints = [
            EndpointData(http_method="GET", path="/api/a", controller="A", function_name="get"),
            EndpointData(http_method="POST", path="/api/b", controller="B", function_name="post"),
        ]
        eps = await agent.run_phase2b_endpoint_auth()
        assert llm.call_count() == 1
        prompt = llm.prompts[0]
        assert "/api/a" in prompt
        assert "/api/b" in prompt
        assert eps[0].auth_status == "auth"
        assert eps[1].auth_status == "unauth"


class TestPhase2bBatching:
    @pytest.mark.asyncio
    async def test_multiple_batches_when_unknown_exceeds_batch_size(self, monkeypatch):
        _patch_rule_engine_flag(monkeypatch, True)
        monkeypatch.setattr(
            "agents.arch_audit_agent._PHASE2B_BATCH_SIZE", 10,
        )
        batch_size = 10
        unknown_count = 25
        expected_calls = math.ceil(unknown_count / batch_size)

        responses = [
            f"Final Answer: {json.dumps([{'path': f'/api/u{i}', 'method': 'GET', 'auth_status': 'unknown'}])}"
            for i in range(expected_calls)
        ]
        llm = _mock_llm_recording_prompts(responses)
        agent = ArchAuditAgent(llm=llm, task_id="t1", repo_path="/repo")
        agent.auth_scan = {"auth_framework": "none", "url_coverage": [], "auth_annotations": []}
        agent.endpoints = [
            EndpointData(
                http_method="GET",
                path=f"/api/u{i}",
                controller=f"C{i % 3}",
                function_name=f"f{i}",
            )
            for i in range(unknown_count)
        ]
        await agent.run_phase2b_endpoint_auth()
        assert llm.call_count() == expected_calls

    @pytest.mark.asyncio
    async def test_context_reset_between_batches(self, monkeypatch):
        _patch_rule_engine_flag(monkeypatch, True)
        monkeypatch.setattr(
            "agents.arch_audit_agent._PHASE2B_BATCH_SIZE", 2,
        )
        responses = [
            "Final Answer: " + json.dumps([
                {"path": "/api/u0", "method": "GET", "auth_status": "unknown"},
            ]),
            "Final Answer: " + json.dumps([
                {"path": "/api/u2", "method": "GET", "auth_status": "unknown"},
            ]),
        ]
        llm = _mock_llm_recording_prompts(responses)
        agent = ArchAuditAgent(llm=llm, task_id="t1", repo_path="/repo")
        agent.auth_scan = {"auth_framework": "none"}
        agent.endpoints = [
            EndpointData(http_method="GET", path=f"/api/u{i}", controller="C", function_name=f"f{i}")
            for i in range(4)
        ]
        reset_spy = MagicMock(wraps=agent.context.reset)
        agent.context.reset = reset_spy
        await agent.run_phase2b_endpoint_auth()
        assert reset_spy.call_count == 2
        assert llm.call_count() == 2
        assert "/api/u0" in llm.prompts[0]
        assert "/api/u2" in llm.prompts[1]
        assert "/api/u0" not in llm.prompts[1]

    @pytest.mark.asyncio
    async def test_controller_grouping_preserves_order(self, monkeypatch):
        _patch_rule_engine_flag(monkeypatch, True)
        monkeypatch.setattr(
            "agents.arch_audit_agent._PHASE2B_BATCH_SIZE", 10,
        )
        llm = _mock_llm_recording_prompts(["Final Answer: []"])
        agent = ArchAuditAgent(llm=llm, task_id="t1", repo_path="/repo")
        agent.auth_scan = {"auth_framework": "none"}
        agent.endpoints = [
            EndpointData(http_method="GET", path="/a1", controller="Alpha", function_name="a1"),
            EndpointData(http_method="GET", path="/a2", controller="Alpha", function_name="a2"),
            EndpointData(http_method="GET", path="/b1", controller="Beta", function_name="b1"),
            EndpointData(http_method="GET", path="/a3", controller="Alpha", function_name="a3"),
        ]
        await agent.run_phase2b_endpoint_auth()
        prompt = llm.prompts[0]
        assert prompt.index("Alpha.a1") < prompt.index("Alpha.a2") < prompt.index("Alpha.a3") < prompt.index("Beta.b1")
