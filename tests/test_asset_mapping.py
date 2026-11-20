"""资产测绘 Agent 测试。"""

import json
from unittest.mock import MagicMock

import pytest

from agents.asset_mapping_agent import AssetMappingAgent, build_llm_discovery_prompt
from agents.recon_common import (
    EndpointData,
    endpoint_discovery_to_params,
    endpoint_discovery_upsert_sql,
    merge_endpoints,
    parse_endpoints_from_route_map,
)
from core.llm import LLMResponse, Message


class TestParseEndpoints:
    def test_parse_list(self):
        data = [
            {"method": "GET", "path": "/api/users", "controller": "UserController",
             "function": "list", "file_path": "UserController.java", "start_line": 10},
            {"method": "POST", "path": "/api/login", "controller": "AuthController",
             "function": "login", "file_path": "AuthController.java"},
        ]
        eps = parse_endpoints_from_route_map(data)
        assert len(eps) == 2
        assert eps[0].http_method == "GET"
        assert eps[0].path == "/api/users"

    def test_parse_json_string(self):
        data = json.dumps([{"method": "get", "path": "/health"}])
        eps = parse_endpoints_from_route_map(data)
        assert len(eps) == 1
        assert eps[0].http_method == "GET"

    def test_parse_empty(self):
        assert parse_endpoints_from_route_map([]) == []
        assert parse_endpoints_from_route_map("not json") == []
        assert parse_endpoints_from_route_map({}) == []


class TestMergeEndpoints:
    def test_dedupe(self):
        existing = [EndpointData(http_method="GET", path="/a")]
        new = [
            EndpointData(http_method="GET", path="/a"),
            EndpointData(http_method="POST", path="/b"),
        ]
        merged = merge_endpoints(existing, new)
        assert len(merged) == 2
        assert merged[1].path == "/b"


class TestDiscoveryDBParams:
    def test_discovery_params_no_auth(self):
        ep = EndpointData(
            http_method="GET", path="/api/users", controller="Ctrl",
            function_name="list", file_path="Ctrl.java", start_line=10,
            auth_status="auth", auth_type="JWT",
        )
        params = endpoint_discovery_to_params("task_1", ep)
        assert "auth_status" not in params
        assert params["http_method"] == "GET"

    def test_discovery_upsert_sql(self):
        sql = endpoint_discovery_upsert_sql()
        assert "ON CONFLICT" in sql
        assert "auth_status" not in sql


class TestLLMDiscoveryPrompt:
    def test_prompt_supports_java_php_python_without_changing_contract(self):
        p = build_llm_discovery_prompt([EndpointData(http_method="GET", path="/x")])
        assert "Java" in p
        assert "PHP" in p
        assert "Python" in p
        assert "非穷举" in p
        for field in ("path", "method", "controller", "function", "file_path", "start_line"):
            assert field in p
        assert "JSON 数组" in p
        assert "作为 Final Answer" not in p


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


class TestAssetMappingAgentFlow:
    @pytest.mark.asyncio
    async def test_full_scan_route_map(self):
        from core.tools.base import ToolResult
        route_data = [
            {"method": "GET", "path": "/api/users", "controller": "UserController",
             "function": "list", "file_path": "UserController.java"},
        ]

        class MockRouteMapTool:
            name = "route_map"
            description = "mock"
            parameters_schema = {}
            async def execute(self, **kwargs):
                return ToolResult(success=True, data=route_data)

        llm = _mock_llm_with_responses(['Final Answer: []'])
        agent = AssetMappingAgent(
            llm=llm, task_id="t1", repo_path="/repo", repo_name="repo",
            tools={"route_map": MockRouteMapTool()},
        )
        eps = await agent.run(mode="full_scan")
        assert len(eps) == 1
        assert eps[0].path == "/api/users"

    @pytest.mark.asyncio
    async def test_completion_merges_route_map(self):
        from core.tools.base import ToolResult
        existing = [EndpointData(http_method="GET", path="/from-db")]

        class MockRouteMapTool:
            name = "route_map"
            description = "mock"
            parameters_schema = {}
            async def execute(self, **kwargs):
                return ToolResult(success=True, data=[
                    {"method": "GET", "path": "/from-db"},
                    {"method": "POST", "path": "/new-one"},
                ])

        llm = _mock_llm_with_responses(['Final Answer: []'])
        agent = AssetMappingAgent(
            llm=llm, task_id="t1", repo_path="/repo",
            tools={"route_map": MockRouteMapTool()},
            existing_endpoints=existing,
        )
        eps = await agent.run(mode="completion")
        assert len(eps) == 2
        paths = {e.path for e in eps}
        assert "/from-db" in paths and "/new-one" in paths

    @pytest.mark.asyncio
    async def test_restricted_filters_targets(self):
        from core.tools.base import ToolResult

        class MockRouteMapTool:
            name = "route_map"
            description = "mock"
            parameters_schema = {}
            async def execute(self, **kwargs):
                return ToolResult(success=True, data=[
                    {"method": "GET", "path": "/api/login"},
                    {"method": "GET", "path": "/api/other"},
                ])

        llm = _mock_llm_with_responses(['Final Answer: []'])
        agent = AssetMappingAgent(
            llm=llm, task_id="t1", repo_path="/repo",
            tools={"route_map": MockRouteMapTool()},
            task_attrs={"target_interfaces": ["/api/login"]},
        )
        eps = await agent.run(mode="restricted")
        assert len(eps) == 1
        assert eps[0].path == "/api/login"

    @pytest.mark.asyncio
    async def test_llm_supplement_merges_dedupe(self):
        existing = [EndpointData(http_method="GET", path="/spring")]
        llm_resp = json.dumps([
            {"method": "GET", "path": "/spring"},
            {"method": "GET", "path": "/servlet/foo", "controller": "FooServlet"},
        ])
        llm = _mock_llm_with_responses([f"Final Answer: {llm_resp}"])
        agent = AssetMappingAgent(llm=llm, task_id="t1", repo_path="/repo")
        merged = await agent.run_llm_discovery_supplement(existing)
        assert len(merged) == 2
        assert merged[1].path == "/servlet/foo"


class TestAssetMappingAgentIdentity:
    def test_role_is_asset_mapping(self):
        agent = AssetMappingAgent(llm=MagicMock(), task_id="t1", repo_path="/repo")
        assert agent.role == "asset_mapping"
