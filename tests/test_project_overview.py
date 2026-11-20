"""ProjectOverview / MainAgent 单元测试。"""

from __future__ import annotations

import json
import uuid

import pytest
from sqlalchemy import text

from agents.main_agent import (
    MainAgent,
    parse_overview_result,
    persist_project_overview,
    ProjectOverviewResult,
)
from db.migrate import run_migrations
from db.session import get_engine


class _FakeResp:
    class _Msg:
        def __init__(self, c):
            self.content = c
            self.tool_calls = None

    def __init__(self, c):
        self.message = _FakeResp._Msg(c)
        self.input_tokens = 10
        self.output_tokens = 20
        self.finish_reason = "stop"


class _FakeLLM:
    def __init__(self, content=None, raise_exc=False):
        self._content = content
        self._raise = raise_exc
        self.called = False

    async def chat(self, **kwargs):
        self.called = True
        if self._raise:
            raise RuntimeError("boom")
        return _FakeResp(self._content)


def test_parse_overview_filters_hallucinated_endpoint_ids():
    text = json.dumps({
        "project_type_desc": "后台系统",
        "main_modules": ["用户"],
        "tech_frameworks": ["Spring"],
        "business_domain": "电商",
        "summary": "概述",
        "function_summaries": [
            {
                "function_tag": "用户管理",
                "module_tag": "user",
                "endpoint_ids": [1, 2, 99, 100],
                "description": "用户相关",
            },
            {
                "function_tag": "订单管理",
                "module_tag": "order",
                "endpoint_ids": [3],
                "description": "订单相关",
            },
        ],
    })
    result = parse_overview_result(text, valid_endpoint_ids={1, 2, 3})
    assert result.project_type_desc == "后台系统"
    assert len(result.function_summaries) == 2
    assert result.function_summaries[0]["endpoint_ids"] == [1, 2]
    assert result.function_summaries[1]["endpoint_ids"] == [3]
    assert set(result.endpoint_tags.keys()) == {1, 2, 3}
    assert result.endpoint_tags[1]["function_tag"] == "用户管理"
    assert result.endpoint_tags[1]["module_tag"] == "user"
    assert result.endpoint_tags[1]["asset_note"] == ""
    assert 99 not in result.endpoint_tags
    assert 100 not in result.endpoint_tags


@pytest.mark.asyncio
async def test_run_project_overview_empty_endpoints_skip_llm():
    llm = _FakeLLM(content="{}")
    agent = MainAgent(llm=llm, task_id="t1")
    out = await agent.run_project_overview(
        intent=None, repo_info=None, endpoints=[], security_profile=None,
    )
    assert llm.called is False
    assert out == ProjectOverviewResult()


@pytest.mark.asyncio
async def test_run_project_overview_mock_llm_success():
    content = json.dumps({
        "project_type_desc": "Spring Boot 后台",
        "main_modules": ["用户模块"],
        "tech_frameworks": ["Spring Boot"],
        "business_domain": "管理后台",
        "summary": "整体概述",
        "function_summaries": [
            {
                "function_tag": "用户管理",
                "module_tag": "user",
                "endpoint_ids": [10, 11],
                "description": "用户接口",
            },
        ],
    })
    llm = _FakeLLM(content=content)
    agent = MainAgent(llm=llm, task_id="t1")
    endpoints = [
        {"id": 10, "http_method": "GET", "path": "/api/user", "controller": "UserCtrl", "function_name": "list"},
        {"id": 11, "http_method": "POST", "path": "/api/user", "controller": "UserCtrl", "function_name": "create"},
    ]
    out = await agent.run_project_overview(
        intent=None, repo_info=None, endpoints=endpoints,
        security_profile={"tech_stack": ["Spring Boot"]},
    )
    assert llm.called is True
    assert out.project_type_desc == "Spring Boot 后台"
    assert out.main_modules == ["用户模块"]
    assert out.tech_frameworks == ["Spring Boot"]
    assert out.business_domain == "管理后台"
    assert out.summary == "整体概述"
    assert len(out.function_summaries) == 1
    assert out.function_summaries[0]["endpoint_ids"] == [10, 11]
    assert set(out.endpoint_tags.keys()) == {10, 11}


@pytest.mark.asyncio
async def test_run_project_overview_llm_failure_fallback():
    llm = _FakeLLM(raise_exc=True)
    agent = MainAgent(llm=llm, task_id="t1")
    endpoints = [{"id": 1, "http_method": "GET", "path": "/a"}]
    out = await agent.run_project_overview(
        intent=None, repo_info=None, endpoints=endpoints, security_profile=None,
    )
    assert "共 1 个接口" in out.summary
    assert out.function_summaries == []
    assert out.endpoint_tags == {}


@pytest.mark.asyncio
async def test_run_project_overview_emits_llm_request_event(monkeypatch):
    events: list[dict] = []

    async def _capture(event_type, message="", phase=None, metadata=None, agent_name="", **kwargs):
        events.append({"event_type": event_type, "agent_name": agent_name})

    monkeypatch.setattr("core.agent_base.emit_event", _capture)

    content = json.dumps({
        "project_type_desc": "后台",
        "summary": "概述",
        "function_summaries": [],
    })
    llm = _FakeLLM(content=content)
    agent = MainAgent(llm=llm, task_id="t1")
    endpoints = [{"id": 1, "http_method": "GET", "path": "/a"}]
    await agent.run_project_overview(
        intent=None, repo_info=None, endpoints=endpoints, security_profile=None,
    )

    assert any(e["event_type"] == "llm_request" and e["agent_name"] == "main" for e in events)


async def _db_reachable() -> bool:
    try:
        engine = get_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


@pytest.mark.asyncio
async def test_persist_project_overview():
    if not await _db_reachable():
        pytest.skip("PostgreSQL 不可达")

    engine = get_engine()
    await run_migrations(engine)

    task_id = str(uuid.uuid4())
    async with engine.begin() as conn:
        await conn.execute(text(
            "INSERT INTO tasks (id, repo_path, repo_type, audit_mode) "
            "VALUES (:id, '/tmp', 'local', 'full_project')"
        ), {"id": task_id})
        await conn.execute(text(
            "INSERT INTO endpoints (task_id, http_method, path) VALUES "
            "(:tid, 'GET', '/a'), (:tid, 'POST', '/b')"
        ), {"tid": task_id})
        rows = (await conn.execute(text(
            "SELECT id FROM endpoints WHERE task_id = :tid ORDER BY id"
        ), {"tid": task_id})).fetchall()
        eid1, eid2 = rows[0][0], rows[1][0]

    result = ProjectOverviewResult(
        project_type_desc="测试项目",
        main_modules=["模块A"],
        tech_frameworks=["Spring"],
        business_domain="测试域",
        summary="测试摘要",
        function_summaries=[{
            "function_tag": "用户管理",
            "module_tag": "user",
            "endpoint_ids": [eid1, eid2],
            "description": "用户接口",
        }],
        endpoint_tags={
            eid1: {"function_tag": "用户管理", "module_tag": "user", "asset_note": ""},
            eid2: {"function_tag": "用户管理", "module_tag": "user", "asset_note": ""},
        },
    )
    await persist_project_overview(task_id, result)

    async with engine.connect() as conn:
        ov = (await conn.execute(text(
            "SELECT project_type_desc, summary FROM project_overview WHERE task_id = :tid"
        ), {"tid": task_id})).first()
        assert ov is not None
        assert ov[0] == "测试项目"
        assert ov[1] == "测试摘要"

        iface = (await conn.execute(text(
            "SELECT function_tag, endpoint_ids FROM interface_summary WHERE task_id = :tid"
        ), {"tid": task_id})).first()
        assert iface is not None
        assert iface[0] == "用户管理"

        tags = (await conn.execute(text(
            "SELECT function_tag, module_tag FROM endpoints WHERE task_id = :tid ORDER BY id"
        ), {"tid": task_id})).fetchall()
        assert all(t[0] == "用户管理" and t[1] == "user" for t in tags)

    async with engine.begin() as conn:
        await conn.execute(text("DELETE FROM tasks WHERE id = :id"), {"id": task_id})
