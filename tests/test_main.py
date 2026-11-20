"""M10 主 Agent(编排层)测试。"""

import asyncio
import json
import uuid
from unittest.mock import MagicMock

import pytest

from agents.endpoint_auditor import Finding
from orchestration.orchestrator import AuditRunResult, Orchestrator as MainAgent
from orchestration.support.reflection_targets import (
    should_reflect_auth as _should_reflect_auth,
    should_reflect_vuln as _should_reflect_vuln,
    summarize_evidence as _summarize_evidence,
    summarize_finding_evidence as _summarize_finding_evidence,
)
from agents.recon_common import EndpointData, SecurityProfileData
from agents.reflection_agent import ReflectionResult, ReflectionTarget
from agents.report_agent import ReportOutput
from core.agent_base import AgentResult
from core.intent import AuditIntent
from core.llm import LLMResponse, Message


# 鈹€鈹€ mock LLM 鈹€鈹€

def _mock_llm(responses):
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


def _intent_json(**overrides):
    base = {
        "repo_source": "local", "repo_path": "/repo", "audit_mode": "full_project",
        "project_type": "toc", "is_public": True, "has_auth": False,
        "need_report": True, "report_template": "default",
    }
    base.update(overrides)
    return json.dumps(base)


# 鈹€鈹€ mock 子 Agent 工厂 鈹€鈹€

class MockAssetMappingAgent:
    def __init__(self, endpoints=None, success=True, **kwargs):
        self.endpoints = endpoints if endpoints is not None else [
            EndpointData(http_method="GET", path="/api/users", controller="UserController",
                         function_name="list", file_path="UserController.java"),
        ]
        self._success = success
        self.endpoint_id_map = {}

    async def run(self, mode="full_scan"):
        if not self._success:
            raise RuntimeError("asset_mapping boom")
        return self.endpoints


class MockArchAuditAgent:
    def __init__(self, endpoints=None, security_profile=None, success=True, **kwargs):
        self.endpoints = endpoints if endpoints is not None else [
            EndpointData(http_method="GET", path="/api/users", controller="UserController",
                         function_name="list", file_path="UserController.java",
                         auth_status="auth", auth_type="JWT"),
        ]
        self.security_profile = security_profile or SecurityProfileData(
            auth_framework="Spring Security", tech_stack=["spring"],
            has_global_input_filter=True,
        )
        self._success = success
        self.endpoint_id_map = {}

    async def run(self, endpoints, restricted=False):
        if not self._success:
            raise RuntimeError("arch_audit boom")
        self.endpoints = endpoints or self.endpoints
        for ep in self.endpoints:
            if ep.auth_status == "unauth":
                ep.auth_status = "auth"
                ep.auth_type = "JWT"
        return self.security_profile

def _mock_audit_runner(findings=None, audit_plan=None, success=True):
    async def runner(**kwargs):
        f = Finding(
            vuln_type="sqli", severity="high",
            evidence=[{"sink_key": "k", "code_snippet": "c", "file_path": "f", "line": 1}],
        )
        all_findings = findings if findings is not None else [(1, f)]
        plan = audit_plan or {"selected_types": ["sqli"]}
        if not success:
            return AgentResult(
                success=False,
                final_answer="",
                error="audit boom",
                termination_reason="error",
            ), plan, []
        return AgentResult(
            success=True,
            final_answer="ok",
            termination_reason="audit_complete",
        ), plan, all_findings
    return runner


class MockReflectionAgent:
    def __init__(self, results=None, **kwargs):
        self._results = results

    async def reflect_batch(self, targets, audit_plan=None, security_profile=None, handoff=None):
        if self._results is not None:
            return self._results
        return [
            ReflectionResult(target_type=t.target_type, target_id=t.target_id, conclusion="agree")
            for t in targets
        ]


class MockReportAgent:
    def __init__(self, output=None, **kwargs):
        self._output = output

    async def generate_from_db_data(self, task, endpoints, vulns, security_profile, templates):
        if self._output is not None:
            return self._output
        return ReportOutput(content="# 报告", format="markdown", template_key="default")


def _make_agent(llm=None, tmp_path=None, **factory_overrides):
    """构造带 mock 工厂的 MainAgent。repo_path 指向 tmp_path(存在的目录)。"""
    repo_path = str(tmp_path) if tmp_path else "."
    llm = llm or _mock_llm([f"Final Answer: {_intent_json(repo_path=repo_path)}"])
    defaults = dict(
        asset_factory=lambda **kw: MockAssetMappingAgent(),
        arch_factory=lambda **kw: MockArchAuditAgent(),
        audit_runner=_mock_audit_runner(),
        reflection_factory=lambda **kw: MockReflectionAgent(**kw),
        report_factory=lambda **kw: MockReportAgent(**kw),
    )
    defaults.update(factory_overrides)
    return MainAgent(llm=llm, task_id=f"t-{uuid.uuid4().hex[:8]}", **defaults)


# 鈹€鈹€ AuditRunResult 鈹€鈹€

class TestRunResult:
    def test_default(self):
        r = AuditRunResult()
        assert r.success is False
        assert r.endpoints == []
        assert r.findings == []

    def test_add_error(self):
        r = AuditRunResult()
        r.add_error("recon", "boom")
        assert r.phase_errors["recon"] == "boom"


# 鈹€鈹€ 数据转换 鈹€鈹€

class TestEndpointsToDicts:
    def test_assigns_synthetic_ids(self):
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        eps = [EndpointData(http_method="GET", path="/a"), EndpointData(http_method="POST", path="/b")]
        out = agent._endpoints_to_dicts(eps)
        assert [e["id"] for e in out] == [1, 2]
        assert out[0]["http_method"] == "GET"
        assert out[1]["path"] == "/b"

    def test_preserves_auth_fields(self):
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        ep = EndpointData(http_method="GET", path="/x", auth_status="auth", auth_type="JWT",
                          auth_methods=[{"type": "header"}])
        out = agent._endpoints_to_dicts([ep])
        assert out[0]["auth_status"] == "auth"
        assert out[0]["auth_type"] == "JWT"
        assert out[0]["auth_methods"] == [{"type": "header"}]


class TestSecurityProfileToDict:
    def test_none(self):
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        assert agent._security_profile_to_dict(None) is None

    def test_converts(self):
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        sp = SecurityProfileData(auth_framework="Shiro", tech_stack=["shiro", "mybatis"],
                                 has_global_input_filter=True, has_global_output_filter=False)
        d = agent._security_profile_to_dict(sp)
        assert d["auth_framework"] == "Shiro"
        assert d["tech_stack"] == ["shiro", "mybatis"]
        assert d["has_global_input_filter"] is True


# 鈹€鈹€ 接口模式过滤 鈹€鈹€

class TestFilterInterfaceMode:
    def test_full_project_keeps_all(self):
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        intent = AuditIntent(audit_mode="full_project")
        eps = [{"id": 1, "path": "/a"}, {"id": 2, "path": "/b"}]
        assert agent._filter_endpoints_for_interface_mode(eps, intent) == eps

    def test_interface_filters(self):
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        intent = AuditIntent(audit_mode="interface", target_interfaces=["/api/users"])
        eps = [{"id": 1, "path": "/api/users"}, {"id": 2, "path": "/api/login"}]
        out = agent._filter_endpoints_for_interface_mode(eps, intent)
        assert len(out) == 1 and out[0]["path"] == "/api/users"

    def test_interface_wildcard(self):
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        intent = AuditIntent(audit_mode="interface", target_interfaces=["/api/user/*"])
        eps = [{"id": 1, "path": "/api/user/list"}, {"id": 2, "path": "/api/login"}]
        out = agent._filter_endpoints_for_interface_mode(eps, intent)
        assert len(out) == 1 and out[0]["path"] == "/api/user/list"


# 鈹€鈹€ 反思目标构建 鈹€鈹€

class TestBuildAuthTargets:
    def test_no_endpoints_no_profile(self):
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        targets = agent._build_auth_reflection_targets([], None)
        assert targets == []

    def test_global_auth_with_profile(self):
        """security_profile 存在时产 1 auth + 1 filter,不再逐接口。"""
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        eps = [{"id": 1, "path": "/x", "http_method": "GET", "auth_status": "auth"}]
        sp = {"auth_framework": "Spring", "auth_methods": {}, "has_global_input_filter": True}
        targets = agent._build_auth_reflection_targets(eps, sp)
        assert len(targets) == 2
        assert targets[0].target_type == "auth"
        assert targets[0].target_id == "global_auth"
        assert targets[1].target_type == "filter"

    def test_global_auth_without_profile(self):
        """security_profile 缺失但有接口时降级产 1 全局 auth target。"""
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        eps = [{"id": 1, "path": "/x", "http_method": "GET", "auth_status": "auth"}]
        targets = agent._build_auth_reflection_targets(eps, None)
        assert len(targets) == 1
        assert targets[0].target_type == "auth"
        assert targets[0].target_id == "global_auth"


class TestBuildVulnTargets:
    def test_false_positive_skipped(self):
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        f = Finding(vuln_type="sqli", severity="high", status="false_positive")
        targets = agent._build_vuln_reflection_targets([(1, f)], [{"id": 1, "path": "/x"}])
        assert targets == []

    def test_open_included(self):
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        f = Finding(vuln_type="sqli", severity="high", status="open")
        targets = agent._build_vuln_reflection_targets([(1, f)], [{"id": 1, "path": "/x", "http_method": "GET"}])
        assert len(targets) == 1
        assert targets[0].target_type == "vuln"
        assert targets[0].original_conclusion["vuln_type"] == "sqli"


# 鈹€鈹€ findings → vuln 字典 鈹€鈹€

class TestFindingsToVulnDicts:
    def test_merges_endpoint(self):
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        f = Finding(vuln_type="sqli", severity="high", description="注入")
        out = agent._findings_to_vuln_dicts([(1, f)], [{"id": 1, "http_method": "POST", "path": "/api/x"}])
        assert len(out) == 1
        assert out[0]["vuln_type"] == "sqli"
        assert out[0]["method"] == "POST"
        assert out[0]["path"] == "/api/x"

    def test_missing_endpoint(self):
        agent = MainAgent(llm=_mock_llm([]), task_id="t1")
        f = Finding(vuln_type="idor")
        out = agent._findings_to_vuln_dicts([(99, f)], [])
        assert out[0]["path"] == ""


# 鈹€鈹€ 摘要辅助 鈹€鈹€

class TestSummarize:
    def test_evidence_none(self):
        assert _summarize_evidence(None) == ""

    def test_evidence_dict(self):
        s = _summarize_evidence({"rule": "SecurityConfig", "file_path": "Sec.java", "line": 15})
        assert "SecurityConfig" in s and "Sec.java" in s

    def test_finding_evidence_empty(self):
        f = Finding(vuln_type="sqli", description="注入")
        assert _summarize_finding_evidence(f) == "注入"

    def test_finding_evidence_list(self):
        f = Finding(vuln_type="sqli", evidence=[
            {"sink_key": "jdbc", "file_path": "Dao.java", "line": 5, "taint_flow": "id→sink"},
        ])
        s = _summarize_finding_evidence(f)
        assert "jdbc" in s and "Dao.java" in s

    def test_should_reflect_auth(self):
        assert _should_reflect_auth({"auth_status": "unauth"}) is True
        assert _should_reflect_auth({"auth_status": "auth"}) is True

    def test_should_reflect_vuln(self):
        assert _should_reflect_vuln({"status": "false_positive"}) is False
        assert _should_reflect_vuln({"status": "open"}) is True


# 鈹€鈹€ 意图解析 鈹€鈹€

class TestResolveIntent:
    @pytest.mark.asyncio
    async def test_resolve_via_llm(self, tmp_path):
        llm = _mock_llm([f"Final Answer: {_intent_json(repo_path=str(tmp_path), project_type='tob')}"])
        agent = _make_agent(llm=llm, tmp_path=tmp_path)
        intent = await agent.resolve_user_intent("审计这个项目")
        assert intent.project_type == "tob"
        assert intent.repo_path == str(tmp_path)


# 鈹€鈹€ 完整编排(mock 工厂)鈹€鈹€

class TestRunFullAudit:
    @pytest.mark.asyncio
    async def test_happy_path(self, tmp_path):
        agent = _make_agent(tmp_path=tmp_path)
        result = await agent.run_full_audit(f"审计 {tmp_path}")
        assert result.success
        assert result.last_phase == "report"
        assert len(result.endpoints) == 1
        assert result.endpoints[0]["auth_status"] == "auth"
        assert result.security_profile is not None
        assert len(result.findings) == 1
        assert result.findings[0][1].vuln_type == "sqli"
        assert result.report is not None
        assert len(result.reflection_auth) >= 1
        assert len(result.reflection_vuln) == 1
        assert result.phase_errors == {}

    @pytest.mark.asyncio
    async def test_asset_mapping_failure_doesnt_terminate(self, tmp_path):
        agent = _make_agent(
            tmp_path=tmp_path,
            asset_factory=lambda **kw: MockAssetMappingAgent(endpoints=[], success=False),
            arch_factory=lambda **kw: MockArchAuditAgent(endpoints=[], success=False),
        )
        result = await agent.run_full_audit(f"审计 {tmp_path}")
        assert result.success
        assert "asset_mapping" in result.phase_errors
        assert result.endpoints == []

    @pytest.mark.asyncio
    async def test_audit_failure_doesnt_terminate(self, tmp_path):
        agent = _make_agent(
            tmp_path=tmp_path,
            audit_runner=_mock_audit_runner(findings=[], success=False),
        )
        result = await agent.run_full_audit(f"审计 {tmp_path}")
        assert result.success
        assert "audit" in result.phase_errors
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_reflection_disabled_skips(self, tmp_path):
        called = {"reflection": False}

        def ref_factory(**kw):
            called["reflection"] = True
            return MockReflectionAgent(**kw)

        agent = _make_agent(tmp_path=tmp_path, reflection_factory=ref_factory)
        agent._reflection_enabled = False
        result = await agent.run_full_audit(f"审计 {tmp_path}")
        assert result.success
        assert result.reflection_auth == []
        assert result.reflection_vuln == []
        assert called["reflection"] is False

    @pytest.mark.asyncio
    async def test_need_report_false_skips_report(self, tmp_path):
        llm = _mock_llm([f"Final Answer: {_intent_json(repo_path=str(tmp_path), need_report=False)}"])
        report_called = {"v": False}

        def rep_factory(**kw):
            report_called["v"] = True
            return MockReportAgent(**kw)

        agent = _make_agent(llm=llm, tmp_path=tmp_path, report_factory=rep_factory)
        result = await agent.run_full_audit(f"审计 {tmp_path}")
        assert result.success
        assert result.report is None
        assert report_called["v"] is False

    @pytest.mark.asyncio
    async def test_interface_mode_filters_endpoints(self, tmp_path):
        eps = [
            EndpointData(http_method="GET", path="/api/user/login", auth_status="auth"),
            EndpointData(http_method="GET", path="/api/other", auth_status="auth"),
        ]
        llm = _mock_llm([f"Final Answer: {_intent_json(repo_path=str(tmp_path), audit_mode='interface', target_interfaces=['/api/user/login'])}"])
        agent = _make_agent(
            llm=llm, tmp_path=tmp_path,
            asset_factory=lambda **kw: MockAssetMappingAgent(endpoints=eps),
            arch_factory=lambda **kw: MockArchAuditAgent(endpoints=eps),
        )
        result = await agent.run_full_audit(f"审计 /api/user/login {tmp_path}")
        assert result.success
        assert len(result.endpoints) == 1
        assert result.endpoints[0]["path"] == "/api/user/login"

    @pytest.mark.asyncio
    async def test_cancellation_after_recon(self, tmp_path):
        """recon 完成后触发取消 鈫?在 reflection_auth 前返回,last_phase=recon。"""
        state = {"cancel": False}

        def cancel_cb():
            return state["cancel"]

        agent = _make_agent(tmp_path=tmp_path)

        async def patched_dispatch_arch_audit(intent, repo_info, *, restricted=False):
            res = await MainAgent.dispatch_arch_audit(agent, intent, repo_info, restricted=restricted)
            state["cancel"] = True  # 架构审计完成后置取消
            return res

        agent.cancel_callback = cancel_cb
        agent.dispatch_arch_audit = patched_dispatch_arch_audit
        result = await agent.run_full_audit(f"审计 {tmp_path}")
        assert not result.success
        assert result.error == "cancelled"
        assert result.last_phase == "recon"

    @pytest.mark.asyncio
    async def test_progress_callback_invoked(self, tmp_path):
        events = []

        def cb(phase, payload):
            events.append(phase)

        agent = _make_agent(tmp_path=tmp_path)
        agent._progress_callback = cb
        await agent.run_full_audit(f"审计 {tmp_path}")
        assert "intent_parsed" in events
        assert "repo_prepared" in events
        assert "recon_done" in events
        assert "audit_done" in events
        assert "summary_done" in events
        assert "report_done" in events


# 鈹€鈹€ run() 超时兜底 鈹€鈹€

class TestRunWrapper:
    @pytest.mark.asyncio
    async def test_run_returns_agent_result(self, tmp_path):
        agent = _make_agent(tmp_path=tmp_path)
        result = await agent.run(f"审计 {tmp_path}")
        assert isinstance(result, AgentResult)
        assert result.success
        assert result.termination_reason == "orchestration_complete"

    @pytest.mark.asyncio
    async def test_run_timeout(self, tmp_path):
        """prepare_repo 卡住 鈫?wait_for 超时。"""
        agent = _make_agent(tmp_path=tmp_path)
        from core.config import RoleLimits
        agent.limits = RoleLimits(role="main", max_iterations=1, timeout_seconds=1)

        async def slow_prepare(intent):
            await asyncio.sleep(10)
            return None

        agent.prepare_repo = slow_prepare
        result = await agent.run(f"审计 {tmp_path}")
        assert not result.success
        assert result.termination_reason == "timeout"