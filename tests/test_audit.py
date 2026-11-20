"""M8 漏洞审计 Agent 测试。"""

import asyncio
import json
from unittest.mock import MagicMock

import pytest

from agents.audit_context import (
    build_task_scope_plan,
    build_endpoint_context,
    build_business_data_json,
)
from agents.endpoint_auditor import (
    EndpointAuditor,
    EndpointContext,
    Finding,
    build_endpoint_prompt,
    parse_findings,
    finding_to_params,
    vulnerability_upsert_sql,
)
from core.config import AgentConfig
from core.llm import LLMResponse, Message
from orchestration.stages import audit as audit_stage


# ── 任务级审计范围 ──

class TestTaskScopePlan:
    def test_build_from_catalog(self):
        catalog = [
            {"id": "sqli", "name": "SQL Injection"},
            {"id": "idor", "name": "IDOR"},
        ]
        plan = build_task_scope_plan(catalog)
        assert plan["selected_types"] == ["sqli", "idor"]
        assert "priority" not in plan
        assert plan["skipped_types"] == []

    def test_empty_catalog(self):
        plan = build_task_scope_plan([])
        assert plan["selected_types"] == []


# ── EndpointContext 组装 ──

class TestEndpointContext:
    def test_build_from_gitnexus(self):
        endpoint = {
            "id": 42, "http_method": "POST", "path": "/api/update",
            "auth_status": "auth", "file_path": "Ctrl.java", "start_line": 10, "end_line": 20,
        }
        gctx = {
            "handler_source": "public void update() {}",
            "callee_sources": [{"name": "svc.update", "source": "...", "file_path": "Svc.java"}],
            "inputs": [{"name": "id", "type": "Long"}],
            "direct_callees": ["svc.update"],
        }
        ctx = build_endpoint_context(endpoint, gctx, [])
        assert ctx.endpoint_id == 42
        assert ctx.handler_source == "public void update() {}"
        assert len(ctx.callee_sources) == 1
        assert ctx.inputs == [{"name": "id", "type": "Long"}]

    def test_build_without_gitnexus(self):
        endpoint = {"id": 1, "http_method": "GET", "path": "/x", "auth_status": "unauth",
                    "inputs": [{"name": "q", "type": "String"}]}
        ctx = build_endpoint_context(endpoint, None, [])
        assert ctx.handler_source == ""
        assert ctx.inputs == [{"name": "q", "type": "String"}]



# ── 业务数据整合 ──

class TestBuildBusinessData:
    def test_build_business_data_json(self):
        """build_business_data_json should merge all business context."""
        endpoint = {
            "id": 1, "http_method": "GET", "path": "/api/users",
            "controller": "UserController", "function_name": "list",
            "file_path": "UserController.java", "start_line": 10, "end_line": 20,
            "auth_status": "auth", "auth_type": "JWT",
            "auth_methods": [{"type": "jwt"}],
            "auth_evidence": {"is_effective": True, "task_attrs": {"is_public": True}},
            "inputs": [{"name": "id"}], "outputs": None,
            "description": "list users",
        }
        vuln_catalog = [{"id": "sqli", "name": "SQL Injection"}]
        attrs = {"project_type": "toc", "is_public": True, "has_auth": True}
        bdata = build_business_data_json(endpoint, vuln_catalog, attrs)
        assert bdata["endpoint"]["path"] == "/api/users"
        assert "source_code" not in bdata
        assert bdata["auth"]["auth_status"] == "auth"
        assert bdata["auth"]["is_effective"] is True
        assert "security_profile" not in bdata
        assert "blackboard_hints" not in bdata
        assert "vuln_catalog" not in bdata
        assert bdata["task_attrs"]["project_type"] == "toc"



# ── findings 解析 ──

class TestParseFindings:
    def test_parse_with_evidence(self):
        output = json.dumps({
            "findings": [{
                "vuln_type": "sqli", "severity": "high",
                "evidence": [{
                    "sink_key": "jdbc_execute_query",
                    "code_snippet": 'executeQuery("SELECT" + id)',
                    "file_path": "Dao.java", "line": 45,
                    "taint_flow": "id 参数 → executeQuery 拼接",
                }],
                "vuln_name": "SQL注入",
                "description": "SQL 注入",
                "proof": [{"file_path": "Dao.java", "line": 45, "code_snippet": "executeQuery"}],
                "poc": "GET /api/users?id=1' OR '1'='1",
            }],
        })
        findings = parse_findings(output, task_id="t1", endpoint_id=42)
        assert len(findings) == 1
        assert findings[0].vuln_type == "sqli"
        assert findings[0].vuln_name == "SQL注入"
        assert findings[0].severity == "high"
        assert findings[0].description == "SQL 注入"
        assert findings[0].proof[0]["file_path"] == "Dao.java"
        assert findings[0].poc.startswith("GET /api/users")
        assert len(findings[0].evidence) == 1
        assert findings[0].evidence[0]["evidence_hash"]  # 自动计算
        assert len(findings[0].evidence[0]["evidence_hash"]) == 64

    def test_parse_report_contract_fields_and_derives_evidence(self):
        output = json.dumps({
            "findings": [{
                "接口业务描述": "用户资料更新接口",
                "漏洞名称": "水平越权",
                "漏洞类型": "idor",
                "漏洞等级": "高危",
                "漏洞描述": "普通用户可伪造 userId 修改他人资料",
                "利用条件": "需要普通用户登录并伪造 userId",
                "漏洞证明": [{
                    "source": "请求体字段 userId",
                    "sink": "对象更新",
                    "call_chain": [
                        {"function": "UserController.update", "file": "UserController.java", "line": 42},
                        {"function": "UserService.update", "file": "UserService.java", "line": 88},
                    ],
                    "file_path": "UserService.java",
                    "line": 88,
                    "code_snippet": "userMapper.updateById(userId, dto)",
                    "explanation": "userId 从请求体进入更新逻辑,未校验对象归属",
                }],
                "漏洞POC": "POST /user/update {\"userId\":2}",
                "修复建议": "从登录态取用户 ID,并校验对象归属",
            }],
        }, ensure_ascii=False)
        findings = parse_findings(output, task_id="t1", endpoint_id=42)
        assert len(findings) == 1
        f = findings[0]
        assert f.business_description == "用户资料更新接口"
        assert f.vuln_name == "水平越权"
        assert f.vuln_type == "idor"
        assert f.severity == "high"
        assert f.exploit_conditions == "需要普通用户登录并伪造 userId"
        assert f.fix_suggestion == "从登录态取用户 ID,并校验对象归属"
        assert f.proof[0]["source"] == "请求体字段 userId"
        assert f.proof[0]["sink"] == "对象更新"
        assert f.evidence[0]["source"] == "请求体字段 userId"
        assert f.evidence[0]["sink_key"] == "对象更新"
        assert f.evidence[0]["call_chain"][0]["function"] == "UserController.update"

    def test_parse_chinese_report_fields(self):
        output = json.dumps({
            "findings": [{
                "漏洞类型": "idor",
                "漏洞名称": "水平越权",
                "漏洞等级": "高危",
                "漏洞描述": "用户资料接口直接使用请求中的 userId 查询资料,可越权读取他人信息",
                "漏洞证明": "ProfileController.java:42 直接信任 userId",
                "漏洞POC": "GET /profile?userId=2",
            }],
        }, ensure_ascii=False)
        findings = parse_findings(output)
        assert findings[0].vuln_type == "idor"
        assert findings[0].vuln_name == "水平越权"
        assert findings[0].severity == "high"
        assert "userId" in findings[0].description
        assert findings[0].proof[0]["explanation"]
        assert findings[0].poc == "GET /profile?userId=2"

    def test_parse_empty_findings(self):
        findings = parse_findings('{"findings":[]}')
        assert findings == []

    def test_parse_no_findings_key(self):
        findings = parse_findings('{"other": "data"}')
        assert findings == []

    def test_invalid_severity_downgrades(self):
        output = json.dumps({"findings": [{"vuln_type": "xss", "severity": "bogus"}]})
        findings = parse_findings(output)
        assert findings[0].severity == "medium"

    def test_parse_findings_filters_types_outside_catalog(self):
        output = json.dumps({"findings": [
            {"vuln_type": "sqli", "severity": "high"},
            {"vuln_type": "madeup", "severity": "high"},
        ]})
        findings = parse_findings(output, valid_type_ids={"sqli"})
        assert [f.vuln_type for f in findings] == ["sqli"]

    def test_evidence_hash_stable(self):
        output = json.dumps({"findings": [{
            "vuln_type": "sqli", "evidence": [{
                "sink_key": "k", "code_snippet": "code", "file_path": "f", "line": 1,
            }],
        }]})
        f1 = parse_findings(output, "t1", 42)
        f2 = parse_findings(output, "t1", 42)
        assert f1[0].evidence[0]["evidence_hash"] == f2[0].evidence[0]["evidence_hash"]

    def test_parse_from_text(self):
        output = '结论: {"findings":[{"vuln_type":"idor","severity":"high"}]}'
        findings = parse_findings(output)
        assert len(findings) == 1 and findings[0].vuln_type == "idor"


# ── 入库参数 + SQL ──

class TestFindingDB:
    def test_finding_params(self):
        f = Finding(vuln_type="sqli", severity="high",
                    vuln_name="SQL注入", description="注入描述",
                    business_description="用户查询接口",
                    proof=[{"file_path": "Dao.java", "line": 1}],
                    exploit_conditions="无需鉴权",
                    poc="GET /x?id=1",
                    fix_suggestion="使用参数化查询",
                    evidence=[{"evidence_hash": "abc123def456", "sink_key": "k"}])
        params = finding_to_params("t1", 42, f)
        assert params["task_id"] == "t1"
        assert params["endpoint_id"] == 42
        assert params["vuln_type"] == "sqli"
        assert params["vuln_name"] == "SQL注入"
        assert params["business_description"] == "用户查询接口"
        assert params["description"] == "注入描述"
        assert json.loads(params["proof"])[0]["file_path"] == "Dao.java"
        assert params["exploit_conditions"] == "无需鉴权"
        assert params["poc"] == "GET /x?id=1"
        assert params["fix_suggestion"] == "使用参数化查询"
        assert params["reflection_status"] == "pending"
        assert json.loads(params["evidence"]) == [{"evidence_hash": "abc123def456", "sink_key": "k"}]

    def test_upsert_sql(self):
        sql = vulnerability_upsert_sql()
        assert "ON CONFLICT" in sql
        assert "(task_id, endpoint_id, vuln_type)" in sql
        assert "dedupe_and_cap_evidence" in sql
        assert "vuln_name" in sql
        assert "business_description" in sql
        assert "description" in sql
        assert "proof" in sql
        assert "exploit_conditions" in sql
        assert "poc" in sql
        assert "fix_suggestion" in sql
        assert "evidence_grade = COALESCE" in sql


# ── endpoint prompt ──

class TestEndpointPrompt:
    def test_prompt_contains_source(self):
        from core.source_context import EndpointSourceContext, SourceBlock
        src = EndpointSourceContext(
            status="ready",
            origin="gitnexus",
            handler=SourceBlock(name="handler", kind="handler", depth=0, content="code here"),
        )
        ctx = EndpointContext(method="POST", path="/api/x", source=src,
                              business_data={"auth": {"auth_status": "auth"}})
        prompt = build_endpoint_prompt(ctx, ["sqli"])
        assert "POST /api/x" in prompt
        assert "code here" in prompt
        assert "auth_status" in prompt

    def test_prompt_contains_attrs(self):
        ctx = EndpointContext(method="GET", path="/x",
                              business_data={"task_attrs": {"project_type": "tob"}})
        prompt = build_endpoint_prompt(ctx, ["idor"],
                                        {"project_type": "tob", "is_public": True})
        assert "idor" in prompt


# ── Agent 流程(mock)──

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


@pytest.fixture
def patch_worker_db(monkeypatch):
    """Replace DB-backed worker pool operations with in-memory queue (no PostgreSQL needed)."""
    import asyncio

    queue: asyncio.Queue = asyncio.Queue()
    results: dict[int, str] = {}

    async def fake_ensure(task_id, endpoint_ids):
        for eid in endpoint_ids:
            await queue.put(eid)

    async def fake_claim(task_id, worker_id, *, max_attempts=2, lease_seconds=900):
        try:
            eid = queue.get_nowait()
            return {"id": eid, "endpoint_id": eid, "attempts": 1}
        except asyncio.QueueEmpty:
            return None

    async def fake_success(task_id, endpoint_id, **kwargs):
        results[endpoint_id] = "success"

    async def fake_failed(task_id, endpoint_id, *, error=""):
        results[endpoint_id] = "failed"

    async def fake_retrying(task_id, endpoint_id, *, error="", retry_delay_seconds=10.0):
        results[endpoint_id] = "retrying"

    async def fake_recover(task_id):
        return 0

    monkeypatch.setattr("db.repository.ensure_endpoint_tasks", fake_ensure)
    monkeypatch.setattr("orchestration.endpoint_workers.claim_next_endpoint", fake_claim)
    monkeypatch.setattr("orchestration.endpoint_workers.mark_endpoint_success", fake_success)
    monkeypatch.setattr("orchestration.endpoint_workers.mark_endpoint_failed", fake_failed)
    monkeypatch.setattr("orchestration.endpoint_workers.mark_endpoint_retrying", fake_retrying)
    monkeypatch.setattr("orchestration.endpoint_workers.recover_stale_leases", fake_recover)

    return results


class TestAuditStageFlow:
    @pytest.mark.asyncio
    async def test_per_endpoint_with_mock(self, patch_worker_db):
        """有界并发调度,无预提取器(走空 GitNexus context)。"""
        findings_json = json.dumps({"findings": [{
            "vuln_type": "sqli", "severity": "high",
            "evidence": [{"sink_key": "k", "code_snippet": "c", "file_path": "f", "line": 1}],
        }]})
        llm = _mock_llm([
            'Final Answer: {"selected_types":["sqli"]}',
            f'Final Answer: {findings_json}',
        ])
        result, _plan, findings = await audit_stage.run_vulnerability_audit(
            llm=llm,
            task_id="t1",
            endpoints=[{"id": 1, "http_method": "GET", "path": "/api/users",
                        "auth_status": "auth", "file_path": "Ctrl.java"}],
        )
        assert result.success
        assert result.termination_reason == "audit_complete"
        assert len(findings) == 1
        assert findings[0][1].vuln_type == "sqli"

    @pytest.mark.asyncio
    async def test_concurrency_limit(self, patch_worker_db):
        """有界并发:3 个接口,endpoint_worker_concurrency=1 串行执行。"""
        llm = _mock_llm([
            'Final Answer: {"selected_types":["sqli"]}',
            'Final Answer: {"findings":[]}',
            'Final Answer: {"selected_types":["sqli"]}',
            'Final Answer: {"findings":[]}',
            'Final Answer: {"selected_types":["sqli"]}',
            'Final Answer: {"findings":[]}',
        ])
        cfg = AgentConfig(endpoint_worker_concurrency=1)
        result, _plan, findings = await audit_stage.run_vulnerability_audit(
            llm=llm,
            task_id="t1",
            endpoints=[
                {"id": i, "http_method": "GET", "path": f"/api/{i}", "auth_status": "auth"}
                for i in range(3)
            ],
            config=cfg,
        )
        assert result.success
        assert result.termination_reason == "audit_complete"
        assert len(findings) == 0

    @pytest.mark.asyncio
    async def test_run_all_blocks_when_catalog_empty(self):
        result, _plan, findings = await audit_stage.run_vulnerability_audit(
            llm=_mock_llm([]),
            task_id="t1",
            endpoints=[{"id": 1, "http_method": "GET", "path": "/x"}],
            vuln_catalog=[],
        )
        assert not result.success
        assert result.termination_reason == "blocked:vuln_catalog"
        assert findings == []

    @pytest.mark.asyncio
    async def test_run_per_endpoint_persists_immediately(self, monkeypatch, patch_worker_db):
        persisted: list[tuple[int, int]] = []
        finding = Finding(vuln_type="sqli", severity="high", evidence=[])

        async def fake_audit(**kwargs):
            endpoint = kwargs["endpoint"]
            return [(endpoint["id"], finding)]

        async def fake_persist(task_id, endpoint_id, findings):
            persisted.append((endpoint_id, len(findings)))

        monkeypatch.setattr(audit_stage, "_audit_single_endpoint", fake_audit)
        monkeypatch.setattr(audit_stage, "_persist_endpoint_findings", fake_persist)

        findings, _stats = await audit_stage._run_per_endpoint(
            llm=_mock_llm([]),
            task_id="t1",
            endpoints=[
                {"id": 1, "http_method": "GET", "path": "/a", "auth_status": "auth"},
                {"id": 2, "http_method": "GET", "path": "/b", "auth_status": "auth"},
            ],
            vuln_catalog=[{"id": "sqli", "name": "SQLi"}],
            task_attrs={},
        )

        assert sorted(persisted) == [(1, 1), (2, 1)]
        assert len(findings) == 2

    @pytest.mark.asyncio
    async def test_run_per_endpoint_keeps_role_limits_when_runtime_budget_set(
        self, monkeypatch, patch_worker_db,
    ):
        """get_runtime_limits() 只用于并发 budget,不得覆盖 EndpointAuditor 的 RoleLimits。"""
        from core.config import compute_role_limits
        from core.runtime_limits import RuntimeLimits

        captured: dict = {}
        role = compute_role_limits("endpoint_auditor", AgentConfig())

        async def fake_audit(**kwargs):
            captured["limits"] = kwargs["limits"]
            return []

        monkeypatch.setattr(audit_stage, "_audit_single_endpoint", fake_audit)
        monkeypatch.setattr(
            "core.llm_monitor.get_runtime_limits",
            lambda: RuntimeLimits(max_llm_calls=50),
        )

        await audit_stage._run_per_endpoint(
            llm=_mock_llm([]),
            task_id="t-limits",
            endpoints=[{"id": 1, "http_method": "GET", "path": "/a", "auth_status": "auth"}],
            vuln_catalog=[{"id": "sqli", "name": "SQLi"}],
            task_attrs={},
            limits=role,
        )

        assert captured["limits"] is role
        assert captured["limits"].timeout_seconds == role.timeout_seconds

    @pytest.mark.asyncio
    async def test_audit_agent_result_partial_and_failed(self):
        partial = audit_stage._audit_agent_result(
            audit_stage.EndpointAuditRunStats(
                total=184, success=6, failed=19, failed_endpoint_ids=[1, 2],
            ),
            findings_count=0,
        )
        assert not partial.success
        assert partial.termination_reason == "audit_partial"
        assert audit_stage._handoff_status_for_audit(partial) == "partial"

        failed = audit_stage._audit_agent_result(
            audit_stage.EndpointAuditRunStats(
                total=10, failed=10, failed_endpoint_ids=list(range(10)),
            ),
            findings_count=0,
        )
        assert not failed.success
        assert failed.termination_reason == "audit_failed"
        assert audit_stage._handoff_status_for_audit(failed) == "failed"

        ok = audit_stage._audit_agent_result(
            audit_stage.EndpointAuditRunStats(total=3, success=3),
            findings_count=5,
        )
        assert ok.success
        assert ok.termination_reason == "audit_complete"

    @pytest.mark.asyncio
    async def test_single_endpoint_failure_doesnt_block(self, monkeypatch, patch_worker_db):
        finding = Finding(vuln_type="sqli", severity="high", evidence=[])

        async def fake_audit(**kwargs):
            endpoint = kwargs["endpoint"]
            if endpoint["id"] == 1:
                raise RuntimeError("boom")
            return [(endpoint["id"], finding)]

        monkeypatch.setattr(audit_stage, "_audit_single_endpoint", fake_audit)

        cfg = AgentConfig(endpoint_worker_concurrency=1, endpoint_max_attempts=1)
        result, _plan, findings = await audit_stage.run_vulnerability_audit(
            llm=_mock_llm([]),
            task_id="t1",
            endpoints=[
                {"id": 1, "http_method": "GET", "path": "/a", "auth_status": "auth"},
                {"id": 2, "http_method": "GET", "path": "/b", "auth_status": "auth"},
            ],
            config=cfg,
        )
        assert not result.success
        assert result.termination_reason == "audit_partial"
        assert len(findings) == 1


# ── 复盘改造 P2/P3/P4: 超时重试桥接、墙钟超时、统计透传 ──

class TestTimeoutRetryAndOutcome:
    @pytest.mark.asyncio
    async def test_timeout_result_raises_retryable(self, monkeypatch):
        """P2: termination_reason=timeout 必须抛 RetryableEndpointError 而非 RuntimeError。"""
        from core.agent_base import AgentResult
        from orchestration.endpoint_workers import RetryableEndpointError

        async def fake_run(self, initial_prompt=None):
            return AgentResult(
                success=False, error="Agent 超时(1200s)", termination_reason="timeout",
            )

        monkeypatch.setattr(EndpointAuditor, "run", fake_run)
        with pytest.raises(RetryableEndpointError, match="超时"):
            await audit_stage._audit_single_endpoint(
                llm=MagicMock(), task_id="t-retry",
                endpoint={"id": 1, "http_method": "GET", "path": "/a"},
                vuln_catalog=[{"id": "sqli", "name": "SQLi"}], task_attrs={},
            )

    @pytest.mark.asyncio
    async def test_non_timeout_failure_raises_runtime_error(self, monkeypatch):
        """非超时失败仍为 RuntimeError(永久失败,不重试)。"""
        from core.agent_base import AgentResult

        async def fake_run(self, initial_prompt=None):
            return AgentResult(
                success=False, error="no valid types",
                termination_reason="blocked:no_valid_types",
            )

        monkeypatch.setattr(EndpointAuditor, "run", fake_run)
        with pytest.raises(RuntimeError):
            await audit_stage._audit_single_endpoint(
                llm=MagicMock(), task_id="t-rt",
                endpoint={"id": 1, "http_method": "GET", "path": "/a"},
                vuln_catalog=[{"id": "sqli", "name": "SQLi"}], task_attrs={},
            )

    @pytest.mark.asyncio
    async def test_outcome_carries_source_stats(self, monkeypatch):
        """P4: Outcome 携带 source 统计与 selected_types。"""
        from core.agent_base import AgentResult
        from orchestration.endpoint_workers import EndpointAuditOutcome

        class FakeCtx:
            status = "ready"
            metrics = {"block_count": 7, "char_count": 1234}

        class FakeProvider:
            async def prepare(self, endpoint):
                return FakeCtx()

        async def fake_run(self, initial_prompt=None):
            self.selected_types = ["sqli"]
            self.findings = [Finding(vuln_type="sqli", severity="high")]
            return AgentResult(success=True, final_answer="{}", termination_reason="final_answer")

        monkeypatch.setattr(EndpointAuditor, "run", fake_run)
        outcome = await audit_stage._audit_single_endpoint(
            llm=MagicMock(), task_id="t-stats",
            endpoint={"id": 9, "http_method": "GET", "path": "/a"},
            vuln_catalog=[{"id": "sqli", "name": "SQLi"}], task_attrs={},
            source_provider=FakeProvider(),
        )
        assert isinstance(outcome, EndpointAuditOutcome)
        assert outcome.source_status == "ready"
        assert outcome.source_block_count == 7
        assert outcome.source_char_count == 1234
        assert outcome.selected_types == ["sqli"]
        assert len(outcome.findings) == 1 and outcome.findings[0][0] == 9

    @pytest.mark.asyncio
    async def test_prepare_failure_degrades_but_completes(self, monkeypatch):
        """P4: prepare 失败时 source_status=failed 且审计不阻断。"""
        from core.agent_base import AgentResult

        class BrokenProvider:
            async def prepare(self, endpoint):
                raise RuntimeError("gitnexus down")

        async def fake_run(self, initial_prompt=None):
            self.selected_types = ["sqli"]
            self.findings = []
            return AgentResult(success=True, final_answer="{}", termination_reason="final_answer")

        monkeypatch.setattr(EndpointAuditor, "run", fake_run)
        outcome = await audit_stage._audit_single_endpoint(
            llm=MagicMock(), task_id="t-deg",
            endpoint={"id": 3, "http_method": "GET", "path": "/a"},
            vuln_catalog=[{"id": "sqli", "name": "SQLi"}], task_attrs={},
            source_provider=BrokenProvider(),
        )
        assert outcome.source_status == "failed"
        assert outcome.source_block_count == 0

    @pytest.mark.asyncio
    async def test_wall_clock_timeout_is_retryable(self, monkeypatch, patch_worker_db):
        """P3 方案B: 外层墙钟超时映射为 RetryableEndpointError。"""
        async def slow_audit(**kwargs):
            await asyncio.sleep(5)
            return []

        monkeypatch.setattr(audit_stage, "_audit_single_endpoint", slow_audit)
        monkeypatch.setattr(audit_stage, "PREPARE_BUDGET", 0)
        retry_errors: list[str] = []

        async def capture_retrying(task_id, endpoint_id, *, error="", retry_delay_seconds=10.0):
            retry_errors.append(error)

        monkeypatch.setattr(
            "orchestration.endpoint_workers.mark_endpoint_retrying", capture_retrying,
        )

        cfg = AgentConfig(endpoint_timeout=1, endpoint_worker_concurrency=1)
        findings, stats = await audit_stage._run_per_endpoint(
            llm=_mock_llm([]), task_id="t-wall",
            config=cfg,
            endpoints=[{"id": 1, "http_method": "GET", "path": "/a", "auth_status": "auth"}],
            vuln_catalog=[{"id": "sqli", "name": "SQLi"}], task_attrs={},
        )
        assert findings == []
        assert retry_errors and "wall-clock" in retry_errors[0]


class TestEndpointWorkerOutcome:
    @pytest.mark.asyncio
    async def test_worker_passes_outcome_stats_to_success_mark(self, monkeypatch):
        """P4: audit_fn 返回 Outcome 时统计透传给 mark_endpoint_success。"""
        from orchestration.endpoint_workers import EndpointAuditOutcome, endpoint_worker

        claimed = {"done": False}

        async def fake_claim(task_id, worker_id, *, max_attempts=2, lease_seconds=900):
            if claimed["done"]:
                return None
            claimed["done"] = True
            return {"id": 1, "endpoint_id": 7, "attempts": 1}

        success_calls: list[tuple] = []

        async def fake_success(task_id, endpoint_id, **kwargs):
            success_calls.append((task_id, endpoint_id, kwargs))

        monkeypatch.setattr("orchestration.endpoint_workers.claim_next_endpoint", fake_claim)
        monkeypatch.setattr("orchestration.endpoint_workers.mark_endpoint_success", fake_success)

        outcome = EndpointAuditOutcome(
            findings=[(7, "f")], source_status="partial",
            source_block_count=3, source_char_count=99, selected_types=["sqli"],
        )

        async def audit_fn(endpoint_id):
            return outcome

        stats = await endpoint_worker(0, "t-out", audit_fn=audit_fn)
        assert stats.total_success == 1
        assert stats.findings_count == 1
        tid, eid, kwargs = success_calls[0]
        assert (tid, eid) == ("t-out", 7)
        assert kwargs["source_status"] == "partial"
        assert kwargs["source_block_count"] == 3
        assert kwargs["source_char_count"] == 99
        assert kwargs["selected_types"] == ["sqli"]

    @pytest.mark.asyncio
    async def test_worker_accepts_bare_list_for_compat(self, monkeypatch):
        """向后兼容: audit_fn 返回裸 list 时走默认统计。"""
        from orchestration.endpoint_workers import endpoint_worker

        claimed = {"done": False}

        async def fake_claim(task_id, worker_id, *, max_attempts=2, lease_seconds=900):
            if claimed["done"]:
                return None
            claimed["done"] = True
            return {"id": 1, "endpoint_id": 7, "attempts": 1}

        success_calls: list[tuple] = []

        async def fake_success(task_id, endpoint_id, **kwargs):
            success_calls.append((task_id, endpoint_id, kwargs))

        monkeypatch.setattr("orchestration.endpoint_workers.claim_next_endpoint", fake_claim)
        monkeypatch.setattr("orchestration.endpoint_workers.mark_endpoint_success", fake_success)

        async def audit_fn(endpoint_id):
            return []

        stats = await endpoint_worker(0, "t-compat", audit_fn=audit_fn)
        assert stats.total_success == 1
        assert success_calls[0][2] == {}
