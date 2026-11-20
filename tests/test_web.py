"""M11 Web 路由函数测试。用内存 FakeSession 替换 session_scope,不依赖真实 DB/FastAPI。"""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import pytest

import web.app as webapp
from db.enums import TaskStatus


class FakeRow:
    def __init__(self, mapping):
        self._mapping = mapping

    def __getattr__(self, name):
        if name in self._mapping:
            return self._mapping[name]
        raise AttributeError(name)

    def __iter__(self):
        return iter(self._mapping.values())

    def __getitem__(self, i):
        return list(self._mapping.values())[i]


class Result:
    def __init__(self, rows=None, rowcount=0):
        self._rows = rows or []
        self.rowcount = rowcount

    def first(self):
        return self._rows[0] if self._rows else None

    def all(self):
        return self._rows


class FakeSession:
    def __init__(self, tasks=None, events=None, findings=None, endpoints=None, reports=None, templates=None,
                 overview=None, interface_summaries=None, disputes=None, endpoint_tasks=None, report_findings=None):
        self._tasks = tasks or {}
        self._events = events or []
        self._findings = findings or []
        self._endpoints = endpoints or []
        self._reports = reports or []
        self._templates = templates or []
        self._overview = overview
        self._interface_summaries = interface_summaries or []
        self._disputes = disputes or []
        self._endpoint_tasks = endpoint_tasks or []
        self._report_findings = report_findings or []

    async def execute(self, stmt, params=None):
        sql = str(stmt)
        params = params or {}

        if sql.strip().upper().startswith("INSERT"):
            tid = params.get("id", "")
            self._tasks[tid] = {
                "id": tid, "repo_path": params.get("repo_path", ""),
                "repo_type": params.get("repo_type", "local"),
                "target_interfaces": params.get("target_interfaces"),
                "vuln_types": params.get("vuln_types"),
                "gateway_auth": params.get("gateway_auth", "unknown"),
                "status": "pending",
            }
            return Result(rowcount=1)

        if "FROM tasks WHERE id = :id" in sql:
            tid = params.get("id")
            t = self._tasks.get(tid)
            return Result(rows=[FakeRow(t)] if t else [])

        if "FROM tasks ORDER BY created_at" in sql:
            return Result(rows=[FakeRow(t) for t in self._tasks.values()])

        if "UPDATE tasks SET status = 'cancelled'" in sql:
            tid = params.get("id")
            t = self._tasks.get(tid)
            if t and t["status"] in ("pending", "preparing", "recon_running", "audit_running", "report_running"):
                t["status"] = "cancelled"
                return Result(rowcount=1)
            return Result(rowcount=0)

        if "FROM vulnerabilities WHERE task_id" in sql:
            return Result(rows=[FakeRow(f) for f in self._findings])

        if "FROM endpoints WHERE task_id" in sql:
            return Result(rows=[FakeRow(e) for e in self._endpoints])

        if "FROM reports WHERE task_id" in sql:
            return Result(rows=[FakeRow(r) for r in self._reports[:1]])

        if "SELECT COUNT(*) AS cnt FROM" in sql:
            tbl = "endpoints"
            for name in ("endpoints", "vulnerabilities", "review_log", "blackboard_facts", "agent_events"):
                if name in sql:
                    tbl = name
                    break
            if tbl == "agent_events":
                cnt = len([e for e in self._events if e.get("task_id", "t1") == params.get("id")])
            elif tbl == "endpoints":
                cnt = len(self._endpoints)
            elif tbl == "vulnerabilities":
                cnt = len(self._findings)
            else:
                cnt = 0
            return Result(rows=[FakeRow({"cnt": cnt})])

        if "FROM agent_events WHERE task_id" in sql:
            after = params.get("after", 0)
            limit = params.get("limit", 500)
            rows = [FakeRow(e) for e in self._events
                    if e.get("task_id", "t1") == params.get("id")
                    and e.get("sequence", 0) > after]
            if "ORDER BY sequence LIMIT" in sql and "sequence > :after" not in sql:
                rows = [FakeRow(e) for e in self._events if e.get("task_id", "t1") == params.get("id")]
            rows.sort(key=lambda r: r._mapping.get("sequence", 0))
            return Result(rows=rows[:limit])

        if "FROM agent_runs WHERE task_id" in sql:
            return Result(rows=[])

        if "FROM llm_calls WHERE task_id" in sql:
            return Result(rows=[])

        if "FROM report_templates" in sql:
            return Result(rows=[FakeRow(t) for t in self._templates])

        if "FROM project_overview WHERE task_id" in sql:
            ov = self._overview
            return Result(rows=[FakeRow(ov)] if ov else [])

        if "FROM interface_summary WHERE task_id" in sql:
            return Result(rows=[FakeRow(r) for r in self._interface_summaries])

        if "FROM dispute_case WHERE task_id" in sql:
            return Result(rows=[FakeRow(r) for r in self._disputes])

        if "FROM endpoint_audit_task WHERE task_id" in sql:
            return Result(rows=[FakeRow(r) for r in self._endpoint_tasks])

        if "FROM report_finding WHERE task_id" in sql:
            return Result(rows=[FakeRow(r) for r in self._report_findings])

        return Result()

    async def commit(self):
        pass

    async def rollback(self):
        pass

    def close(self):
        pass


def _patch_session(fake):
    @asynccontextmanager
    async def fake_scope():
        yield fake
    webapp.session_scope = fake_scope


def _task(**ov):
    base = {"id": "t1", "repo_path": "/repo", "repo_type": "local",
            "audit_mode": "full_project", "project_type": "toc",
            "is_public": True, "has_auth": False, "status": "pending",
            "current_phase": None, "failed_phase": None, "last_successful_phase": None,
            "lease_owner": None, "lease_expires_at": None, "worker_heartbeat_at": None,
            "event_sequence": 0, "created_at": datetime.now(timezone.utc)}
    base.update(ov)
    return base


# ── create_task ──

class TestCreateTask:
    @pytest.mark.asyncio
    async def test_creates_pending(self):
        fake = FakeSession()
        _patch_session(fake)
        result = await webapp.create_task({"repo_path": "/my/repo", "repo_type": "local"})
        assert result["status"] == "pending"
        assert result["id"].startswith("task_")
        assert fake._tasks[result["id"]]["repo_path"] == "/my/repo"

    @pytest.mark.asyncio
    async def test_uses_provided_id(self):
        fake = FakeSession()
        _patch_session(fake)
        result = await webapp.create_task({"id": "custom-id", "repo_path": "/x"})
        assert result["id"] == "custom-id"

    @pytest.mark.asyncio
    async def test_defaults(self):
        fake = FakeSession()
        _patch_session(fake)
        result = await webapp.create_task({})
        t = fake._tasks[result["id"]]
        assert t["repo_type"] == "local"
        assert t["status"] == "pending"
        assert t["gateway_auth"] == "unauthenticated"

    @pytest.mark.asyncio
    async def test_target_interfaces_and_gateway_auth(self):
        fake = FakeSession()
        _patch_session(fake)
        result = await webapp.create_task({
            "target_interfaces": ["/api/user/{id}"],
            "gateway_auth": "authenticated",
        })
        t = fake._tasks[result["id"]]
        assert '"/api/user/{id}"' in t["target_interfaces"]
        assert t["gateway_auth"] == "authenticated"

    @pytest.mark.asyncio
    async def test_vuln_types_semicolon_input(self):
        fake = FakeSession()
        _patch_session(fake)
        result = await webapp.create_task({"vuln_types": "sqli；idor; xss"})
        t = fake._tasks[result["id"]]
        assert t["vuln_types"] == '["sqli", "idor", "xss"]'

    @pytest.mark.asyncio
    async def test_invalid_gateway_auth_falls_back(self):
        fake = FakeSession()
        _patch_session(fake)
        result = await webapp.create_task({"gateway_auth": "bogus"})
        assert fake._tasks[result["id"]]["gateway_auth"] == "unauthenticated"


# ── get_task ──

class TestGetTask:
    @pytest.mark.asyncio
    async def test_found(self):
        fake = FakeSession(tasks={"t1": _task()})
        _patch_session(fake)
        t = await webapp.get_task("t1")
        assert t is not None
        assert t["id"] == "t1"

    @pytest.mark.asyncio
    async def test_not_found(self):
        fake = FakeSession()
        _patch_session(fake)
        assert await webapp.get_task("nope") is None


# ── list_tasks ──

class TestListTasks:
    @pytest.mark.asyncio
    async def test_returns_all(self):
        fake = FakeSession(tasks={"t1": _task(id="t1"), "t2": _task(id="t2")})
        _patch_session(fake)
        tasks = await webapp.list_tasks()
        assert len(tasks) == 2


# ── cancel_task ──

class TestCancelTask:
    @pytest.mark.asyncio
    async def test_cancel_running(self):
        fake = FakeSession(tasks={"t1": _task(status=TaskStatus.RECON_RUNNING.value)})
        _patch_session(fake)
        assert await webapp.cancel_task("t1") is True
        assert fake._tasks["t1"]["status"] == "cancelled"

    @pytest.mark.asyncio
    async def test_cancel_completed_fails(self):
        fake = FakeSession(tasks={"t1": _task(status=TaskStatus.COMPLETED.value)})
        _patch_session(fake)
        assert await webapp.cancel_task("t1") is False

    @pytest.mark.asyncio
    async def test_cancel_pending(self):
        fake = FakeSession(tasks={"t1": _task(status="pending")})
        _patch_session(fake)
        assert await webapp.cancel_task("t1") is True


# ── findings / endpoints / report ──

class TestTaskData:
    @pytest.mark.asyncio
    async def test_findings(self):
        fake = FakeSession(findings=[{"id": "v1", "vuln_type": "sqli", "severity": "high"}])
        _patch_session(fake)
        r = await webapp.get_task_findings("t1")
        assert len(r) == 1
        assert r[0]["vuln_type"] == "sqli"

    @pytest.mark.asyncio
    async def test_endpoints(self):
        fake = FakeSession(endpoints=[{
            "id": 1,
            "path": "/api/x",
            "http_method": "GET",
            "auth_evidence": {"auth_description": "校验登录态 Session"},
        }])
        _patch_session(fake)
        r = await webapp.get_task_endpoints("t1")
        assert len(r) == 1
        assert r[0]["path"] == "/api/x"
        assert r[0]["auth_description"] == "校验登录态 Session"

    @pytest.mark.asyncio
    async def test_endpoints_include_business_description_from_findings(self):
        fake = FakeSession(
            endpoints=[{"id": 1, "path": "/api/x", "http_method": "GET"}],
            findings=[
                {"endpoint_id": 1, "business_description": "短描述"},
                {"endpoint_id": 1, "business_description": "用户资料更新接口"},
            ],
        )
        _patch_session(fake)
        r = await webapp.get_task_endpoints("t1")
        assert r[0]["business_description"] == "用户资料更新接口"

    @pytest.mark.asyncio
    async def test_report_found(self):
        fake = FakeSession(reports=[{"id": "r1", "format": "markdown", "content": "# rep"}])
        _patch_session(fake)
        r = await webapp.get_task_report("t1")
        assert r is not None
        assert r["content"] == "# rep"

    @pytest.mark.asyncio
    async def test_report_none(self):
        fake = FakeSession()
        _patch_session(fake)
        assert await webapp.get_task_report("t1") is None

    def test_report_download_route(self, monkeypatch):
        from fastapi.testclient import TestClient

        async def fake_get_task_report(task_id):
            assert task_id == "task_1"
            return {"id": "r1", "format": "markdown", "content": "# rep"}

        monkeypatch.setattr(webapp, "get_task_report", fake_get_task_report)
        app = webapp.create_app()
        with TestClient(app) as client:
            r = client.get("/api/tasks/task_1/report/download")

        assert r.status_code == 200
        assert r.content == b"# rep"
        assert r.headers["content-type"].startswith("text/markdown")
        assert "attachment" in r.headers["content-disposition"]
        assert "task_1_report.md" in r.headers["content-disposition"]

    def test_report_download_route_no_report(self, monkeypatch):
        from fastapi.testclient import TestClient

        async def fake_get_task_report(task_id):
            return None

        monkeypatch.setattr(webapp, "get_task_report", fake_get_task_report)
        app = webapp.create_app()
        with TestClient(app) as client:
            r = client.get("/api/tasks/task_1/report/download")

        assert r.status_code == 404


# ── events history ──

class TestEventsHistory:
    @pytest.mark.asyncio
    async def test_after_sequence(self):
        events = [
            {"id": "e1", "sequence": 1, "event_type": "task_start", "agent_name": "main",
             "phase": None, "message": "s", "metadata": {}, "tool_name": None,
             "finding_id": None, "target_type": None, "target_id": None,
             "tokens_used": None, "created_at": "2026-01-01", "task_id": "t1"},
            {"id": "e2", "sequence": 2, "event_type": "phase_start", "agent_name": "main",
             "phase": "recon", "message": "p", "metadata": {}, "tool_name": None,
             "finding_id": None, "target_type": None, "target_id": None,
             "tokens_used": None, "created_at": "2026-01-01", "task_id": "t1"},
        ]
        fake = FakeSession(events=events)
        _patch_session(fake)
        r = await webapp.get_events_history("t1", after_sequence=1)
        assert len(r) == 1
        assert r[0]["event_type"] == "phase_start"

    @pytest.mark.asyncio
    async def test_exclude_thinking(self):
        events = [
            {"id": "e1", "sequence": 1, "event_type": "thinking_start", "agent_name": "audit",
             "phase": "audit", "message": "", "metadata": {}, "tool_name": None,
             "finding_id": None, "target_type": None, "target_id": None,
             "tokens_used": None, "created_at": "2026-01-01", "task_id": "t1"},
            {"id": "e2", "sequence": 2, "event_type": "finding_new", "agent_name": "audit",
             "phase": "audit", "message": "f", "metadata": {}, "tool_name": None,
             "finding_id": None, "target_type": None, "target_id": None,
             "tokens_used": None, "created_at": "2026-01-01", "task_id": "t1"},
        ]
        fake = FakeSession(events=events)
        _patch_session(fake)
        r = await webapp.get_events_history("t1", include_thinking=False)
        assert len(r) == 1
        assert r[0]["event_type"] == "finding_new"

    @pytest.mark.asyncio
    async def test_exclude_tool_calls(self):
        events = [
            {"id": "e1", "sequence": 1, "event_type": "tool_call", "agent_name": "audit",
             "phase": "audit", "message": "", "metadata": {}, "tool_name": "ctx",
             "finding_id": None, "target_type": None, "target_id": None,
             "tokens_used": None, "created_at": "2026-01-01", "task_id": "t1"},
        ]
        fake = FakeSession(events=events)
        _patch_session(fake)
        r = await webapp.get_events_history("t1", include_tool_calls=False)
        assert r == []


# ── stream_events ──

class TestStreamEvents:
    @pytest.mark.asyncio
    async def test_task_not_found(self):
        fake = FakeSession()
        _patch_session(fake)
        chunks = []
        async for c in webapp.stream_events("nope"):
            chunks.append(c)
        assert len(chunks) == 1
        assert "task_not_found" in chunks[0]

    @pytest.mark.asyncio
    async def test_streams_from_event_manager(self):
        from core.event_manager import EventManager
        EventManager._instances.clear()
        fake = FakeSession(tasks={"t1": _task()})
        _patch_session(fake)
        # 直接往 EventManager 队列塞一个终结事件
        mgr = EventManager.get_or_create("t1", None)
        mgr._try_put_realtime({"type": "task_complete", "sequence": None,
                               "agent_name": "main", "message": "done", "metadata": {}})
        chunks = []
        async for c in webapp.stream_events("t1"):
            chunks.append(c)
        # 至少有 task_complete
        assert any("task_complete" in c for c in chunks)


# ── agent flow ──

class TestAgentFlow:
    @pytest.mark.asyncio
    async def test_agent_flow_not_found(self):
        fake = FakeSession()
        _patch_session(fake)
        assert await webapp.get_task_agent_flow("missing") is None

    @pytest.mark.asyncio
    async def test_agent_flow_aggregates(self):
        events = [
            {"id": "e1", "sequence": 1, "event_type": "task_start", "agent_name": "main",
             "phase": None, "message": "start", "metadata": {}, "tool_name": None,
             "tool_input": None, "tool_output": None, "tool_duration_ms": None,
             "finding_id": None, "target_type": None, "target_id": None,
             "tokens_used": None, "created_at": "2026-01-01", "task_id": "t1"},
            {"id": "e2", "sequence": 2, "event_type": "llm_request", "agent_name": "recon",
             "phase": "recon", "message": "round 1", "metadata": {"iteration": 1, "messages": []},
             "tool_name": None, "tool_input": None, "tool_output": None, "tool_duration_ms": None,
             "finding_id": None, "target_type": None, "target_id": None,
             "tokens_used": None, "created_at": "2026-01-01", "task_id": "t1"},
        ]
        fake = FakeSession(tasks={"t1": _task(status="recon_running", current_phase="recon")}, events=events)
        _patch_session(fake)
        flow = await webapp.get_task_agent_flow("t1")
        assert flow is not None
        assert flow["task_id"] == "t1"
        assert len(flow["pipeline"]) == 10
        assert len(flow["timeline"]) == 2
        assert flow["db_records"]["agent_events"] == 2


# ── config snapshot ──

class TestConfigSnapshot:
    @pytest.mark.asyncio
    async def test_returns_config(self):
        cfg = await webapp.get_config_snapshot()
        assert "env" in cfg
        assert "max_concurrent_tasks" in cfg
        assert "database_url" in cfg


# ── templates ──

class TestTemplates:
    @pytest.mark.asyncio
    async def test_list(self):
        fake = FakeSession(templates=[{"id": 1, "template_key": "default", "name": "Default",
                                       "format": "markdown", "is_default": True, "enabled": True}])
        _patch_session(fake)
        r = await webapp.list_templates()
        assert len(r) == 1
        assert r[0]["template_key"] == "default"


# ── M5c overview / disputes / endpoint-tasks / report-findings ──

class TestM5cTaskPanels:
    @pytest.mark.asyncio
    async def test_overview_empty_task(self):
        fake = FakeSession()
        _patch_session(fake)
        r = await webapp.get_task_overview("missing")
        assert r == {"overview": {}, "interfaces": []}

    @pytest.mark.asyncio
    async def test_disputes_empty_task(self):
        fake = FakeSession()
        _patch_session(fake)
        r = await webapp.get_task_disputes("missing")
        assert r == []

    @pytest.mark.asyncio
    async def test_endpoint_tasks_empty_task(self):
        fake = FakeSession()
        _patch_session(fake)
        r = await webapp.get_task_endpoint_tasks("missing")
        assert r == []

    @pytest.mark.asyncio
    async def test_report_findings_empty_task(self):
        fake = FakeSession()
        _patch_session(fake)
        r = await webapp.get_task_report_findings("missing")
        assert r == []
