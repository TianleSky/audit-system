"""M3b 争议补证图回边 + 补证专用入口测试(mock 驱动,不依赖真库/真模型)。"""

from __future__ import annotations

from contextlib import asynccontextmanager
from unittest.mock import AsyncMock

import pytest

from agents.reflection_agent import ReflectionResult
from orchestration.graph import (
    END,
    N_DISPUTE,
    N_REPORT,
    N_REPROOF_AUDIT,
    N_REPROOF_AUTH,
    _route_after_dispute,
    initial_state,
    run_audit,
)
from orchestration.nodes import node_dispute_resolve, node_reproof_audit, node_reproof_auth
from orchestration.phases import has_phase
from orchestration.runtime import TaskRuntime, attach_runtime, detach_runtime
from orchestration.dispute import resolve_or_escalate


def _mock_config(max_dispute_rounds: int = 2):
    return type("Cfg", (), {
        "max_dispute_rounds": max_dispute_rounds,
        "enable_dispute_flow": True,
    })()


def _patch_get_config(monkeypatch, max_dispute_rounds: int = 2):
    monkeypatch.setattr("core.config.get_config", lambda: _mock_config(max_dispute_rounds))


@asynccontextmanager
async def _noop_session_scope():
    class _Session:
        async def execute(self, *args, **kwargs):
            pass

    yield _Session()


def _dispute_summary(
    dispute_id: str,
    endpoint_id: int,
    required_action: str,
) -> dict:
    return {
        "dispute_id": dispute_id,
        "endpoint_id": endpoint_id,
        "required_action": required_action,
        "conflict_type": "test",
        "target_type": "vuln",
        "target_id": "1",
    }


def _failed_reproof_result(endpoint_id: int) -> ReflectionResult:
    return ReflectionResult(
        target_type="vuln",
        target_id=1,
        endpoint_id=endpoint_id,
        conclusion="insufficient_evidence",
        requires_dispute_case=True,
        required_action="missing_call_chain",
    )


class FakeDisputeMain:
    """争议补证流程专用 Fake Orchestrator。"""

    def __init__(self):
        self.task_id = "fake-dispute"
        self._endpoints = [{"id": 1, "http_method": "GET", "path": "/a", "auth_status": "auth"}]
        self._security_profile = {"tech_stack": []}
        self._audit_plan = {"selected_types": ["sqli"]}
        self._findings = []
        self._intent = None
        self._reflection_vuln = [
            ReflectionResult(
                target_type="vuln",
                target_id=1,
                endpoint_id=1,
                requires_dispute_case=True,
                required_action="missing_call_chain",
            ),
            ReflectionResult(
                target_type="auth",
                target_id=1,
                endpoint_id=1,
                requires_dispute_case=True,
                required_action="missing_auth_evidence",
            ),
        ]
        self._open_disputes: list[dict] = []
        self.reproof_audit_calls = 0
        self.reproof_auth_calls = 0

    async def reproof_endpoints(self, endpoint_ids, reason, dispute_round):
        self.reproof_audit_calls += 1
        return [_failed_reproof_result(eid) for eid in endpoint_ids]

    async def reproof_auth(self, endpoint_ids, dispute_round):
        self.reproof_auth_calls += 1
        return [
            ReflectionResult(
                target_type="auth",
                target_id=1,
                endpoint_id=eid,
                conclusion="insufficient_evidence",
                requires_dispute_case=True,
            )
            for eid in endpoint_ids
        ]


def _attach(main) -> str:
    task_id = "t-dispute-" + str(id(main))
    rt = TaskRuntime(task_id=task_id, llm=None, config=None, cancel_callback=lambda: False)
    rt.orchestrator = main
    attach_runtime(rt)
    return task_id


def _base_state(task_id: str, **overrides) -> dict:
    state = initial_state({"id": task_id})
    state.update(overrides)
    return state


class TestRouteAfterDispute:
    def test_round_at_max_routes_report(self, monkeypatch):
        _patch_get_config(monkeypatch)
        state = {"dispute_round": 2, "open_disputes": [{"required_action": "missing_call_chain"}],
                 "phases": [], "need_report": True}
        assert _route_after_dispute(state) == N_REPORT

    def test_missing_call_chain_routes_reproof_audit(self, monkeypatch):
        _patch_get_config(monkeypatch)
        state = {"dispute_round": 1, "open_disputes": [{"required_action": "missing_call_chain"}],
                 "phases": [], "need_report": True}
        assert _route_after_dispute(state) == N_REPROOF_AUDIT

    def test_missing_auth_only_routes_reproof_auth(self, monkeypatch):
        _patch_get_config(monkeypatch)
        state = {"dispute_round": 1, "open_disputes": [{"required_action": "missing_auth_evidence"}],
                 "phases": [], "need_report": True}
        assert _route_after_dispute(state) == N_REPROOF_AUTH

    def test_empty_open_routes_report(self, monkeypatch):
        _patch_get_config(monkeypatch)
        state = {"dispute_round": 1, "open_disputes": [], "phases": [], "need_report": True}
        assert _route_after_dispute(state) == N_REPORT


class TestResolveOrEscalateSemantics:
    @pytest.mark.asyncio
    async def test_last_allowed_round_escalates_all(self, monkeypatch):
        monkeypatch.setattr("db.session.session_scope", _noop_session_scope)
        disputes = [
            _dispute_summary("d1", 1, "missing_call_chain"),
            _dispute_summary("d2", 2, "missing_auth_evidence"),
        ]
        result = await resolve_or_escalate("tid", disputes, round_=1, max_round=2)
        assert result["open"] == []
        assert set(result["manual"]) == {"d1", "d2"}

    @pytest.mark.asyncio
    async def test_first_round_keeps_reproofable(self, monkeypatch):
        monkeypatch.setattr("db.session.session_scope", _noop_session_scope)
        disputes = [
            _dispute_summary("d1", 1, "missing_call_chain"),
            _dispute_summary("d2", 2, "protection_conflict"),
        ]
        result = await resolve_or_escalate("tid", disputes, round_=0, max_round=2)
        assert len(result["open"]) == 1
        assert result["open"][0]["dispute_id"] == "d1"
        assert result["manual"] == ["d2"]


@pytest.mark.asyncio
async def test_dispute_loop_terminates_at_max_rounds(monkeypatch):
    summaries = [
        _dispute_summary("d-call", 1, "missing_call_chain"),
        _dispute_summary("d-auth", 1, "missing_auth_evidence"),
    ]
    monkeypatch.setattr(
        "orchestration.dispute.create_dispute_cases",
        AsyncMock(return_value=summaries),
    )
    monkeypatch.setattr("orchestration.dispute.close_dispute", AsyncMock())
    monkeypatch.setattr("orchestration.nodes._hydrate_endpoints", AsyncMock())
    _patch_get_config(monkeypatch)

    main = FakeDisputeMain()
    tid = _attach(main)
    try:
        state = _base_state(tid)
        assert has_phase(state.get("phases"), N_DISPUTE)

        state = {**state, **await node_dispute_resolve(state)}
        assert state["dispute_round"] == 1
        assert len(state["open_disputes"]) == 2
        assert _route_after_dispute(state) == N_REPROOF_AUDIT

        state = {**state, **await node_reproof_audit(state)}
        assert main.reproof_audit_calls == 1
        assert len(state["open_disputes"]) == 2

        state = {**state, **await node_dispute_resolve(state)}
        assert state["dispute_round"] == 2
        assert state["open_disputes"] == []
        assert _route_after_dispute(state) == N_REPORT
        assert main.reproof_auth_calls == 0
    finally:
        detach_runtime(tid)


@pytest.mark.asyncio
async def test_dispute_graph_integration(monkeypatch):
    """跑精简图: reflection_vuln 替身 → dispute → reproof → report。"""

    summaries = [_dispute_summary("d-call", 1, "missing_call_chain")]

    async def _fake_refl_vuln(state):
        return {"current_phase": "reflection_vuln", "completed_phases": ["reflection_vuln"]}

    async def _fake_report(state):
        return {"current_phase": "report", "completed_phases": ["report"]}

    monkeypatch.setattr("orchestration.nodes.node_reflection_vuln", _fake_refl_vuln)
    monkeypatch.setattr("orchestration.nodes.node_report", _fake_report)
    monkeypatch.setattr(
        "orchestration.dispute.create_dispute_cases",
        AsyncMock(return_value=summaries),
    )
    monkeypatch.setattr("orchestration.dispute.close_dispute", AsyncMock())
    monkeypatch.setattr("orchestration.nodes._hydrate_endpoints", AsyncMock())
    _patch_get_config(monkeypatch)

    main = FakeDisputeMain()
    main._reflection_vuln = [
        ReflectionResult(
            target_type="vuln",
            target_id=1,
            endpoint_id=1,
            requires_dispute_case=True,
            required_action="missing_call_chain",
        ),
    ]
    tid = _attach(main)

    from langgraph.graph import START, StateGraph
    from orchestration.graph import N_REFL_VULN
    from orchestration.nodes import node_dispute_resolve, node_reproof_audit, node_reproof_auth
    from orchestration.state import AuditState

    g = StateGraph(AuditState)
    g.add_node(N_REFL_VULN, _fake_refl_vuln)
    g.add_node(N_DISPUTE, node_dispute_resolve)
    g.add_node(N_REPROOF_AUDIT, node_reproof_audit)
    g.add_node(N_REPROOF_AUTH, node_reproof_auth)
    g.add_node(N_REPORT, _fake_report)
    g.add_edge(START, N_REFL_VULN)
    g.add_conditional_edges(
        N_REFL_VULN,
        lambda s: N_DISPUTE,
        [N_DISPUTE],
    )
    g.add_conditional_edges(
        N_DISPUTE,
        _route_after_dispute,
        [N_REPROOF_AUDIT, N_REPROOF_AUTH, N_REPORT, END],
    )
    g.add_edge(N_REPROOF_AUDIT, N_DISPUTE)
    g.add_edge(N_REPORT, END)
    graph = g.compile()

    try:
        final = await run_audit(graph, _base_state(tid), tid)
        assert final["dispute_round"] == 2
        assert final["open_disputes"] == []
        assert main.reproof_audit_calls == 1
        assert "report" in final["completed_phases"]
    finally:
        detach_runtime(tid)


@pytest.mark.asyncio
async def test_reproof_auth_only_flow(monkeypatch):
    summaries = [_dispute_summary("d-auth", 1, "missing_auth_evidence")]
    monkeypatch.setattr(
        "orchestration.dispute.create_dispute_cases",
        AsyncMock(return_value=summaries),
    )
    monkeypatch.setattr("orchestration.dispute.close_dispute", AsyncMock())
    monkeypatch.setattr("orchestration.nodes._hydrate_endpoints", AsyncMock())
    _patch_get_config(monkeypatch)

    main = FakeDisputeMain()
    tid = _attach(main)
    try:
        state = _base_state(tid)
        state = {**state, **await node_dispute_resolve(state)}
        assert _route_after_dispute(state) == N_REPROOF_AUTH

        state = {**state, **await node_reproof_auth(state)}
        assert main.reproof_auth_calls == 1

        state = {**state, **await node_dispute_resolve(state)}
        assert state["dispute_round"] == 2
        assert state["open_disputes"] == []
        assert _route_after_dispute(state) == N_REPORT
    finally:
        detach_runtime(tid)
