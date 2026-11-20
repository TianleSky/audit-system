from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest

from core.config import AgentConfig, EnvPreset
from db.enums import TaskStatus
from orchestration import executor as executor_mod


class FakeOrchestrator:
    def __init__(self):
        self.task_id = "t1"
        self.config = AgentConfig(env=EnvPreset.TESTING)
        self.llm = None
        self._findings = []
        self._report = None
        self._result = SimpleNamespace(phase_errors={"asset_mapping": "fallback failed"})
        self.finished = None

    async def _start_agent_run(self, role):
        return 1

    async def _finish_agent_run(self, run_id, status, error=""):
        self.finished = (run_id, status, error)


@pytest.mark.asyncio
async def test_graph_task_executor_marks_phase_errors_degraded(monkeypatch):
    @asynccontextmanager
    async def no_checkpointer():
        yield None

    async def fake_run_audit(graph, state, task_id):
        return {
            "completed_phases": ["asset_mapping", "report"],
            "phase_errors": {},
            "error": "",
            "cancelled": False,
            "current_phase": "report",
        }

    monkeypatch.setattr(executor_mod, "open_checkpointer_or_none", no_checkpointer)
    monkeypatch.setattr(executor_mod, "build_audit_graph", lambda cp: object())
    monkeypatch.setattr(executor_mod, "run_audit", fake_run_audit)

    orch = FakeOrchestrator()
    result = await executor_mod.graph_task_executor(
        {"id": "t1"},
        llm=None,
        orchestrator=orch,
    )

    assert result.success is True
    assert result.degraded is True
    assert result.terminal_status == TaskStatus.DEGRADED.value
    assert result.phase_errors == {"asset_mapping": "fallback failed"}
    assert result.warnings == ["asset_mapping: fallback failed"]
    assert orch.finished == (1, "completed", "asset_mapping: fallback failed")
