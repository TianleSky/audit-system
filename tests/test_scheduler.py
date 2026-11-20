"""M10.5 TaskScheduler / RuntimeLimits 测试。

RuntimeLimits 是纯逻辑(asyncio.Lock 计数器),直接测。
TaskScheduler 依赖 DB session,用内存 FakeSession 模拟 SQLAlchemy execute。
"""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import pytest

from core.config import AgentConfig, EnvPreset
from core.runtime_limits import (
    BudgetExceededError,
    ConcurrencyGates,
    RuntimeLimits,
    REASON_COST_BUDGET,
    REASON_ENDPOINT_BUDGET,
    REASON_HARD_DEADLINE,
    REASON_LLM_BUDGET,
    REASON_TOOL_BUDGET,
    REASON_TOOL_BUDGET_PER_ENDPOINT,
    TERMINAL_REASONS,
)
from core.task_scheduler import TaskScheduler, _phase_for_status
from db.enums import TaskStatus


# ──────────────────────────────────────────────────────────────
# RuntimeLimits
# ──────────────────────────────────────────────────────────────

class TestRuntimeLimitsBasics:
    def test_from_config(self):
        cfg = AgentConfig(env=EnvPreset.TESTING)
        rl = RuntimeLimits.from_config(cfg)
        assert rl.max_llm_calls == cfg.max_llm_calls_per_task

    def test_from_task_overrides(self):
        rl = RuntimeLimits.from_task({
            "hard_deadline_seconds": 100, "max_llm_calls": 10,
            "max_tool_calls": 100, "max_tool_calls_per_endpoint": 20,
            "max_cost_cents": 50, "max_endpoints": 5,
        })
        assert rl.hard_deadline_seconds == 100
        assert rl.max_llm_calls == 10

    def test_from_task_falls_back(self):
        from core.config import get_config
        cfg = get_config()
        rl = RuntimeLimits.from_task({})
        assert rl.max_llm_calls == cfg.max_llm_calls_per_task
        assert rl.max_tool_calls == cfg.max_tool_calls_per_task
        assert rl.max_cost_cents == cfg.max_cost_cents_per_task
        assert rl.max_endpoints == cfg.max_endpoints_per_task

    @pytest.mark.asyncio
    async def test_snapshot(self):
        rl = RuntimeLimits(max_llm_calls=100)
        await rl.record_llm_call()
        await rl.record_tool_call(endpoint_id=1)
        snap = await rl.snapshot()
        assert snap.llm_calls == 1
        assert snap.tool_calls == 1
        assert snap.to_dict()["llm_calls"] == 1


class TestRuntimeLimitsBudgets:
    @pytest.mark.asyncio
    async def test_llm_budget_exceeded(self):
        rl = RuntimeLimits(max_llm_calls=2)
        await rl.record_llm_call()
        await rl.record_llm_call()
        with pytest.raises(BudgetExceededError) as ei:
            await rl.record_llm_call()
        assert ei.value.reason == REASON_LLM_BUDGET
        assert not ei.value.per_endpoint

    @pytest.mark.asyncio
    async def test_cost_budget_exceeded(self):
        rl = RuntimeLimits(max_llm_calls=100, max_cost_cents=10)
        with pytest.raises(BudgetExceededError) as ei:
            await rl.record_llm_call(cost_cents=11)
        assert ei.value.reason == REASON_COST_BUDGET

    @pytest.mark.asyncio
    async def test_tool_budget_exceeded(self):
        rl = RuntimeLimits(max_tool_calls=2, max_tool_calls_per_endpoint=100)
        await rl.record_tool_call()
        await rl.record_tool_call()
        with pytest.raises(BudgetExceededError) as ei:
            await rl.record_tool_call()
        assert ei.value.reason == REASON_TOOL_BUDGET

    @pytest.mark.asyncio
    async def test_tool_budget_per_endpoint(self):
        rl = RuntimeLimits(max_tool_calls=1000, max_tool_calls_per_endpoint=2)
        await rl.record_tool_call(endpoint_id=1)
        await rl.record_tool_call(endpoint_id=1)
        with pytest.raises(BudgetExceededError) as ei:
            await rl.record_tool_call(endpoint_id=1)
        assert ei.value.reason == REASON_TOOL_BUDGET_PER_ENDPOINT
        assert ei.value.per_endpoint

    @pytest.mark.asyncio
    async def test_per_endpoint_isolated(self):
        rl = RuntimeLimits(max_tool_calls=1000, max_tool_calls_per_endpoint=2)
        await rl.record_tool_call(endpoint_id=1)
        await rl.record_tool_call(endpoint_id=1)
        await rl.record_tool_call(endpoint_id=2)
        snap = await rl.snapshot()
        assert snap.tool_calls == 3

    @pytest.mark.asyncio
    async def test_endpoint_count_exceeded(self):
        rl = RuntimeLimits(max_endpoints=3)
        with pytest.raises(BudgetExceededError) as ei:
            await rl.record_endpoints(4)
        assert ei.value.reason == REASON_ENDPOINT_BUDGET

    @pytest.mark.asyncio
    async def test_hard_deadline(self):
        rl = RuntimeLimits(hard_deadline_seconds=1)
        rl._start_time -= 2
        with pytest.raises(BudgetExceededError) as ei:
            await rl.check_hard_deadline()
        assert ei.value.reason == REASON_HARD_DEADLINE

    @pytest.mark.asyncio
    async def test_terminate_idempotent(self):
        rl = RuntimeLimits(max_llm_calls=1)
        with pytest.raises(BudgetExceededError):
            await rl.record_llm_call()
            await rl.record_llm_call()
        assert rl.terminated_reason == REASON_LLM_BUDGET

    @pytest.mark.asyncio
    async def test_cancel_callback(self):
        rl = RuntimeLimits(max_llm_calls=1)
        cb = rl.make_cancel_callback()
        assert cb() is False
        with pytest.raises(BudgetExceededError):
            await rl.record_llm_call()
            await rl.record_llm_call()
        assert cb() is True

    @pytest.mark.asyncio
    async def test_check_before_dispatch_exhausted(self):
        rl = RuntimeLimits(max_llm_calls=5)
        for _ in range(4):
            await rl.record_llm_call()
        with pytest.raises(BudgetExceededError):
            await rl.check_before_dispatch_endpoint()

    @pytest.mark.asyncio
    async def test_check_before_dispatch_ok(self):
        rl = RuntimeLimits(max_llm_calls=100, max_tool_calls=100)
        for _ in range(10):
            await rl.record_llm_call()
        await rl.check_before_dispatch_endpoint()

    def test_terminal_reasons(self):
        assert REASON_LLM_BUDGET in TERMINAL_REASONS
        assert REASON_TOOL_BUDGET_PER_ENDPOINT not in TERMINAL_REASONS


# ──────────────────────────────────────────────────────────────
# ConcurrencyGates
# ──────────────────────────────────────────────────────────────

class TestConcurrencyGates:
    @pytest.mark.asyncio
    async def test_task_slot_serializes(self):
        gates = ConcurrencyGates(AgentConfig(env=EnvPreset.TESTING, max_concurrent_tasks=1))
        order = []

        async def worker(name):
            async with gates.task_slot():
                order.append(f"{name}-start")
                await asyncio.sleep(0.02)
                order.append(f"{name}-end")

        await asyncio.gather(worker("a"), worker("b"))
        assert order == ["a-start", "a-end", "b-start", "b-end"]

    @pytest.mark.asyncio
    async def test_llm_slot_bounded(self):
        gates = ConcurrencyGates(AgentConfig(env=EnvPreset.TESTING, global_llm_concurrency=2))
        active = 0
        peak = 0

        async def call():
            nonlocal active, peak
            async with gates.llm_slot():
                active += 1
                peak = max(peak, active)
                await asyncio.sleep(0.02)
                active -= 1

        await asyncio.gather(*[call() for _ in range(5)])
        assert peak <= 2

    def test_endpoint_sem_per_task(self):
        gates = ConcurrencyGates(AgentConfig(env=EnvPreset.TESTING))
        s1 = gates.endpoint_semaphore("t1")
        s2 = gates.endpoint_semaphore("t2")
        assert s1 is not s2
        gates.release_task("t1")
        assert gates.endpoint_semaphore("t2") is s2


# ──────────────────────────────────────────────────────────────
# FakeSession + 辅助
# ──────────────────────────────────────────────────────────────

class FakeRow:
    def __init__(self, mapping: dict):
        self._mapping = mapping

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
    def __init__(self, tasks: dict[str, dict]):
        self._tasks = tasks

    async def execute(self, stmt, params=None):
        sql = str(stmt)
        params = params or {}

        if "FOR UPDATE SKIP LOCKED" in sql:
            for tid, t in self._tasks.items():
                if t["status"] == TaskStatus.PENDING.value:
                    return Result(rows=[(tid,)])
            return Result()

        if "lease_expires_at < :now" in sql and "status IN" in sql:
            now = params.get("now")
            stale = []
            for tid, t in self._tasks.items():
                if (t["status"] in ("preparing", "recon_running", "audit_running", "report_running")
                        and t.get("lease_expires_at") and t["lease_expires_at"] < now):
                    t["status"] = TaskStatus.STUCK.value
                    stale.append((tid, t.get("failed_phase"), t.get("current_phase")))
            return Result(rows=stale)

        if sql.strip().upper().startswith("SELECT"):
            tid = params.get("id")
            if tid and tid in self._tasks:
                return Result(rows=[FakeRow(self._tasks[tid])])
            return Result()

        affected = self._apply_update(sql, params)
        return Result(rowcount=affected)

    def _apply_update(self, sql: str, params: dict) -> int:
        tid = params.get("task_id")
        if not tid or tid not in self._tasks:
            return 0
        t = self._tasks[tid]

        # WHERE 条件过滤(只匹配 WHERE 子句模式)
        if "status = :pending" in sql and "WHERE" in sql:
            if t["status"] != TaskStatus.PENDING.value:
                return 0
        # 续租的 WHERE:AND lease_owner = :worker_id(仅 RENEW_LEASE)
        if "AND lease_owner = :worker_id" in sql:
            if t.get("lease_owner") != params.get("worker_id"):
                return 0
        if "status IN" in sql:
            allowed = {params[k] for k in ("preparing", "recon", "audit", "report", "pending") if k in params}
            if t["status"] not in allowed:
                return 0

        if "cancelled" in params:
            t["status"] = params["cancelled"]
        elif "preparing" in params:
            t["status"] = params["preparing"]
        elif "status" in params:
            t["status"] = params["status"]

        if "current_phase" in params:
            t["current_phase"] = params["current_phase"]
            t["last_successful_phase"] = params["current_phase"]
        elif "current_phase = 'preparing'" in sql:
            t["current_phase"] = "preparing"

        if "expires" in params:
            t["lease_expires_at"] = params["expires"]
        if "expires_at" in params:
            t["lease_expires_at"] = params["expires_at"]
        if "worker_id" in params and "status IN" not in sql:
            t["lease_owner"] = params["worker_id"]
        if "now" in params:
            t["worker_heartbeat_at"] = params["now"]

        if "lease_owner = NULL" in sql:
            t["lease_owner"] = None
            t["lease_expires_at"] = None
            t["worker_heartbeat_at"] = None

        return 1

    async def commit(self):
        pass

    async def rollback(self):
        pass

    def close(self):
        pass


class FakeResult:
    def __init__(self, success=True, findings=None, error="", terminal_status="completed", warnings=None):
        self.success = success
        self.findings = findings or []
        self.error = error
        self.terminal_status = terminal_status
        self.warnings = warnings or []


def _task_row(**overrides):
    base = {
        "id": "t1", "repo_path": "/repo", "repo_type": "local",
        "audit_mode": "full_project", "project_type": "toc", "is_public": True,
        "has_auth": False, "status": TaskStatus.PENDING.value,
        "current_phase": None, "failed_phase": None, "last_successful_phase": None,
        "max_iterations": 50, "timeout_seconds": 1800, "hard_deadline_seconds": 7200,
        "max_endpoints": 300, "max_llm_calls": 300, "max_tool_calls": 3000,
        "max_tool_calls_per_endpoint": 80, "max_cost_cents": 1000,
        "lease_owner": None, "lease_expires_at": None, "worker_heartbeat_at": None,
    }
    base.update(overrides)
    return base


def _make_scheduler(tasks, executor=None, emitter=None):
    fake = FakeSession(tasks)

    @asynccontextmanager
    async def fake_scope():
        yield fake

    import core.task_scheduler as ts_mod
    ts_mod.session_scope = fake_scope
    return TaskScheduler(task_executor=executor, progress_emitter=emitter, worker_id="w-test"), fake


# ──────────────────────────────────────────────────────────────
# TaskScheduler:领取
# ──────────────────────────────────────────────────────────────

class TestClaim:
    @pytest.mark.asyncio
    async def test_claim_pending(self):
        tasks = {"t1": _task_row()}
        sched, _ = _make_scheduler(tasks)
        lease = await sched.claim_next_task()
        assert lease is not None
        assert lease.task_id == "t1"
        assert tasks["t1"]["status"] == TaskStatus.PREPARING.value
        assert tasks["t1"]["lease_owner"] == "w-test"
        assert tasks["t1"]["lease_expires_at"] is not None

    @pytest.mark.asyncio
    async def test_claim_none(self):
        tasks = {"t1": _task_row(status=TaskStatus.COMPLETED.value)}
        sched, _ = _make_scheduler(tasks)
        assert await sched.claim_next_task() is None

    @pytest.mark.asyncio
    async def test_claim_sets_preparing_phase(self):
        tasks = {"t1": _task_row()}
        sched, _ = _make_scheduler(tasks)
        await sched.claim_next_task()
        assert tasks["t1"]["current_phase"] == "preparing"


# ──────────────────────────────────────────────────────────────
# TaskScheduler:stuck 恢复
# ──────────────────────────────────────────────────────────────

class TestRecoverStale:
    @pytest.mark.asyncio
    async def test_marks_stale(self):
        past = datetime.now(timezone.utc) - timedelta(seconds=120)
        tasks = {"t1": _task_row(status=TaskStatus.RECON_RUNNING.value,
                                 lease_expires_at=past, current_phase="recon")}
        sched, _ = _make_scheduler(tasks)
        stuck = await sched.recover_stale_tasks()
        assert stuck == ["t1"]
        assert tasks["t1"]["status"] == TaskStatus.STUCK.value

    @pytest.mark.asyncio
    async def test_skips_fresh(self):
        future = datetime.now(timezone.utc) + timedelta(seconds=120)
        tasks = {"t1": _task_row(status=TaskStatus.RECON_RUNNING.value, lease_expires_at=future)}
        sched, _ = _make_scheduler(tasks)
        assert await sched.recover_stale_tasks() == []

    @pytest.mark.asyncio
    async def test_skips_terminal(self):
        tasks = {"t1": _task_row(status=TaskStatus.COMPLETED.value)}
        sched, _ = _make_scheduler(tasks)
        assert await sched.recover_stale_tasks() == []


# ──────────────────────────────────────────────────────────────
# TaskScheduler:执行
# ──────────────────────────────────────────────────────────────

class TestExecute:
    @pytest.mark.asyncio
    async def test_success_completes(self):
        async def executor(task, runtime_limits, cancel_callback, progress_callback):
            await progress_callback("recon_done", {"endpoints": 1})
            return FakeResult(success=True, findings=[("x",)])

        tasks = {"t1": _task_row(status=TaskStatus.PREPARING.value)}
        sched, _ = _make_scheduler(tasks, executor=executor)
        await sched.execute_task("t1")
        assert tasks["t1"]["status"] == TaskStatus.COMPLETED.value
        assert tasks["t1"]["lease_owner"] is None

    @pytest.mark.asyncio
    async def test_progress_advances_status(self):
        async def executor(task, runtime_limits, cancel_callback, progress_callback):
            await progress_callback("repo_prepared", {})
            await progress_callback("recon_done", {"endpoints": 2})
            await progress_callback("audit_done", {"findings": 1})
            await progress_callback("report_done", {})
            return FakeResult(success=True)

        tasks = {"t1": _task_row(status=TaskStatus.PREPARING.value)}
        sched, _ = _make_scheduler(tasks, executor=executor)
        await sched.execute_task("t1")
        assert tasks["t1"]["status"] == TaskStatus.COMPLETED.value

    @pytest.mark.asyncio
    async def test_failure_marks_failed(self):
        async def executor(task, runtime_limits, cancel_callback, progress_callback):
            return FakeResult(success=False, error="boom")

        tasks = {"t1": _task_row(status=TaskStatus.PREPARING.value)}
        sched, _ = _make_scheduler(tasks, executor=executor)
        await sched.execute_task("t1")
        assert tasks["t1"]["status"] == TaskStatus.FAILED.value

    @pytest.mark.asyncio
    async def test_degraded_result_marks_degraded(self):
        async def executor(task, runtime_limits, cancel_callback, progress_callback):
            return FakeResult(
                success=True,
                terminal_status=TaskStatus.DEGRADED.value,
                warnings=["asset_mapping: fallback failed"],
            )

        tasks = {"t1": _task_row(status=TaskStatus.PREPARING.value)}
        sched, _ = _make_scheduler(tasks, executor=executor)
        await sched.execute_task("t1")
        assert tasks["t1"]["status"] == TaskStatus.DEGRADED.value

    @pytest.mark.asyncio
    async def test_budget_exceeded_marks_stuck(self):
        async def executor(task, runtime_limits, cancel_callback, progress_callback):
            raise BudgetExceededError(REASON_LLM_BUDGET, "300 > 300")

        events = []
        tasks = {"t1": _task_row(status=TaskStatus.PREPARING.value, current_phase="recon")}

        async def emit(tid, et, meta):
            events.append((et, meta))

        sched, _ = _make_scheduler(tasks, executor=executor, emitter=emit)
        await sched.execute_task("t1")
        assert tasks["t1"]["status"] == TaskStatus.STUCK.value
        assert any(et == "task_stuck" and m["reason"] == REASON_LLM_BUDGET for et, m in events)

    @pytest.mark.asyncio
    async def test_exception_marks_failed(self):
        async def executor(task, runtime_limits, cancel_callback, progress_callback):
            raise RuntimeError("kaboom")

        tasks = {"t1": _task_row(status=TaskStatus.PREPARING.value)}
        sched, _ = _make_scheduler(tasks, executor=executor)
        await sched.execute_task("t1")
        assert tasks["t1"]["status"] == TaskStatus.FAILED.value

    @pytest.mark.asyncio
    async def test_cancelled_skipped(self):
        async def executor(task, runtime_limits, cancel_callback, progress_callback):
            raise AssertionError("should not run")

        tasks = {"t1": _task_row(status=TaskStatus.CANCELLED.value)}
        sched, _ = _make_scheduler(tasks, executor=executor)
        await sched.execute_task("t1")
        assert tasks["t1"]["status"] == TaskStatus.CANCELLED.value

    @pytest.mark.asyncio
    async def test_emitter_receives_events(self):
        async def executor(task, runtime_limits, cancel_callback, progress_callback):
            return FakeResult(success=True)

        events = []
        tasks = {"t1": _task_row(status=TaskStatus.PREPARING.value)}

        def emit(tid, et, meta):
            events.append((et, meta))

        sched, _ = _make_scheduler(tasks, executor=executor, emitter=emit)
        await sched.execute_task("t1")
        types = [et for et, _ in events]
        assert "task_start" in types
        assert "task_complete" in types

    @pytest.mark.asyncio
    async def test_missing_task_logs_and_returns(self):
        async def executor(task, runtime_limits, cancel_callback, progress_callback):
            raise AssertionError("should not run")

        tasks = {}
        sched, _ = _make_scheduler(tasks, executor=executor)
        await sched.execute_task("nope")


# ──────────────────────────────────────────────────────────────
# TaskScheduler:并发分发(多任务并行消化)
# ──────────────────────────────────────────────────────────────

class TestWorkerConcurrency:
    @pytest.mark.asyncio
    async def test_dispatcher_runs_tasks_concurrently(self):
        """max_concurrent_tasks=2 时,分发器应让 2 个任务并行执行(峰值并发=2)。"""
        active = 0
        peak = 0
        release = asyncio.Event()

        async def executor(task, runtime_limits, cancel_callback, progress_callback):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            try:
                await asyncio.wait_for(release.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
            active -= 1
            return FakeResult(success=True)

        tasks = {f"t{i}": _task_row() for i in range(3)}
        gates = ConcurrencyGates(AgentConfig(env=EnvPreset.TESTING, max_concurrent_tasks=2))
        fake = FakeSession(tasks)

        @asynccontextmanager
        async def fake_scope():
            yield fake

        import core.task_scheduler as ts_mod
        ts_mod.session_scope = fake_scope
        sched = TaskScheduler(task_executor=executor, worker_id="w-test", gates=gates)

        loop_task = asyncio.create_task(sched.run_worker_loop(poll_interval=0.02))
        # 等到峰值并发达到 2(或超时)
        for _ in range(100):
            if peak >= 2:
                break
            await asyncio.sleep(0.02)
        release.set()
        sched.stop()
        loop_task.cancel()
        try:
            await loop_task
        except (asyncio.CancelledError, Exception):
            pass

        assert peak == 2, f"期望峰值并发=2,实际={peak}"

    @pytest.mark.asyncio
    async def test_run_task_and_release_frees_slot_on_error(self):
        """派发执行即使异常也必须释放并发槽位。"""
        async def executor(task, runtime_limits, cancel_callback, progress_callback):
            raise RuntimeError("boom")

        tasks = {"t1": _task_row(status=TaskStatus.PREPARING.value)}
        gates = ConcurrencyGates(AgentConfig(env=EnvPreset.TESTING, max_concurrent_tasks=1))
        sched, _ = _make_scheduler(tasks, executor=executor)
        sched._gates = gates
        await gates.acquire_task_slot()
        gates.release_task_slot()  # sanity: 可获取可释放
        await sched._run_task_and_release("t1")
        # 槽位应已释放:能立即再次获取
        await asyncio.wait_for(gates.acquire_task_slot(), timeout=0.5)
        gates.release_task_slot()


# ──────────────────────────────────────────────────────────────
# TaskScheduler:取消
# ──────────────────────────────────────────────────────────────

class TestCancel:
    @pytest.mark.asyncio
    async def test_cancel_running(self):
        tasks = {"t1": _task_row(status=TaskStatus.RECON_RUNNING.value)}
        sched, _ = _make_scheduler(tasks)
        assert await sched.cancel_task("t1") is True
        assert tasks["t1"]["status"] == TaskStatus.CANCELLED.value

    @pytest.mark.asyncio
    async def test_cancel_completed_fails(self):
        tasks = {"t1": _task_row(status=TaskStatus.COMPLETED.value)}
        sched, _ = _make_scheduler(tasks)
        assert await sched.cancel_task("t1") is False

    @pytest.mark.asyncio
    async def test_cancel_pending(self):
        tasks = {"t1": _task_row(status=TaskStatus.PENDING.value)}
        sched, _ = _make_scheduler(tasks)
        assert await sched.cancel_task("t1") is True
        assert tasks["t1"]["status"] == TaskStatus.CANCELLED.value


class TestPhaseMapping:
    def test_phase_for_status(self):
        assert _phase_for_status(TaskStatus.RECON_RUNNING) == "recon"
        assert _phase_for_status(TaskStatus.AUDIT_RUNNING) == "audit"
        assert _phase_for_status(TaskStatus.REPORT_RUNNING) == "report"
        assert _phase_for_status(TaskStatus.COMPLETED) is None
