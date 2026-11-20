"""运行时硬预算 + 并发闸门。
对应文档 §6.1.2 硬性工程约束。优先级高于 Agent 自主决策。
LLM 不能绕过这些限制;达到任一硬闸门时,任务必须进入 stuck 或 failed。

两类闸门:
  1. RuntimeLimits:单任务级硬预算计数器(hard_deadline / max_llm_calls / max_tool_calls / max_cost / max_endpoints)
     线程安全(asyncio.Lock),供 TaskScheduler 和 Agent 在检查点调用。
  2. ConcurrencyGates:进程级信号量(MAX_CONCURRENT_TASKS / GLOBAL_LLM_CONCURRENCY / GLOBAL_MCP_CONCURRENCY)
     供 worker / LLMClient / tool_executor 在调用前 acquire。
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from core.config import AgentConfig, get_config

log = logging.getLogger("audit.runtime")


# ──────────────────────────────────────────────────────────────
# 预算超限原因(对齐文档 §6.1.2 task_stuck reason)
# ──────────────────────────────────────────────────────────────

REASON_HARD_DEADLINE = "hard_deadline"
REASON_LLM_BUDGET = "llm_budget_exceeded"
REASON_TOOL_BUDGET = "tool_budget_exceeded"
REASON_COST_BUDGET = "cost_budget_exceeded"
REASON_ENDPOINT_BUDGET = "endpoint_budget_exceeded"
REASON_TOOL_BUDGET_PER_ENDPOINT = "tool_budget_per_endpoint_exceeded"

TERMINAL_REASONS = frozenset({
    REASON_HARD_DEADLINE, REASON_LLM_BUDGET, REASON_TOOL_BUDGET,
    REASON_COST_BUDGET, REASON_ENDPOINT_BUDGET,
})


class BudgetExceededError(Exception):
    """预算耗尽。携带 reason 供 TaskScheduler 决定 stuck / failed。

    per_endpoint=True 表示这是单接口级超限(应标 failed 该接口,继续其他),
    False 表示任务级超限(应标 stuck 整个任务)。
    """

    def __init__(self, reason: str, detail: str = "", per_endpoint: bool = False) -> None:
        self.reason = reason
        self.detail = detail
        self.per_endpoint = per_endpoint
        super().__init__(f"{reason}: {detail}" if detail else reason)


# ──────────────────────────────────────────────────────────────
# 单任务运行时预算计数器
# ──────────────────────────────────────────────────────────────

@dataclass
class BudgetSnapshot:
    """预算快照(供 SSE task_stuck.metadata.budget_snapshot 使用)。"""

    llm_calls: int = 0
    tool_calls: int = 0
    cost_cents: int = 0
    elapsed_seconds: float = 0.0
    endpoints_discovered: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "llm_calls": self.llm_calls,
            "tool_calls": self.tool_calls,
            "cost_cents": self.cost_cents,
            "elapsed_seconds": round(self.elapsed_seconds, 1),
            "endpoints_discovered": self.endpoints_discovered,
        }


class RuntimeLimits:
    """单任务级硬预算计数器。线程安全(asyncio.Lock)。

    设计要点(文档 §6.1.2):
    - 预算计数不能只存内存 LLM 上下文里;LLM 只能看到剩余预算摘要,不能决定忽略预算。
      本类是任务级权威计数器,由 TaskScheduler 注入到 Agent 的 cancel_callback 与检查点。
    - 检查点:每次 LLM 调用前后 / 工具调用前后 / 派发 endpoint_auditor 前 / 每轮 ReAct 迭代开始。
    - hard_deadline 是整个任务的墙钟硬截止;timeout_seconds 用于按比例覆盖 Agent 角色超时,二者不混用。
    """

    def __init__(
        self,
        hard_deadline_seconds: int = 7200,
        max_llm_calls: int = 100_000,
        max_tool_calls: int = 100_000,
        max_tool_calls_per_endpoint: int = 500,
        max_cost_cents: int = 100_000,
        max_endpoints: int = 1000,
    ) -> None:
        self.hard_deadline_seconds = hard_deadline_seconds
        self.max_llm_calls = max_llm_calls
        self.max_tool_calls = max_tool_calls
        self.max_tool_calls_per_endpoint = max_tool_calls_per_endpoint
        self.max_cost_cents = max_cost_cents
        self.max_endpoints = max_endpoints

        self._lock = asyncio.Lock()
        self._llm_calls = 0
        self._tool_calls = 0
        self._cost_cents = 0
        self._endpoints = 0
        self._start_time = time.monotonic()
        # per-endpoint 工具调用计数:endpoint_id -> count
        self._endpoint_tool_counts: dict[int, int] = {}
        # 是否已终止(避免重复抛错)
        self._terminated_reason: str | None = None
        self._last_terminate_detail: str = ""

    @classmethod
    def from_config(cls, config: AgentConfig | None = None) -> "RuntimeLimits":
        cfg = config or get_config()
        return cls(
            hard_deadline_seconds=cfg.task_hard_deadline_seconds,
            max_llm_calls=cfg.max_llm_calls_per_task,
            max_tool_calls=cfg.max_tool_calls_per_task,
            max_tool_calls_per_endpoint=cfg.max_tool_calls_per_endpoint,
            max_cost_cents=cfg.max_cost_cents_per_task,
            max_endpoints=cfg.max_endpoints_per_task,
        )

    @classmethod
    def from_task(cls, task: dict) -> "RuntimeLimits":
        """从 tasks 行字段构造(任务级覆盖优先于 config 默认)。"""
        return cls(
            hard_deadline_seconds=task.get("hard_deadline_seconds") or 28800,
            max_llm_calls=task.get("max_llm_calls") or get_config().max_llm_calls_per_task,
            max_tool_calls=task.get("max_tool_calls") or get_config().max_tool_calls_per_task,
            max_tool_calls_per_endpoint=task.get("max_tool_calls_per_endpoint") or get_config().max_tool_calls_per_endpoint,
            max_cost_cents=task.get("max_cost_cents") or get_config().max_cost_cents_per_task,
            max_endpoints=task.get("max_endpoints") or get_config().max_endpoints_per_task,
        )

    @property
    def elapsed_seconds(self) -> float:
        return time.monotonic() - self._start_time

    async def snapshot(self) -> BudgetSnapshot:
        async with self._lock:
            return BudgetSnapshot(
                llm_calls=self._llm_calls,
                tool_calls=self._tool_calls,
                cost_cents=self._cost_cents,
                elapsed_seconds=self.elapsed_seconds,
                endpoints_discovered=self._endpoints,
            )

    @property
    def terminated_reason(self) -> str | None:
        return self._terminated_reason

    @property
    def last_terminate_detail(self) -> str:
        return self._last_terminate_detail

    @property
    def near_limit(self) -> bool:
        """任一预算用量 >=90% 时提示降级（读快照近似值，无需加锁）。"""
        return (
            self._llm_calls / max(1, self.max_llm_calls) >= 0.9
            or self._cost_cents / max(1, self.max_cost_cents) >= 0.9
            or self._tool_calls / max(1, self.max_tool_calls) >= 0.9
        )

    # ── 检查点 ──

    async def check_hard_deadline(self) -> None:
        """墙钟硬截止。任务级超限 → stuck。"""
        if self.elapsed_seconds > self.hard_deadline_seconds:
            await self._terminate(REASON_HARD_DEADLINE, f"{self.elapsed_seconds:.0f}s > {self.hard_deadline_seconds}s")

    async def record_llm_call(self, cost_cents: int = 0) -> None:
        """LLM 调用后累加。检查点:调用次数 + 成本 + hard deadline。"""
        async with self._lock:
            self._llm_calls += 1
            self._cost_cents += cost_cents
            llm = self._llm_calls
            cost = self._cost_cents
        if llm > self.max_llm_calls:
            await self._terminate(REASON_LLM_BUDGET, f"{llm} > {self.max_llm_calls}")
            return
        if cost > self.max_cost_cents:
            await self._terminate(REASON_COST_BUDGET, f"{cost} > {self.max_cost_cents}")
            return
        await self.check_hard_deadline()

    async def record_tool_call(self, endpoint_id: int | None = None) -> None:
        """工具调用后累加。任务级 + 单接口级双重检查。

        单接口超限(per_endpoint=True)由调用方决定标 failed 该接口而非 stuck 整任务。
        """
        async with self._lock:
            self._tool_calls += 1
            total = self._tool_calls
            ep_count = None
            if endpoint_id is not None:
                self._endpoint_tool_counts[endpoint_id] = self._endpoint_tool_counts.get(endpoint_id, 0) + 1
                ep_count = self._endpoint_tool_counts[endpoint_id]
        if total > self.max_tool_calls:
            await self._terminate(REASON_TOOL_BUDGET, f"{total} > {self.max_tool_calls}")
            return
        if endpoint_id is not None and ep_count is not None and ep_count > self.max_tool_calls_per_endpoint:
            # 单接口超限:抛 per_endpoint,不终止整个任务
            raise BudgetExceededError(
                REASON_TOOL_BUDGET_PER_ENDPOINT,
                f"endpoint {endpoint_id}: {ep_count} > {self.max_tool_calls_per_endpoint}",
                per_endpoint=True,
            )
        await self.check_hard_deadline()

    async def record_endpoints(self, count: int) -> None:
        """recon 后登记发现的接口数。超限 → stuck(提示用户缩小范围)。"""
        async with self._lock:
            self._endpoints = count
        if count > self.max_endpoints:
            await self._terminate(REASON_ENDPOINT_BUDGET, f"{count} > {self.max_endpoints}")

    async def check_before_dispatch_endpoint(self) -> None:
        """派发 endpoint_auditor/reflection 前检查剩余预算 + hard deadline。"""
        async with self._lock:
            llm = self._llm_calls
            tool = self._tool_calls
        # 剩余预算不足以再跑一个接口(经验值:至少留 3 次 LLM + 5 次工具)
        if llm + 3 > self.max_llm_calls:
            await self._terminate(REASON_LLM_BUDGET, f"剩余 LLM 预算不足: {llm}/{self.max_llm_calls}")
        if tool + 5 > self.max_tool_calls:
            await self._terminate(REASON_TOOL_BUDGET, f"剩余工具预算不足: {tool}/{self.max_tool_calls}")
        await self.check_hard_deadline()

    def make_cancel_callback(self):
        """构造 cancel_callback 供 Agent 使用:预算终止时返回 True。"""
        def _cb() -> bool:
            return self._terminated_reason is not None
        return _cb

    async def _terminate(self, reason: str, detail: str) -> None:
        """标记任务级终止(幂等,只记第一次)。"""
        if self._terminated_reason is None:
            self._terminated_reason = reason
            self._last_terminate_detail = detail
            log.warning("任务预算终止: %s (%s)", reason, detail)
        raise BudgetExceededError(reason, detail, per_endpoint=False)


# ──────────────────────────────────────────────────────────────
# 进程级并发信号量闸门
# ──────────────────────────────────────────────────────────────

class ConcurrencyGates:
    """进程级并发信号量。文档 §6.1.2 全局并发闸门。

    - max_concurrent_tasks:同一进程/部署内最多同时跑几个审计任务
    - llm_semaphore:所有任务共享的 LLM 并发信号量(LLMClient.chat 前 acquire)
    - mcp_semaphore:所有任务共享的 MCP 工具并发信号量(tool_executor.execute 前 acquire)
    - endpoint_semaphore_factory:单任务内 endpoint_auditor 并发(每任务独立 Semaphore)
    """

    def __init__(self, config: AgentConfig | None = None) -> None:
        cfg = config or get_config()
        self._task_semaphore = asyncio.Semaphore(cfg.max_concurrent_tasks)
        self.llm_semaphore = asyncio.Semaphore(cfg.global_llm_concurrency)
        self.mcp_semaphore = asyncio.Semaphore(cfg.global_mcp_concurrency)
        self._endpoint_concurrency_per_task = cfg.max_endpoint_concurrency_per_task
        self._endpoint_sems: dict[str, asyncio.Semaphore] = {}

    def task_slot(self):
        """任务级并发槽位(async contextmanager)。"""
        return _slot(self._task_semaphore)

    async def acquire_task_slot(self) -> None:
        """获取一个任务并发槽位(供 worker 分发器手动管理生命周期)。"""
        await self._task_semaphore.acquire()

    def release_task_slot(self) -> None:
        """释放一个任务并发槽位。"""
        self._task_semaphore.release()

    def llm_slot(self):
        return _slot(self.llm_semaphore)

    def mcp_slot(self):
        return _slot(self.mcp_semaphore)

    def endpoint_semaphore(self, task_id: str) -> asyncio.Semaphore:
        """为单任务创建/复用 endpoint 并发信号量。"""
        if task_id not in self._endpoint_sems:
            self._endpoint_sems[task_id] = asyncio.Semaphore(self._endpoint_concurrency_per_task)
        return self._endpoint_sems[task_id]

    def release_task(self, task_id: str) -> None:
        """任务结束后清理其 endpoint 信号量。"""
        self._endpoint_sems.pop(task_id, None)


class _slot:
    """轻量 async contextmanager 包装 Semaphore。"""

    def __init__(self, sem: asyncio.Semaphore) -> None:
        self._sem = sem

    async def __aenter__(self) -> "_slot":
        await self._sem.acquire()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        self._sem.release()


# ──────────────────────────────────────────────────────────────
# 进程级单例
# ──────────────────────────────────────────────────────────────

_gates: ConcurrencyGates | None = None


def get_concurrency_gates() -> ConcurrencyGates:
    global _gates
    if _gates is None:
        _gates = ConcurrencyGates()
    return _gates


def reset_concurrency_gates() -> None:
    """测试用:重置单例(下次 get 重新创建)。"""
    global _gates
    _gates = None