"""sub-agent 预算护栏。

对应方案 §六。保留 TaskBudget / RuntimeLimitsBudget 供其他阶段使用。
旧的 run_sub_agents / _run_with_retry 已被 orchestration/endpoint_workers.py 的
固定 DB Worker Pool 替代(方案 §7.3)。
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, TypeVar

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from core.config import AgentConfig

T = TypeVar("T")


class BudgetExceeded(Exception):
    """任务级 token / 费用预算耗尽。"""


@dataclass
class TaskBudget:
    """任务级预算计数器(线程安全由单事件循环 + 锁保证)。"""

    max_llm_calls: int
    max_cost_cents: int
    llm_calls_used: int = 0
    cost_cents_used: int = 0
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    async def charge(self, llm_calls: int = 0, cost_cents: int = 0) -> None:
        """扣减预算,超限抛 BudgetExceeded。接近阈值由调用方决定是否降级。"""
        async with self._lock:
            if self.llm_calls_used + llm_calls > self.max_llm_calls:
                raise BudgetExceeded(
                    f"LLM 调用超预算: {self.llm_calls_used}+{llm_calls} > {self.max_llm_calls}"
                )
            if self.cost_cents_used + cost_cents > self.max_cost_cents:
                raise BudgetExceeded(
                    f"费用超预算: {self.cost_cents_used}+{cost_cents} > {self.max_cost_cents}"
                )
            self.llm_calls_used += llm_calls
            self.cost_cents_used += cost_cents

    @property
    def near_limit(self) -> bool:
        """预算用量 >=90% 时提示降级为仅高危类型。"""
        call_ratio = self.llm_calls_used / max(1, self.max_llm_calls)
        cost_ratio = self.cost_cents_used / max(1, self.max_cost_cents)
        return call_ratio >= 0.9 or cost_ratio >= 0.9


class RuntimeLimitsBudget:
    """把 RuntimeLimits 适配成预算接口（B3 统一，避免双轨记账）。"""

    def __init__(self, limits) -> None:
        self._l = limits

    async def charge(self, llm_calls: int = 0, cost_cents: int = 0) -> None:
        from core.runtime_limits import BudgetExceededError

        try:
            for _ in range(llm_calls):
                await self._l.record_llm_call(cost_cents=cost_cents)
        except BudgetExceededError as e:
            raise BudgetExceeded(str(e)) from e

    @property
    def near_limit(self) -> bool:
        return bool(getattr(self._l, "near_limit", False))
