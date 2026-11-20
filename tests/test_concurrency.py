"""B3 预算适配器 + RuntimeLimits.near_limit 测试。"""

import pytest

from core.runtime_limits import BudgetExceededError, RuntimeLimits
from orchestration.concurrency import BudgetExceeded, RuntimeLimitsBudget, TaskBudget


class TestRuntimeLimitsNearLimit:
    def test_near_limit_false_at_start(self):
        rl = RuntimeLimits(max_llm_calls=100, max_tool_calls=1000, max_cost_cents=1000)
        assert rl.near_limit is False

    def test_near_limit_llm_at_90_percent(self):
        rl = RuntimeLimits(max_llm_calls=10, max_tool_calls=1000, max_cost_cents=1000)
        rl._llm_calls = 9
        assert rl.near_limit is True

    def test_near_limit_cost_at_90_percent(self):
        rl = RuntimeLimits(max_llm_calls=100, max_tool_calls=1000, max_cost_cents=100)
        rl._cost_cents = 90
        assert rl.near_limit is True

    def test_near_limit_tool_at_90_percent(self):
        rl = RuntimeLimits(max_llm_calls=100, max_tool_calls=10, max_cost_cents=1000)
        rl._tool_calls = 9
        assert rl.near_limit is True


class TestRuntimeLimitsBudget:
    @pytest.mark.asyncio
    async def test_charge_delegates_record_llm_call(self):
        rl = RuntimeLimits(max_llm_calls=10)
        budget = RuntimeLimitsBudget(rl)
        await budget.charge(llm_calls=2)
        snap = await rl.snapshot()
        assert snap.llm_calls == 2

    @pytest.mark.asyncio
    async def test_charge_exceeded_maps_to_budget_exceeded(self):
        rl = RuntimeLimits(max_llm_calls=1)
        budget = RuntimeLimitsBudget(rl)
        await budget.charge(llm_calls=1)
        with pytest.raises(BudgetExceeded):
            await budget.charge(llm_calls=1)

    @pytest.mark.asyncio
    async def test_near_limit_reflects_runtime_limits(self):
        rl = RuntimeLimits(max_llm_calls=10, max_tool_calls=1000, max_cost_cents=1000)
        rl._llm_calls = 9
        budget = RuntimeLimitsBudget(rl)
        assert budget.near_limit is True

    @pytest.mark.asyncio
    async def test_charge_zero_is_noop(self):
        rl = RuntimeLimits(max_llm_calls=1)
        budget = RuntimeLimitsBudget(rl)
        await budget.charge(llm_calls=0)
        snap = await rl.snapshot()
        assert snap.llm_calls == 0


class TestTaskBudgetPreserved:
    @pytest.mark.asyncio
    async def test_task_budget_still_works(self):
        budget = TaskBudget(max_llm_calls=2, max_cost_cents=100)
        await budget.charge(llm_calls=1, cost_cents=10)
        assert budget.llm_calls_used == 1
        assert budget.cost_cents_used == 10
