"""M5 Agent 基础框架测试(用 mock LLM,不依赖真实 API)。"""

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from core.agent_base import BaseAgent, ReActStep, AgentResult
from core.config import AgentConfig, EnvPreset, RoleLimits
from core.context import ContextManager
from core.errors import AgentCancelledError
from core.llm import LLMClient, LLMResponse, Message, ToolCall


def _make_llm(responses: list[str | Message]) -> MagicMock:
    """构造 mock LLM,按顺序返回 responses。"""
    calls = {"i": 0}

    async def fake_chat(messages, tools=None, temperature=0.2, max_tokens=16384):
        i = calls["i"]
        calls["i"] += 1
        r = responses[i] if i < len(responses) else responses[-1]
        if isinstance(r, str):
            msg = Message(role="assistant", content=r)
        else:
            msg = r
        return LLMResponse(message=msg, input_tokens=10, output_tokens=20,
                           model="mock", finish_reason="stop")

    mock = MagicMock()
    mock.chat = fake_chat
    return mock


def _make_agent(llm, tools=None, tool_executor=None, role="endpoint_auditor",
                max_iter=10, timeout=60, cancel_callback=None):
    ctx = ContextManager(token_budget=100000, max_keep_messages=5)
    limits = RoleLimits(role=role, max_iterations=max_iter, timeout_seconds=timeout)
    return BaseAgent(
        role=role, llm=llm, context=ctx,
        tools=tools, tool_executor=tool_executor,
        limits=limits, cancel_callback=cancel_callback,
    )


class TestReActParsing:
    def test_parse_final_answer(self):
        agent = _make_agent(_make_llm([]))
        msg = Message(role="assistant", content="Thought: done\nFinal Answer: 安全")
        step = agent._parse_react(msg, 1)
        assert step.is_final
        assert step.final_answer == "安全"

    def test_parse_action(self):
        agent = _make_agent(_make_llm([]))
        msg = Message(role="assistant",
                      content="Thought: need to read\nAction: read_file\nAction Input: {\"path\":\"a.java\"}")
        step = agent._parse_react(msg, 1)
        assert step.action == "read_file"
        assert "a.java" in step.action_input

    def test_parse_tool_calls_fallback(self):
        agent = _make_agent(_make_llm([]))
        msg = Message(role="assistant", content="thinking",
                      tool_calls=[ToolCall(id="t1", name="search", arguments='{"q":"x"}')])
        step = agent._parse_react(msg, 1)
        assert step.action == "search"


class TestTerminationConditions:
    @pytest.mark.asyncio
    async def test_final_answer_terminates(self):
        """终止条件 2:LLM 输出 Final Answer。"""
        llm = _make_llm(["Thought: x\nFinal Answer: done"])
        agent = _make_agent(llm)
        r = await agent.run("审计这个接口")
        assert r.success and r.final_answer == "done"
        assert r.termination_reason == "final_answer"
        assert r.iterations_used == 1

    @pytest.mark.asyncio
    async def test_max_iterations_forced_summary(self):
        """终止条件 1:max_iterations → 强制总结。"""
        # 前 N 轮只输出 Thought+Action,最后一轮强制总结输出 Final Answer
        responses = []
        for i in range(5):
            responses.append(f"Thought: step {i}\nAction: probe\nAction Input: {{}}")
        responses.append("Thought: 总结\nFinal Answer: 总结结果")
        llm = _make_llm(responses)
        # mock tool_executor 返回结果
        async def exec_tool(name, inp):
            return "ok"
        agent = _make_agent(llm, tool_executor=exec_tool, max_iter=3)
        r = await agent.run("审计")
        assert r.success
        assert "forced_summary" in r.termination_reason
        assert r.iterations_used == 3

    @pytest.mark.asyncio
    async def test_cancellation(self):
        """终止条件 3:用户取消。"""
        llm = _make_llm(["Thought: working\nAction: probe\nAction Input: {}",
                         "Thought: more\nAction: probe\nAction Input: {}"])
        async def exec_tool(name, inp):
            return "ok"
        def cancel_cb():
            return True  # 立即取消
        agent = _make_agent(llm, tool_executor=exec_tool, cancel_callback=cancel_cb)
        r = await agent.run("审计")
        assert not r.success
        assert r.termination_reason == "cancelled"

    @pytest.mark.asyncio
    async def test_consecutive_empty(self):
        """终止条件 4:连续空响应(main=5)。"""
        responses = ["", "", "", "", "", "Final Answer: empty result"]
        llm = _make_llm(responses)
        agent = _make_agent(llm, role="main", max_iter=10)
        r = await agent.run("审计")
        # main 的 _max_empty=5,5 次空响应后强制总结
        assert "forced_summary:consecutive_empty" in r.termination_reason

    @pytest.mark.asyncio
    async def test_format_error(self):
        """终止条件 5:连续格式错误(有 Thought 但无 Action)。"""
        # 3 次只有 Thought 无 Action 无 Final
        responses = [
            "Thought: thinking",  # 无 Action 无 Final
            "Thought: still thinking",  # 无 Action 无 Final
            "Thought: more thinking",  # 无 Action 无 Final → 触发
            "Final Answer: done",
        ]
        llm = _make_llm(responses)
        agent = _make_agent(llm, max_iter=10)
        r = await agent.run("审计")
        assert "forced_summary:format_error" in r.termination_reason


class TestDeadLoopDetection:
    @pytest.mark.asyncio
    async def test_repeated_tool_call_detected(self):
        """死循环检测 1:同一工具+同一参数连续 3 次。"""
        # 第 3 次调用 probe 会触发检测,返回干预提示而非执行
        responses = [
            "Thought: a\nAction: probe\nAction Input: {}",
            "Thought: b\nAction: probe\nAction Input: {}",
            "Thought: c\nAction: probe\nAction Input: {}",  # 第 3 次 → 检测
            "Thought: done\nFinal Answer: ok",
        ]
        llm = _make_llm(responses)
        exec_calls = []

        async def exec_tool(name, inp):
            exec_calls.append((name, inp))
            return "ok"
        agent = _make_agent(llm, tool_executor=exec_tool, max_iter=10)
        r = await agent.run("审计")
        # probe 只应被实际执行 2 次(第 3 次被检测拦截)
        probe_calls = [c for c in exec_calls if c[0] == "probe"]
        assert len(probe_calls) <= 2

    @pytest.mark.asyncio
    async def test_sub_agent_repeat_detection(self):
        """死循环检测 3:重复子 Agent 调度。"""
        agent = _make_agent(_make_llm([]), role="audit")
        assert agent.add_sub_agent_dispatch("recon") is False  # 第 1 次 OK
        assert agent.add_sub_agent_dispatch("recon") is False  # 第 2 次 OK
        assert agent.add_sub_agent_dispatch("recon") is True   # 第 3 次 → 检测


class TestContextCompression:
    @pytest.mark.asyncio
    async def test_compress_triggered_on_high_tokens(self):
        """上下文压缩:token 超阈值触发。"""
        ctx = ContextManager(token_budget=100, compression_threshold=0.5, max_keep_messages=2)
        # 填充大量历史
        for i in range(20):
            ctx.add_user(f"message number {i} " * 20)
            ctx.add_assistant(Message(role="assistant", content=f"reply {i} " * 20))
        assert ctx.estimate_tokens() > 50  # 超阈值

        # mock LLM 压缩
        async def fake_chat(messages, **kw):
            return LLMResponse(message=Message(role="assistant", content="压缩摘要"),
                               model="mock")
        mock_llm = MagicMock()
        mock_llm.chat = fake_chat
        result = await ctx.compress(mock_llm)
        assert result.compressed
        assert len(ctx.history) <= 2 + 5  # 保留区 + 可能的边界


class TestToolPairing:
    def test_orphan_tool_result_removed(self):
        """tool 配对保护:孤立 tool 结果被移除。"""
        from core.context import ContextManager
        ctx = ContextManager()
        ctx.history = [
            Message(role="tool", content="orphan result", tool_call_id="nonexistent"),
            Message(role="user", content="hi"),
        ]
        cleaned = ContextManager._ensure_tool_pairing(ctx.history)
        # 孤立 tool 结果被移除
        assert not any(m.role == "tool" for m in cleaned)

    def test_paired_tool_kept(self):
        ctx = ContextManager()
        ctx.history = [
            Message(role="user", content="run"),
            Message(role="assistant", content="", tool_calls=[ToolCall(id="t1", name="f", arguments="{}")]),
            Message(role="tool", content="result", tool_call_id="t1"),
        ]
        cleaned = ContextManager._ensure_tool_pairing(ctx.history)
        assert any(m.role == "tool" and m.tool_call_id == "t1" for m in cleaned)
        assert any(m.role == "assistant" and m.tool_calls for m in cleaned)

    def test_assistant_with_tool_calls_no_result_stripped(self):
        """assistant 带 tool_calls 但无对应 tool 结果 → 保留 content 丢弃 tool_calls。"""
        ctx = ContextManager()
        ctx.history = [
            Message(role="user", content="go"),
            Message(role="assistant", content="thinking", tool_calls=[ToolCall(id="t2", name="f", arguments="{}")]),
        ]
        cleaned = ContextManager._ensure_tool_pairing(ctx.history)
        asst = [m for m in cleaned if m.role == "assistant"]
        assert len(asst) == 1
        assert not asst[0].tool_calls  # tool_calls 被清掉
        assert asst[0].content == "thinking"


class TestAgentTimeout:
    @pytest.mark.asyncio
    async def test_timeout_terminates(self):
        """Agent 整体超时:asyncio.wait_for 包裹。"""
        async def slow_chat(messages, tools=None, temperature=0.2, max_tokens=16384):
            await asyncio.sleep(10)
            return LLMResponse(message=Message(role="assistant", content="Final Answer: late"),
                               model="mock")
        mock_llm = MagicMock()
        mock_llm.chat = slow_chat
        agent = _make_agent(mock_llm, timeout=1)  # 1 秒超时
        r = await agent.run("审计")
        assert not r.success
        assert r.termination_reason == "timeout"


class TestForceSummarize:
    @pytest.mark.asyncio
    async def test_force_summarize_produces_answer(self):
        """强制总结兜底:循环耗尽后追加提示产出 Final Answer。"""
        responses = [
            "Thought: s1\nAction: probe\nAction Input: {}",
            "Thought: s2\nAction: probe\nAction Input: {}",
            "Thought: s3\nAction: probe\nAction Input: {}",
            "Thought: 总结完成\nFinal Answer: 审计结论:3 个步骤已完成",
        ]

        async def exec_tool(name, inp):
            return "ok"
        llm = _make_llm(responses)
        agent = _make_agent(llm, tool_executor=exec_tool, max_iter=3)
        r = await agent.run("审计")
        assert r.success
        assert r.final_answer == "审计结论:3 个步骤已完成"
        assert r.iterations_used == 3


class TestChargeToolBudgetG3:
    @pytest.mark.asyncio
    async def test_charge_tool_budget_passes_endpoint_id(self, monkeypatch):
        from unittest.mock import AsyncMock

        mock_limits = AsyncMock()
        monkeypatch.setattr("core.llm_monitor.get_runtime_limits", lambda: mock_limits)
        monkeypatch.setattr("core.llm_monitor.get_endpoint_id", lambda: "42")

        agent = _make_agent(_make_llm([]))
        await agent._charge_tool_budget()

        mock_limits.record_tool_call.assert_awaited_once_with(endpoint_id=42)

    @pytest.mark.asyncio
    async def test_charge_tool_budget_skips_without_limits(self, monkeypatch):
        monkeypatch.setattr("core.llm_monitor.get_runtime_limits", lambda: None)

        agent = _make_agent(_make_llm([]))
        await agent._charge_tool_budget()


class TestCompleteOnce:
    @pytest.mark.asyncio
    async def test_complete_once_emits_llm_request_event(self, monkeypatch):
        events: list[dict] = []

        async def _capture(event_type, message="", phase=None, metadata=None, agent_name=""):
            events.append({
                "event_type": event_type,
                "message": message,
                "metadata": metadata,
                "agent_name": agent_name,
            })

        monkeypatch.setattr("core.agent_base.emit_event", _capture)

        llm = _make_llm(['{"ok": true}'])
        ctx = ContextManager()
        ctx.add_system("system prompt")
        agent = BaseAgent(
            role="main",
            llm=llm,
            context=ctx,
            limits=RoleLimits(role="main", max_iterations=5, timeout_seconds=60),
        )
        result = await agent.complete_once("user prompt", temperature=0.2)

        assert result == '{"ok": true}'
        assert len(events) == 2
        assert events[0]["event_type"] == "llm_request"
        assert events[0]["agent_name"] == "main"
        assert events[0]["metadata"]["iteration"] == 0
        assert events[0]["metadata"]["tools_count"] == 0
        assert "单次产物调用" in events[0]["message"]
        assert events[1]["event_type"] == "llm_response"
        assert events[1]["metadata"]["is_final"] is True
        assert events[1]["metadata"]["content"] == '{"ok": true}'


class TestRunRecorder:
    """P5: AgentBase 内建 agent_runs 生命周期记账。"""

    def _recorder(self, records: list):
        from core.agent_base import RunRecorder

        async def start(task_id, role):
            records.append(("start", task_id, role))
            return 42

        async def finish(run_id, status, error=""):
            records.append(("finish", run_id, status, error))

        return RunRecorder(start=start, finish=finish)

    @pytest.mark.asyncio
    async def test_success_records_completed(self):
        records: list = []
        llm = _make_llm(["Thought: x\nFinal Answer: done"])
        agent = _make_agent(llm)
        agent.task_id = "t-rec"
        agent.run_recorder = self._recorder(records)
        r = await agent.run("审计")
        assert r.success
        assert records[0] == ("start", "t-rec", "endpoint_auditor")
        assert records[-1][0] == "finish"
        assert records[-1][1] == 42
        assert records[-1][2] == "completed"

    @pytest.mark.asyncio
    async def test_timeout_records_failed(self):
        records: list = []
        mock = MagicMock()

        async def slow_chat(messages, tools=None, temperature=0.2, max_tokens=16384):
            await asyncio.sleep(5)

        mock.chat = slow_chat
        agent = _make_agent(mock, timeout=1)
        agent.task_id = "t-rec"
        agent.run_recorder = self._recorder(records)
        r = await agent.run("审计")
        assert not r.success
        assert r.termination_reason == "timeout"
        assert records[-1][2] == "failed"
        assert "超时" in records[-1][3]

    @pytest.mark.asyncio
    async def test_recorder_errors_do_not_block_run(self):
        from core.agent_base import RunRecorder

        async def bad_start(task_id, role):
            raise RuntimeError("db down")

        async def bad_finish(run_id, status, error=""):
            raise RuntimeError("db down")

        llm = _make_llm(["Thought: x\nFinal Answer: done"])
        agent = _make_agent(llm)
        agent.task_id = "t-rec"
        agent.run_recorder = RunRecorder(start=bad_start, finish=bad_finish)
        r = await agent.run("审计")
        assert r.success  # 记账失败不阻断审计

    @pytest.mark.asyncio
    async def test_no_recorder_no_task_id_noop(self):
        llm = _make_llm(["Thought: x\nFinal Answer: done"])
        agent = _make_agent(llm)
        assert agent.task_id is None
        assert agent.run_recorder is None
        r = await agent.run("审计")
        assert r.success