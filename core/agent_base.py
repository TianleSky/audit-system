"""Agent 基类 + ReAct 循环。

对应文档 §6.1.1「ReAct 循环控制」。这是整个系统的核心引擎。

实现要点(均来自文档,避免 DeepAudit 的摆设问题):
- 6 类终止条件:max_iterations / Final Answer / 用户取消 / 连续空响应 / 连续格式错误 / 不可恢复错误
- 4 个取消检查点:迭代开始 / LLM 调用前 / 流式输出中 / 工具执行后
- 强制总结兜底:循环耗尽(条件1/4/5)但未 Final Answer → 追加提示再调一次(不计数)
- 死循环检测:重复工具调用 3 次 / 工具失败循环 3 次 / 重复子 Agent 调度 2 次
- 上下文压缩:每轮检查 token,超阈值压缩
- Agent 整体超时:asyncio.wait_for 包裹 run()
- 任务级 max_iterations 必须传入(避免 DeepAudit 存 DB 没传 Agent 的 bug)
"""

from __future__ import annotations

import asyncio
import logging
import re
import json
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from core.config import AgentConfig, RoleLimits, compute_role_limits, get_config
from core.context import ContextManager
from core.errors import (
    AgentCancelledError,
    AgentError,
    AgentTimeoutError,
    LLMError,
    RecoveryStrategy,
)
from core.llm import LLMClient, LLMResponse, Message, ToolCall
from core.llm_monitor import emit_event
from core.event_display import ROLE_DEFAULT_STAGE, stage_db
from core.tool_executor import TOOL_PROFILES, _tool_category
from core.tools.base import AgentTool, parse_action_input

log = logging.getLogger("audit.agent")


# ReAct 输出解析:Thought / Action / Action Input / Final Answer
_RE_THOUGHT = re.compile(r"Thought:\s*(.+?)(?=\n[A-Z]|\Z)", re.DOTALL)
_RE_ACTION = re.compile(r"Action:\s*(\S+)")
_RE_ACTION_INPUT = re.compile(r"Action Input:\s*(.*?)(?=\n[A-Z]|\Z)", re.DOTALL)
_RE_FINAL = re.compile(r"Final Answer:\s*(.*)", re.DOTALL)

_MSG_LIMIT = 8000

_ROLE_PHASE: dict[str, str] = dict(ROLE_DEFAULT_STAGE)


def _emit_fields_for_role(role: str) -> tuple[str, str | None, str]:
    stage = _ROLE_PHASE.get(role, role)
    db_agent, db_phase, stage_key = stage_db(stage)
    return db_agent, db_phase, stage_key


def _tool_timeout_seconds(tool_name: str) -> float:
    """按工具类别取超时(TOOL_PROFILES),不再硬编码 30s。

    decompile 类别额外与 jar_decompile_timeout 取 max(留 15s 余量,
    让 CFR 内层超时先生效并返回结构化错误,而不是被外层粗暴掉)。
    """
    category = _tool_category(tool_name)
    base = float(TOOL_PROFILES[category][0])
    if category == "decompile":
        base = max(base, float(get_config().jar_decompile_timeout) + 15.0)
    return base


def _parse_tool_input_json(tool_input: str) -> dict | list:
    """把 tool_calls.arguments JSON 解析为结构化值(供 tool_input 列存储)。"""
    if not tool_input:
        return {}
    try:
        parsed = json.loads(tool_input)
        if isinstance(parsed, (dict, list)):
            return parsed
        return {"value": parsed}
    except (json.JSONDecodeError, ValueError):
        return {"raw": tool_input[:1000]}


def _serialize_messages(messages: list[Message], limit: int = _MSG_LIMIT) -> list[dict]:
    out: list[dict] = []
    for m in messages:
        entry: dict = {"role": m.role, "content": (m.content or "")[:limit]}
        if m.tool_calls:
            entry["tool_calls"] = [
                {"name": tc.name, "arguments": (tc.arguments or "")[:2000], "id": tc.id}
                for tc in m.tool_calls
            ]
        out.append(entry)
    return out


async def _emit_llm_response_event(
    role: str,
    resp: LLMResponse,
    iteration: int,
    is_final: bool,
    msg: Message,
) -> None:
    content = (msg.content or "")[:_MSG_LIMIT]
    tool_calls = [
        {"name": tc.name, "arguments": (tc.arguments or "")[:2000], "id": tc.id}
        for tc in (msg.tool_calls or [])
    ]
    stage = _ROLE_PHASE.get(role, role)
    db_agent, db_phase, stage_key = stage_db(stage)
    await emit_event(
        "llm_response",
        message="最终输出" if is_final else f"第 {iteration} 轮输出",
        phase=db_phase,
        metadata={
            "iteration": iteration,
            "content": content,
            "tool_calls": tool_calls,
            "is_final": is_final,
            "tokens_in": resp.input_tokens,
            "tokens_out": resp.output_tokens,
            "finish_reason": getattr(resp, "finish_reason", "") or "",
            "stage": stage_key,
        },
        agent_name=db_agent,
    )


@dataclass
class ReActStep:
    """单轮 ReAct 的一步。"""

    iteration: int
    thought: str = ""
    action: str = ""  # 工具名 / 子 Agent 名
    action_input: str = ""
    observation: str = ""
    is_final: bool = False
    # native function-calling: list of (name, arguments_json, tool_call_id)
    tool_calls: list = field(default_factory=list)
    final_answer: str = ""
    error: str = ""


@dataclass
class AgentResult:
    """Agent 运行结果。"""

    success: bool
    final_answer: str = ""
    steps: list[ReActStep] = field(default_factory=list)
    error: str = ""
    iterations_used: int = 0
    token_usage: int = 0
    termination_reason: str = ""  # 终止原因
    trace: list = field(default_factory=list)  # LLM/tool 调用轨迹


# 工具执行器接口:Callable[[tool_name, tool_input], Awaitable[str]]
ToolExecutor = Callable[[str, str], Awaitable[str]]
# 取消回调:返回 True 表示用户已取消
CancelCallback = Callable[[], bool]


@dataclass
class RunRecorder:
    """agent_runs 生命周期记账回调(由编排层注入,避免 core 层依赖 DB)。

    start(task_id, role) -> run_id(可 None); finish(run_id, status, error)。
    记账失败仅告警不阻断审计(与 findings 持久化同策略)。
    """

    start: Callable[[str, str], Awaitable[int | None]]
    finish: Callable[[int | None, str, str], Awaitable[None]]


class BaseAgent:
    """ReAct Agent 基类。所有子 Agent(recon/audit/endpoint_auditor/reflection/report)继承它。

    核心方法:run() — 跑 ReAct 循环直到终止。
    """

    def __init__(
        self,
        role: str,
        llm: LLMClient,
        context: ContextManager,
        tools: dict[str, AgentTool] | None = None,
        tool_executor: ToolExecutor | None = None,
        config: AgentConfig | None = None,
        limits: RoleLimits | None = None,
        cancel_callback: CancelCallback | None = None,
        task_max_iter: int | None = None,
        task_timeout: int | None = None,
        task_id: str | None = None,
        run_recorder: RunRecorder | None = None,
    ) -> None:
        self.role = role
        self.llm = llm
        self.context = context
        self.tools = tools or {}
        self.tool_executor = tool_executor
        # Inject tool descriptions into system prompt (DeepAudit text-ReAct approach).
        # We do NOT pass tools as function-calling API parameters -- this avoids
        # tool_call_id threading bugs and works with any LLM provider.
        # Native function-calling: cache tool schemas, pass to llm.chat(tools=...).
        # Replaces the text-ReAct approach (tool descriptions in system prompt).
        # LLM returns tool_calls in the response; we execute and feed back as
        # role=tool messages. ContextManager handles tool_call_id pairing.
        self._tool_schemas: list[dict] = []
        if self.tools:
            # llm._tool_to_openai_schema expects flat dicts:
            # {name, description, parameters}. It wraps them into the
            # OpenAI {type:function, function:{...}} format itself.
            self._tool_schemas = [
                {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters_schema,
                }
                for t in self.tools.values()
            ]
        self.config = config or get_config()
        self.limits = limits or compute_role_limits(role, self.config, task_max_iter, task_timeout)
        self.cancel_callback = cancel_callback
        # agent_runs 记账:task_id 与 recorder 都具备时才启用
        self.task_id = task_id
        self.run_recorder = run_recorder
        self._cancelled = False
        self._steps: list[ReActStep] = []
        # 死循环检测计数器
        self._tool_call_history: list[tuple[str, str]] = []
        self._tool_fail_counts: dict[tuple[str, str], int] = {}
        self._sub_agent_history: list[str] = []
        # 空响应/格式错误连续计数
        self._consecutive_empty = 0
        self._consecutive_format_error = 0
        # 最大空响应次数(文档:main/audit=5, 其余=3)
        self._max_empty = 5 if role in ("main", "audit") else 3
        # Trace: records every LLM response and tool call for debugging/audit
        self._trace: list[dict] = []

    @property
    def max_iterations(self) -> int:
        return self.limits.max_iterations

    @property
    def timeout(self) -> int:
        return self.limits.timeout_seconds

    def cancel(self) -> None:
        """外部调用,设置取消标志。"""
        self._cancelled = True

    def _is_cancelled(self) -> bool:
        """检查取消:内部标志 + 外部回调。"""
        if self._cancelled:
            return True
        if self.cancel_callback and self.cancel_callback():
            self._cancelled = True
            return True
        return False

    async def run(self, initial_prompt: str) -> AgentResult:
        """跑 ReAct 循环,带 agent_runs 生命周期记账。

        子类覆写 run()(自定义签名)时,用 self._recorded(coro) 包裹主体,
        或改覆 _run_impl(),否则会造成双重记账或漏记账。
        """
        return await self._recorded(self._run_impl(initial_prompt))

    async def _recorded(self, coro: Awaitable[Any]) -> Any:
        """通用记账包装:开始→执行→按结果映射 completed/failed。

        记账失败仅告警不阻断;审计异常原样上抛并记 failed。
        """
        run_id = await self._start_run_record()
        try:
            result = await coro
        except BaseException:
            await self._finish_run_record(run_id, "failed", "unexpected exception")
            raise
        status, error = self._run_record_outcome(result)
        await self._finish_run_record(run_id, status, error)
        return result

    def _run_record_outcome(self, result: Any) -> tuple[str, str]:
        """运行产物 → 记账 (status, error) 映射,子类可覆写。"""
        if isinstance(result, AgentResult):
            return ("completed" if result.success else "failed", result.error)
        if result is None:
            return ("failed", "no result")
        return ("completed", "")

    async def _start_run_record(self) -> int | None:
        """开始记账:插入 agent_runs 行,失败仅告警不阻断。"""
        if not (self.task_id and self.run_recorder):
            return None
        try:
            return await self.run_recorder.start(self.task_id, self.role)
        except Exception as exc:  # noqa: BLE001
            log.warning("agent_runs 开始记账失败 role=%s: %s", self.role, exc)
            return None

    async def _finish_run_record(self, run_id: int | None, status: str, error: str) -> None:
        """结束记账:更新 agent_runs 行,失败仅告警不阻断。"""
        if run_id is None or not self.run_recorder:
            return
        try:
            await self.run_recorder.finish(run_id, status, error)
        except Exception as exc:  # noqa: BLE001
            log.warning("agent_runs 结束记账失败 run_id=%s: %s", run_id, exc)

    async def _run_impl(self, initial_prompt: str) -> AgentResult:
        """跑 ReAct 循环。用 asyncio.wait_for 包裹,实现整体超时(§6.1.1 关键要求)。"""
        try:
            result = await asyncio.wait_for(
                self._run_loop(initial_prompt),
                timeout=self.timeout,
            )
            result.trace = self._trace
            return result
        except asyncio.TimeoutError:
            log.error("Agent %s 超时(%ss)", self.role, self.timeout)
            return AgentResult(
                success=False,
                error=f"Agent 超时({self.timeout}s)",
                steps=self._steps,
                termination_reason="timeout",
            )
        except AgentCancelledError as e:
            return AgentResult(
                success=False,
                error=str(e),
                steps=self._steps,
                termination_reason="cancelled",
            )
        except AgentError as e:
            return AgentResult(
                success=False,
                error=str(e),
                steps=self._steps,
                termination_reason=f"error:{e.recovery_strategy.value}",
            )

    async def complete_once(self, user_prompt: str, temperature: float = 0.2) -> str:
        """单次 LLM 产物调用(无工具、非 ReAct)。复用 self.context(含 __init__ 的 system prompt),
        发 llm_request 事件(agent_name=role)以纳入可观测。供 Main/Summary 等非循环 Agent 复用。"""
        if self._is_cancelled():
            raise AgentCancelledError()
        self.context.add_user(user_prompt)
        msgs = self.context.get_messages()
        serialized = _serialize_messages(msgs)
        db_agent, db_phase, stage_key = _emit_fields_for_role(self.role)
        await emit_event(
            "llm_request",
            message=f"单次产物调用 · {len(msgs)} 条消息",
            phase=db_phase,
            metadata={
                "iteration": 0,
                "messages": serialized,
                "tools_count": 0,
                "stage": stage_key,
            },
            agent_name=db_agent,
        )
        resp = await self.llm.chat(messages=msgs, temperature=temperature)
        self.context.add_assistant(resp.message)
        await _emit_llm_response_event(self.role, resp, 0, True, resp.message)
        return resp.message.content or ""

    async def _run_loop(self, initial_prompt: str) -> AgentResult:
        """Native function-calling loop.

        Replaces the text-ReAct approach. The LLM is given tool schemas via
        llm.chat(tools=...). Each turn it either:
          - returns tool_calls -> we execute them and feed back role=tool
            messages (tool_call_id pairing handled by ContextManager)
          - returns plain text -> treated as the final answer
        Termination: max_iterations / no-tool_calls / cancel / empty responses.
        """
        self.context.add_user(initial_prompt)
        start_time = time.monotonic()
        token_total = 0

        for iteration in range(1, self.max_iterations + 1):
            # cancel check: iteration start
            if self._is_cancelled():
                raise AgentCancelledError()

            elapsed = time.monotonic() - start_time
            if elapsed > self.timeout:
                raise AgentTimeoutError(f"Agent {self.role} timeout")

            if self.context.should_compress():
                log.info("Agent %s compress context (iter=%s)", self.role, iteration)
                try:
                    await self.context.compress(self.llm)
                except Exception as exc:
                    log.warning("compress failed, continue: %s", exc)

            # cancel check: before LLM call
            if self._is_cancelled():
                raise AgentCancelledError()

            # Trace: record the prompt sent to LLM (system + user messages)
            _msgs_for_trace = self.context.get_messages()
            serialized = _serialize_messages(_msgs_for_trace)
            _trace_req = {
                "type": "llm_request",
                "iteration": iteration,
                "messages": serialized,
                "tools_count": len(self._tool_schemas) if self._tool_schemas else 0,
            }
            self._trace.append(_trace_req)
            db_agent, db_phase, stage_key = _emit_fields_for_role(self.role)
            await emit_event(
                "llm_request",
                message=f"第 {iteration} 轮 · {len(_msgs_for_trace)} 条消息",
                phase=db_phase,
                metadata={
                    "iteration": iteration,
                    "messages": serialized,
                    "tools_count": _trace_req["tools_count"],
                    "stage": stage_key,
                },
                agent_name=db_agent,
            )

            try:
                resp = await self.llm.chat(
                    messages=self.context.get_messages(),
                    tools=self._tool_schemas or None,
                    temperature=0.2,
                )
            except AgentError:
                raise
            except Exception as exc:
                log.error("Agent %s LLM call failed: %s", self.role, exc)
                raise

            token_total += resp.input_tokens + resp.output_tokens

            # Truncation detection: output was cut off (finish_reason=length/max_tokens)
            # and LLM was giving a final answer (no tool_calls) -> retry with larger max_tokens
            if resp.finish_reason in ("length", "max_tokens") and not resp.message.tool_calls:
                log.warning(
                    "Agent %s output truncated (finish_reason=%s, out_tokens=%d), "
                    "retrying with max_tokens=16384",
                    self.role, resp.finish_reason, resp.output_tokens,
                )
                try:
                    resp = await self.llm.chat(
                        messages=self.context.get_messages(),
                        tools=self._tool_schemas or None,
                        temperature=0.2,
                        max_tokens=16384,
                    )
                    token_total += resp.input_tokens + resp.output_tokens
                except Exception as exc:
                    log.warning("Agent %s truncation retry failed, using original: %s", self.role, exc)

            # cancel check: after response
            if self._is_cancelled():
                raise AgentCancelledError()

            msg = resp.message
            self.context.add_assistant(msg)

            # Trace: record LLM response
            self._trace.append({
                "type": "llm_response",
                "iteration": iteration,
                "content": (msg.content or "")[:3000],
                "tool_calls": [
                    {"name": tc.name, "arguments": tc.arguments[:1000], "id": tc.id}
                    for tc in (msg.tool_calls or [])
                ],
                "tokens_in": resp.input_tokens,
                "tokens_out": resp.output_tokens,
            })

            step = self._parse_response(msg, iteration)
            self._steps.append(step)
            await _emit_llm_response_event(self.role, resp, iteration, step.is_final, msg)

            # Final answer: no tool_calls means the LLM is done
            if step.is_final:
                return AgentResult(
                    success=True,
                    final_answer=step.final_answer,
                    steps=self._steps,
                    iterations_used=iteration,
                    token_usage=token_total,
                    termination_reason="final_answer",
                )

            if step.action:
                # Reset counters: a tool call is progress.
                self._consecutive_empty = 0
                self._consecutive_format_error = 0
                # Execute each tool call (native function-calling may return
                # multiple tool_calls in one turn; text-ReAct yields one).
                for tc_name, tc_args, tc_id in step.tool_calls:
                    call_key = (tc_name, tc_args)
                    if self._is_repeated_tool_call(call_key):
                        obs = ("Repeated tool call detected (same tool+args 3x). "
                               "Change args, switch tool, or give your final answer.")
                        self._add_observation(tc_id, obs, tc_name)
                        step.observation = obs
                        continue

                    db_agent, db_phase, stage_key = _emit_fields_for_role(self.role)
                    tool_input_val = _parse_tool_input_json(tc_args)
                    await emit_event(
                        "tool_call",
                        message=f"调用工具 {tc_name}",
                        phase=db_phase,
                        metadata={"tool_name": tc_name, "tool_input": tc_args[:1000], "stage": stage_key},
                        agent_name=db_agent,
                        tool_name=tc_name,
                        tool_input=tool_input_val,
                    )
                    _t0 = time.monotonic()
                    observation = await self._execute_tool(tc_name, tc_args)
                    duration_ms = int((time.monotonic() - _t0) * 1000)
                    step.observation = observation
                    # Trace: record tool execution
                    self._trace.append({
                        "type": "tool_call",
                        "iteration": iteration,
                        "tool": tc_name,
                        "args": tc_args[:1000],
                        "observation": observation[:2000],
                    })
                    # Emit SSE tool_result event(真实计时 + 顶层 tool 字段写入专用列)
                    await emit_event(
                        "tool_result",
                        message=f"{tc_name} 完成",
                        phase=db_phase,
                        metadata={"tool_name": tc_name,
                                  "tool_output": observation[:2000],
                                  "duration_ms": duration_ms,
                                  "stage": stage_key},
                        agent_name=db_agent,
                        tool_name=tc_name,
                        tool_output={"output": observation[:2000]},
                        tool_duration_ms=duration_ms,
                    )
                    self._add_observation(tc_id, observation, tc_name)

                    if observation.startswith("tool error") or observation.startswith("Tool error"):
                        self._tool_fail_counts[call_key] = self._tool_fail_counts.get(call_key, 0) + 1
                        if self._tool_fail_counts[call_key] >= 3:
                            self._add_observation(tc_id, "Tool failed multiple times, skip this step.", tc_name)
                            self._tool_fail_counts[call_key] = 0
                    else:
                        self._tool_fail_counts.pop(call_key, None)

                    self._tool_call_history.append(call_key)
                    if len(self._tool_call_history) > 10:
                        self._tool_call_history = self._tool_call_history[-10:]
            else:
                # No tool call and not final: classify the response.
                if not msg.content.strip():
                    # Empty response.
                    self._consecutive_empty += 1
                    self._consecutive_format_error = 0
                    if self._consecutive_empty >= self._max_empty:
                        log.warning("Agent %s %s empty responses, force summarize",
                                    self.role, self._consecutive_empty)
                        return await self._force_summarize(token_total, "consecutive_empty")
                elif _RE_THOUGHT.search(msg.content or ""):
                    # ReAct format error: has Thought but no Action/Final Answer.
                    self._consecutive_format_error += 1
                    self._consecutive_empty = 0
                    if self._consecutive_format_error >= 3:
                        log.warning("Agent %s %s format errors, force summarize",
                                    self.role, self._consecutive_format_error)
                        return await self._force_summarize(token_total, "format_error")
                else:
                    # Plain text with substance and no ReAct markers: the LLM
                    # is giving its final answer directly (native FC mode).
                    return AgentResult(
                        success=True,
                        final_answer=msg.content.strip(),
                        steps=self._steps,
                        iterations_used=iteration,
                        token_usage=token_total,
                        termination_reason="final_answer",
                    )

        log.warning("Agent %s hit max_iterations=%s, force summarize", self.role, self.max_iterations)
        return await self._force_summarize(token_total, "max_iterations")

    def _add_observation(self, tc_id: str, observation: str, tc_name: str) -> None:
        """Feed a tool observation back into context.

        Native function-calling uses role=tool keyed by tool_call_id (the
        assistant message carries matching tool_calls).  Text-ReAct mode uses
        synthetic ids (text_react_*) so the assistant message has no matching
        tool_calls -- fall back to a role=user observation to avoid orphan
        tool-result cleanup in ContextManager.
        """
        if tc_id.startswith("text_react_"):
            self.context.add_user(f"Observation: {observation}")
        else:
            self.context.add_tool_result(tc_id, observation, tc_name)

    def _parse_react(self, msg: Message, iteration: int) -> ReActStep:
        """Backward-compatible alias for _parse_response."""
        return self._parse_response(msg, iteration)

    def _parse_response(self, msg: Message, iteration: int) -> ReActStep:
        """Parse an LLM response, supporting both native function-calling and
        text-ReAct formats.

        Priority:
        1. Native function-calling: msg.tool_calls non-empty -> tool turn.
        2. Text-ReAct "Final Answer:" -> final answer.
        3. Text-ReAct "Action:" -> tool turn (synthetic tool_calls created).
        4. Plain text with substance and no ReAct markers -> final answer
           (the LLM is answering directly in native FC mode).
        5. Empty or Thought-only content -> neither final nor action (the
           caller tracks consecutive empty / format-error responses).
        """
        step = ReActStep(iteration=iteration)
        content = msg.content or ""

        # 1. Native function-calling
        if msg.tool_calls:
            step.tool_calls = [
                (tc.name, tc.arguments, tc.id) for tc in msg.tool_calls
            ]
            step.action = msg.tool_calls[0].name
            step.action_input = msg.tool_calls[0].arguments
            step.thought = content.strip()
            return step

        m_final = _RE_FINAL.search(content)
        m_action = _RE_ACTION.search(content)

        # 2. Text-ReAct final answer
        if m_final:
            step.is_final = True
            step.final_answer = m_final.group(1).strip()
            return step

        # 3. Text-ReAct action
        if m_action:
            step.action = m_action.group(1)
            m_input = _RE_ACTION_INPUT.search(content)
            step.action_input = m_input.group(1).strip() if m_input else "{}"
            m_thought = _RE_THOUGHT.search(content)
            step.thought = m_thought.group(1).strip() if m_thought else ""
            # Synthetic tool_calls so _run_loop can execute uniformly.
            step.tool_calls = [(step.action, step.action_input, f"text_react_{iteration}")]
            return step

        # 4. Plain text final answer (no ReAct markers, has substance)
        if content.strip() and not _RE_THOUGHT.search(content):
            step.is_final = True
            step.final_answer = content.strip()
            return step

        # 5. Empty or Thought-only: neither final nor action
        step.thought = content.strip()
        return step

    async def _charge_tool_budget(self) -> None:
        """把本次工具调用计入当前任务的 RuntimeLimits(若上下文已设置)。

        与 LLMClient._charge_budget 同源(core.llm_monitor 的 _limits_ctx),
        无需把 RuntimeLimits 显式穿到每个 Agent。未设置上下文时(如单元测试)静默跳过。
        """
        from core.llm_monitor import get_runtime_limits, get_endpoint_id

        limits = get_runtime_limits()
        if limits is not None:
            raw = get_endpoint_id()
            eid = int(raw) if raw and str(raw).isdigit() else None
            await limits.record_tool_call(endpoint_id=eid)

    def _is_repeated_tool_call(self, call_key: tuple[str, str]) -> bool:
        """Loop guard: same tool+same args 3 times in a row."""
        if len(self._tool_call_history) < 2:
            return False
        last_two = self._tool_call_history[-2:]
        return last_two[0] == call_key and last_two[1] == call_key

    async def _execute_tool(self, tool_name: str, tool_input: str) -> str:
        """Execute a tool and return the observation string.

        tool_input is a JSON string (from tool_calls.arguments) in native
        function-calling mode. Primary path: self.tools dict (AgentTool
        instances). Fallback: self.tool_executor callable (legacy).
        """
        # 预算检查点:工具调用计入任务级 RuntimeLimits(文档 §6.1.2)。
        # 超任务级 max_tool_calls 会抛 BudgetExceededError(per_endpoint=False),
        # 此处不捕获,令其向上传播 → 由编排层标 stuck(可退避重试)。
        await self._charge_tool_budget()

        # Parse the JSON arguments
        kwargs: dict = {}
        if tool_input:
            try:
                parsed = json.loads(tool_input)
                if isinstance(parsed, dict):
                    kwargs = parsed
                else:
                    kwargs = {"value": parsed}
            except (json.JSONDecodeError, ValueError):
                # Fallback to the legacy text parser for robustness
                kwargs = parse_action_input(tool_input)

        # Primary: AgentTool instances
        # 超时按工具类别从 TOOL_PROFILES 取(decompile 类叠加 jar_decompile_timeout),
        # 避免外层硬编码短超时掉内层配置。
        timeout_s = _tool_timeout_seconds(tool_name)
        if self.tools and tool_name in self.tools:
            tool = self.tools[tool_name]
            try:
                result = await asyncio.wait_for(
                    tool.execute(**kwargs),
                    timeout=timeout_s,
                )
                return result.to_string()
            except asyncio.TimeoutError:
                return f"tool error: timeout ({timeout_s:.0f}s): {tool_name}"
            except Exception as exc:
                return f"tool error: {type(exc).__name__}: {exc}"
        # Fallback: legacy callable tool_executor
        if self.tool_executor:
            try:
                result = await asyncio.wait_for(
                    self.tool_executor(tool_name, tool_input),
                    timeout=timeout_s,
                )
                return str(result) if result is not None else "(no output)"
            except asyncio.TimeoutError:
                return f"tool error: timeout ({timeout_s:.0f}s): {tool_name}"
            except Exception as exc:
                return f"tool error: {type(exc).__name__}: {exc}"
        return f"tool error: unknown tool {tool_name}. available: {list(self.tools.keys()) if self.tools else '(none)'}"

    async def _force_summarize(self, token_total: int, reason: str) -> AgentResult:
        """强制总结兜底:循环耗尽时追加提示再做一次 LLM 调用(不计数)。"""
        self.context.add_user(
            "你已达到循环上限。请在最后输出 Final Answer,"
            "总结当前已完成的审计结论和发现。"
        )
        try:
            resp = await self.llm.chat(
                messages=self.context.get_messages(),
                temperature=0.2,
                max_tokens=16384,
            )
            token_total += resp.input_tokens + resp.output_tokens
            content = resp.message.content or ""
            m_final = _RE_FINAL.search(content)
            final = m_final.group(1).strip() if m_final else content
            return AgentResult(
                success=True,
                final_answer=final,
                steps=self._steps,
                iterations_used=self.max_iterations,
                token_usage=token_total,
                termination_reason=f"forced_summary:{reason}",
            )
        except Exception as exc:
            return AgentResult(
                success=False,
                error=f"强制总结失败: {exc}",
                steps=self._steps,
                iterations_used=self.max_iterations,
                token_usage=token_total,
                termination_reason=f"forced_summary_failed:{reason}",
            )

    def add_sub_agent_dispatch(self, agent_name: str) -> bool:
        """死循环检测 3:重复子 Agent 调度。返回 True 表示检测到重复。"""
        count = self._sub_agent_history.count(agent_name)
        self._sub_agent_history.append(agent_name)
        if count >= 2:
            log.warning("Agent %s 重复调度子 Agent %s(%s 次)", self.role, agent_name, count + 1)
            return True
        return False