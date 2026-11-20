"""LLM 调用监控。

对应文档 §10.5。每次 chat() 调用埋点:
  - 单次:model/input_tokens/output_tokens/elapsed/caller/call_id/is_error/error/req_summary/resp_summary
  - task_id 自动归属(contextvars.ContextVar,Agent 入口 set)
  - 持久化到 data/logs/llm_usage.jsonl
  - 内存聚合(按模型/调用方/任务),仅进程内缓存
"""

from __future__ import annotations

import contextvars
import json
import logging
import time
import uuid
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from threading import Lock

log = logging.getLogger("audit.llm_monitor")

LOG_DIR = Path("data/logs")
USAGE_LOG = LOG_DIR / "llm_usage.jsonl"

# task_id 上下文变量,Agent 入口 set,monitor 自动读
_task_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("llm_task_id", default="")
_run_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("llm_run_id", default="")
_endpoint_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("llm_endpoint_id", default="")

# SSE event callback: set by start.py, called by LLMClient and BaseAgent
_event_cb_ctx: contextvars.ContextVar = contextvars.ContextVar("llm_event_cb", default=None)
_agent_role_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("llm_agent_role", default="main")

# 当前任务的 RuntimeLimits(预算熔断);executor 入口 set,LLMClient.chat 读取并记账
_limits_ctx: contextvars.ContextVar = contextvars.ContextVar("llm_runtime_limits", default=None)


def set_runtime_limits(limits) -> contextvars.Token:
    """executor 入口设置当前任务预算,使 LLMClient 每次调用能记账。"""
    return _limits_ctx.set(limits)


def reset_runtime_limits(token: contextvars.Token) -> None:
    try:
        _limits_ctx.reset(token)
    except Exception:
        pass


def get_runtime_limits():
    """取当前上下文的 RuntimeLimits(无则 None)。"""
    return _limits_ctx.get()


def get_endpoint_id() -> str:
    return _endpoint_id_ctx.get()


def get_task_id() -> str:
    return _task_id_ctx.get()


def set_call_context(
    task_id: str = "",
    run_id: str = "",
    endpoint_id: str = "",
) -> contextvars.Token:
    """Agent 入口调用,设置当前调用归属。返回 token 用于还原。"""
    t1 = _task_id_ctx.set(task_id)
    _run_id_ctx.set(run_id)
    _endpoint_id_ctx.set(endpoint_id)
    return t1


def reset_call_context(token: contextvars.Token) -> None:
    _task_id_ctx.reset(token)


def set_event_callback(cb, agent_role: str = "main") -> contextvars.Token:
    """Set the SSE event callback for the current task context."""
    t1 = _event_cb_ctx.set(cb)
    _agent_role_ctx.set(agent_role)
    return t1


def reset_event_callback(token: contextvars.Token) -> None:
    _event_cb_ctx.reset(token)


async def emit_event(event_type: str, message: str = "", phase: str = None,
                     metadata: dict = None, agent_name: str = None,
                     tool_name: str = None, tool_input=None,
                     tool_output=None, tool_duration_ms: int = None) -> None:
    """Emit an SSE event if a callback is set. Non-blocking, swallows errors.

    tool_* 参数会作为顶层字段透传给回调 → 最终写入 agent_events 专用列,
    而不是只塞进 metadata。
    """
    cb = _event_cb_ctx.get()
    if cb is None:
        return
    role = agent_name or _agent_role_ctx.get() or "main"
    try:
        await cb(event_type, message, phase, metadata or {}, role,
                 tool_name=tool_name, tool_input=tool_input,
                 tool_output=tool_output, tool_duration_ms=tool_duration_ms)
    except TypeError:
        # 兼容旧签名回调(不接受 tool_* kwargs)
        try:
            await cb(event_type, message, phase, metadata or {}, role)
        except Exception as exc:
            log.debug("emit_event %s failed: %s", event_type, exc)
    except Exception as exc:
        log.debug("emit_event %s failed: %s", event_type, exc)


def _summarize(text: str, limit: int = 300) -> str:
    if not text:
        return ""
    text = text.replace("\n", " ").strip()
    return text[:limit] + ("..." if len(text) > limit else "")


@dataclass
class LLMCallRecord:
    call_id: str
    task_id: str
    run_id: str
    endpoint_id: str
    agent_role: str
    model: str
    provider: str
    input_tokens: int
    output_tokens: int
    elapsed_ms: int
    caller: str
    is_error: bool
    error: str
    req_summary: str
    resp_summary: str
    timestamp: str

    def to_jsonl(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)


@dataclass
class _Aggregate:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    seconds: float = 0.0


class LLMMonitor:
    """进程内监控:埋点 + jsonl 持久化 + 内存聚合。"""

    def __init__(self, log_path: Path = USAGE_LOG) -> None:
        self.log_path = log_path
        self._lock = Lock()
        self._by_model: dict[str, _Aggregate] = defaultdict(_Aggregate)
        self._by_caller: dict[str, _Aggregate] = defaultdict(_Aggregate)
        self._by_task: dict[str, _Aggregate] = defaultdict(_Aggregate)
        self._call_count = 0
        self._error_count = 0
        self._total_cost_cents = 0.0
        log_path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        *,
        model: str,
        provider: str,
        input_tokens: int,
        output_tokens: int,
        elapsed_ms: int,
        caller: str = "",
        agent_role: str = "",
        is_error: bool = False,
        error: str = "",
        req_text: str = "",
        resp_text: str = "",
    ) -> LLMCallRecord:
        """记录一次调用,写 jsonl + 更新聚合。返回记录。"""
        task_id = _task_id_ctx.get()
        run_id = _run_id_ctx.get()
        endpoint_id = _endpoint_id_ctx.get()
        rec = LLMCallRecord(
            call_id=str(uuid.uuid4()),
            task_id=task_id,
            run_id=run_id,
            endpoint_id=endpoint_id,
            agent_role=agent_role,
            model=model,
            provider=provider,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            elapsed_ms=elapsed_ms,
            caller=caller,
            is_error=is_error,
            error=error,
            req_summary=_summarize(req_text),
            resp_summary=_summarize(resp_text),
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"),
        )
        with self._lock:
            self._write_jsonl(rec)
            sec = elapsed_ms / 1000.0
            self._by_model[model].calls += 1
            self._by_model[model].input_tokens += input_tokens
            self._by_model[model].output_tokens += output_tokens
            self._by_model[model].seconds += sec
            caller_key = caller or agent_role or "unknown"
            self._by_caller[caller_key].calls += 1
            self._by_caller[caller_key].input_tokens += input_tokens
            self._by_caller[caller_key].output_tokens += output_tokens
            self._by_caller[caller_key].seconds += sec
            if task_id:
                self._by_task[task_id].calls += 1
                self._by_task[task_id].input_tokens += input_tokens
                self._by_task[task_id].output_tokens += output_tokens
                self._by_task[task_id].seconds += sec
            self._call_count += 1
            if is_error:
                self._error_count += 1
        return rec

    def _write_jsonl(self, rec: LLMCallRecord) -> None:
        try:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(rec.to_jsonl() + "\n")
        except OSError as exc:
            log.warning("写入 llm_usage.jsonl 失败: %s", exc)

    def snapshot(self) -> dict:
        """导出聚合快照(供 WebUI / 测试)。"""
        with self._lock:
            total_in = sum(a.input_tokens for a in self._by_model.values())
            total_out = sum(a.output_tokens for a in self._by_model.values())
            return {
                "total_calls": self._call_count,
                "total_errors": self._error_count,
                "total_input_tokens": total_in,
                "total_output_tokens": total_out,
                "by_model": {k: asdict(v) for k, v in self._by_model.items()},
                "by_caller": {k: asdict(v) for k, v in self._by_caller.items()},
                "by_task": {k: asdict(v) for k, v in self._by_task.items()},
            }

    def task_usage(self, task_id: str) -> _Aggregate:
        with self._lock:
            return self._by_task.get(task_id, _Aggregate())

    def reset(self) -> None:
        with self._lock:
            self._by_model.clear()
            self._by_caller.clear()
            self._by_task.clear()
            self._call_count = 0
            self._error_count = 0
            self._total_cost_cents = 0.0


_monitor: LLMMonitor | None = None


def get_monitor() -> LLMMonitor:
    global _monitor
    if _monitor is None:
        _monitor = LLMMonitor()
    return _monitor


def set_monitor(m: LLMMonitor) -> None:
    """测试注入。"""
    global _monitor
    _monitor = m