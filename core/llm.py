"""LLM 客户端 — 多 provider 统一封装。

对应文档 §10。一个 LLMClient 类屏蔽 OpenAI 兼容协议与 Anthropic 原生协议差异,
上层只调 chat()。内部统一 Message dataclass,对外转各 provider 格式。

关键设计点:
- 双客户端懒加载(_get_openai_client / _get_anthropic_client)
- 协议自动路由(provider 字段分流)
- 消息/工具调用格式互转
- XML tool_calls 降级解析(国产模型兼容,§10.4,必须照搬)
- DeepSeek 思考模式适配(reasoning_content / 跳过 temperature,§10.6)
- 重试 + 熔断包裹 chat()(§6.1.1 第一层重试 + 熔断器必须接入)
- 每次调用埋点到 LLMMonitor(§10.5)
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from core.circuit_breaker import CircuitBreaker, get_circuit_registry
from core.runtime_limits import BudgetExceededError
from core.config import AgentConfig, get_config
from core.errors import (
    LLMConnectionError,
    LLMContextLengthError,
    LLMAuthenticationError,
    LLMInvalidResponseError,
    LLMQuotaExceededError,
    LLMRateLimitError,
    LLMTimeoutError,
)
from core.llm_config import LLMConfig
from core.llm_monitor import get_monitor, emit_event
from core.retry import with_retry

log = logging.getLogger("audit.llm")


# ── 统一消息模型 ──


@dataclass
class ToolCall:
    """一次工具调用(协议无关)。"""

    id: str = ""
    name: str = ""
    arguments: str = ""  # JSON 字符串


@dataclass
class Message:
    """统一消息,内部流转用,对外转 OpenAI/Anthropic 格式。"""

    role: str  # system / user / assistant / tool
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str = ""  # role=tool 时关联的 tool_call id
    name: str = ""  # role=tool 时的工具名
    reasoning_content: str = ""  # DeepSeek 思考模式


@dataclass
class LLMResponse:
    """chat() 返回。"""

    message: Message
    input_tokens: int = 0
    output_tokens: int = 0
    elapsed_ms: int = 0
    model: str = ""
    finish_reason: str = ""


# ── XML tool_calls 降级解析(§10.4,必须照搬)──

_RE_FUNCTION_CALLS = re.compile(r"<function_calls>\s*(.*?)\s*</function_calls>", re.DOTALL)
_RE_INVOKE = re.compile(
    r"<invoke\s+name=\"([^\"]+)\">(.*?)</invoke>", re.DOTALL
)
_RE_PARAMETER = re.compile(r"<parameter\s+name=\"([^\"]+)\">(.*?)</parameter>", re.DOTALL)
_RE_BARE_INVOKE = re.compile(r"<invoke\s+name=\"([^\"]+)\">(.*?)</invoke>", re.DOTALL)
_RE_TOOL_CALL_JSON = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)


def _parse_xml_tool_calls(content: str) -> tuple[list[ToolCall], str]:
    """从 content 文本解析非标准工具调用,返回 (tool_calls, 清理后的 content)。

    支持三种变体:
      - <function_calls><invoke name=...><parameter>...</invoke></function_calls>
      - 裸 <invoke name=...><parameter>...</invoke>
      - <tool_call>{json}</tool_call>(GLM/Qwen)
    解析后转标准 ToolCall,清理 content 文本。无匹配返回 ([], content)。
    """
    calls: list[ToolCall] = []

    # 变体1 + 变体2(裸 invoke)
    invoke_blocks: list[tuple[str, str]] = []

    for m in _RE_FUNCTION_CALLS.finditer(content):
        invoke_blocks.extend(_RE_INVOKE.findall(m.group(1)))
    # 没有外层 function_calls 时,搜裸 invoke
    if not invoke_blocks:
        invoke_blocks.extend(_RE_BARE_INVOKE.findall(content))

    for idx, (name, body) in enumerate(invoke_blocks):
        params = dict(_RE_PARAMETER.findall(body))
        calls.append(ToolCall(
            id=f"xmlcall_{idx}",
            name=name,
            arguments=json.dumps(params, ensure_ascii=False),
        ))

    cleaned = content
    if calls:
        cleaned = _RE_FUNCTION_CALLS.sub("", cleaned)
        cleaned = _RE_BARE_INVOKE.sub("", cleaned)
        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()

    # 变体3:<tool_call>{json}</tool_call>
    if not calls:
        for idx, m in enumerate(_RE_TOOL_CALL_JSON.finditer(content)):
            try:
                obj = json.loads(m.group(1))
                name = obj.get("name", "")
                args = obj.get("arguments") or obj.get("parameters") or {}
                if isinstance(args, dict):
                    args = json.dumps(args, ensure_ascii=False)
                calls.append(ToolCall(
                    id=f"xmlcall_{idx}",
                    name=name,
                    arguments=str(args),
                ))
            except json.JSONDecodeError:
                continue
        if calls:
            cleaned = _RE_TOOL_CALL_JSON.sub("", cleaned).strip()

    if calls:
        log.warning("XML 降级解析出 %s 个工具调用(非标准 tool_calls 字段)", len(calls))
    return calls, cleaned


# ── 格式转换 ──


def _message_to_openai(msg: Message) -> dict[str, Any]:
    """统一 Message → OpenAI 格式。"""
    if msg.role == "tool":
        return {"role": "tool", "tool_call_id": msg.tool_call_id, "content": msg.content}
    d: dict[str, Any] = {"role": msg.role, "content": msg.content}
    if msg.tool_calls:
        d["tool_calls"] = [
            {
                "id": tc.id,
                "type": "function",
                "function": {"name": tc.name, "arguments": tc.arguments},
            }
            for tc in msg.tool_calls
        ]
    return d


def _openai_to_message(resp_msg: Any) -> Message:
    """OpenAI 响应 message → 统一 Message(含 XML 降级)。"""
    content = getattr(resp_msg, "content", "") or ""
    reasoning = getattr(resp_msg, "reasoning_content", "") or ""
    tool_calls: list[ToolCall] = []
    raw_tcs = getattr(resp_msg, "tool_calls", None) or []
    for tc in raw_tcs:
        fn = getattr(tc, "function", None)
        if fn:
            tool_calls.append(ToolCall(
                id=getattr(tc, "id", ""),
                name=getattr(fn, "name", ""),
                arguments=getattr(fn, "arguments", "") or "",
            ))
    # XML 降级:标准 tool_calls 为空但 content 含 XML 标记
    if not tool_calls and content:
        parsed, content = _parse_xml_tool_calls(content)
        tool_calls = parsed
    return Message(
        role="assistant",
        content=content,
        tool_calls=tool_calls,
        reasoning_content=reasoning,
    )


def _tool_to_openai_schema(tool: dict[str, Any]) -> dict[str, Any]:
    """工具定义 → OpenAI function schema。"""
    return {
        "type": "function",
        "function": {
            "name": tool["name"],
            "description": tool.get("description", ""),
            "parameters": tool.get("parameters", {"type": "object", "properties": {}}),
        },
    }


def _message_to_anthropic(msg: Message) -> dict[str, Any]:
    """统一 Message → Anthropic 格式。

    Anthropic:system 单独传;user/assistant 用 content blocks;
    tool 调用是 tool_use block,tool 结果是 tool_result block(在 user 消息里)。
    """
    if msg.role == "system":
        return {"role": "user", "content": msg.content}  # system 单独处理,不会进这里
    if msg.role == "tool":
        return {
            "role": "user",
            "content": [
                {
                    "type": "tool_result",
                    "tool_use_id": msg.tool_call_id,
                    "content": msg.content,
                }
            ],
        }
    blocks: list[dict[str, Any]] = []
    if msg.content:
        blocks.append({"type": "text", "text": msg.content})
    for tc in msg.tool_calls:
        try:
            args = json.loads(tc.arguments) if tc.arguments else {}
        except json.JSONDecodeError:
            args = {}
        blocks.append({
            "type": "tool_use",
            "id": tc.id,
            "name": tc.name,
            "input": args,
        })
    if not blocks:
        blocks = [{"type": "text", "text": ""}]
    return {"role": msg.role, "content": blocks}


def _anthropic_to_message(content_blocks: list[Any]) -> Message:
    """Anthropic 响应 content blocks → 统一 Message(含 XML 降级)。"""
    text_parts: list[str] = []
    tool_calls: list[ToolCall] = []
    for block in content_blocks:
        btype = getattr(block, "type", "") or (block.get("type") if isinstance(block, dict) else "")
        if btype == "text":
            txt = getattr(block, "text", "") or (block.get("text", "") if isinstance(block, dict) else "")
            text_parts.append(txt)
        elif btype == "tool_use":
            tid = getattr(block, "id", "") or (block.get("id", "") if isinstance(block, dict) else "")
            tname = getattr(block, "name", "") or (block.get("name", "") if isinstance(block, dict) else "")
            tin = getattr(block, "input", {}) or (block.get("input", {}) if isinstance(block, dict) else {})
            tool_calls.append(ToolCall(
                id=tid,
                name=tname,
                arguments=json.dumps(tin, ensure_ascii=False) if tin else "",
            ))
    content = "\n".join(text_parts)
    if not tool_calls and content:
        parsed, content = _parse_xml_tool_calls(content)
        tool_calls = parsed
    return Message(role="assistant", content=content, tool_calls=tool_calls)


def _tool_to_anthropic_schema(tool: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": tool["name"],
        "description": tool.get("description", ""),
        "input_schema": tool.get("parameters", {"type": "object", "properties": {}}),
    }


# ── 异常映射 ──


def _map_openai_error(exc: Exception) -> Exception:
    """把 OpenAI SDK / httpx 异常映射到我们的 LLM 错误类型。"""
    msg = str(exc)
    cls_name = type(exc).__name__
    # 认证
    if "authentication" in msg.lower() or "api key" in msg.lower() or "401" in msg:
        return LLMAuthenticationError(msg)
    low = msg.lower()
    # 配额 / 账户级额度耗尽(不可通过短退避恢复,直接 ABORT,避免空转烧时间)
    #   火山 Ark: SetLimitExceeded / "inference limit" / "model service has been paused"
    if ("quota" in low or "billing" in low or "402" in msg or "insufficient" in low
            or "setlimitexceeded" in low or "inference limit" in low
            or "has been paused" in low or "arrearage" in low):
        return LLMQuotaExceededError(msg)
    # 限流(真正的短时限流,可退避重试)
    if "rate" in low and "limit" in low or "429" in msg:
        return LLMRateLimitError(msg)
    # 上下文超限
    if "context" in msg.lower() and "length" in msg.lower() or "maximum context" in msg.lower():
        return LLMContextLengthError(msg)
    # 超时
    if isinstance(exc, (httpx.TimeoutException, asyncio.TimeoutError)) or "timeout" in cls_name.lower():
        return LLMTimeoutError(msg)
    # 连接
    if isinstance(exc, httpx.HTTPError) or "connection" in msg.lower() or "connect" in cls_name.lower():
        return LLMConnectionError(msg)
    return LLMInvalidResponseError(msg)


def _map_anthropic_error(exc: Exception) -> Exception:
    return _map_openai_error(exc)  # 映射逻辑通用


# ── LLM 客户端 ──


class LLMClient:
    """多 provider 统一 LLM 客户端。

    上层只调 chat(),内部按 provider 路由,处理格式转换/重试/熔断/监控。
    """

    def __init__(
        self,
        config: LLMConfig,
        agent_config: AgentConfig | None = None,
        caller: str = "",
        agent_role: str = "",
    ) -> None:
        self.config = config
        self.agent_config = agent_config or get_config()
        self.caller = caller
        self.agent_role = agent_role
        self._openai_client: Any = None
        self._anthropic_client: Any = None
        ac = self.agent_config
        self._circuit = get_circuit_registry().get(
            f"llm:{config.provider}",
            failure_threshold=ac.circuit_failure_threshold,
            recovery_timeout=ac.circuit_recovery_timeout,
            enabled=ac.circuit_breaker_enabled,
        )

    async def aclose(self) -> None:
        """关闭底层 httpx 连接池。每个任务用完 LLMClient 后必须调用,否则 7×24 下
        连接/套接字会随任务数持续泄漏(每个 AsyncClient 自带连接池)。幂等。
        """
        for attr in ("_openai_client", "_anthropic_client"):
            client = getattr(self, attr, None)
            if client is None:
                continue
            try:
                # openai/anthropic SDK 客户端有 async close();底层 httpx 也有 aclose()
                closer = getattr(client, "close", None) or getattr(client, "aclose", None)
                if closer is not None:
                    res = closer()
                    if asyncio.iscoroutine(res):
                        await res
            except Exception:  # noqa: BLE001 — 关闭失败不应影响任务终态
                pass
            finally:
                setattr(self, attr, None)

    @property
    def provider(self) -> str:
        return self.config.provider

    @property
    def model(self) -> str:
        return self.config.model

    @property
    def is_deepseek(self) -> bool:
        """检测 DeepSeek(base_url 或 model 名含 deepseek)。"""
        base = (self.config.base_url + " " + self.config.model).lower()
        return "deepseek" in base

    def _http_client_kwargs(self) -> dict[str, Any]:
        """构造 httpx.AsyncClient 参数。显式配置代理与 trust_env,避免代理导致 LLM 不通。

        - 配了 AGENT_LLM_PROXY:走该代理(常见于本机科学上网 http://127.0.0.1:7890)。
        - 未配:trust_env=True 会遵循 HTTP(S)_PROXY 环境变量。若环境里设了错误代理导致
          连不上,可用 AGENT_LLM_PROXY 显式覆盖,或清空系统代理变量。
        """
        proxy = (getattr(self.agent_config, "llm_proxy", "") or "").strip()
        no_proxy = bool(getattr(self.agent_config, "llm_no_proxy", False))
        kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(self.agent_config.llm_stream_timeout, connect=10.0),
        }
        if proxy:
            kwargs["proxy"] = proxy
            kwargs["trust_env"] = False
        elif no_proxy:
            # 强制直连:不走系统代理(国内模型常见,代理反而连不上)
            kwargs["trust_env"] = False
        return kwargs

    def _get_openai_client(self) -> Any:
        if self._openai_client is None:
            from openai import AsyncOpenAI

            # 传预创建的 httpx client,避免 openai 内部创建时传 proxies 参数
            # (httpx 0.28 移除了 proxies,旧版 openai 仍传它导致 TypeError)
            http_client = httpx.AsyncClient(**self._http_client_kwargs())
            self._openai_client = AsyncOpenAI(
                base_url=self.config.base_url or None,
                api_key=self.config.api_key,
                http_client=http_client,
            )
        return self._openai_client

    def _get_anthropic_client(self) -> Any:
        if self._anthropic_client is None:
            from anthropic import AsyncAnthropic

            kwargs: dict[str, Any] = {"api_key": self.config.api_key}
            if self.config.base_url:
                kwargs["base_url"] = self.config.base_url
            kwargs["timeout"] = httpx.Timeout(self.agent_config.llm_stream_timeout, connect=10.0)
            proxy = (getattr(self.agent_config, "llm_proxy", "") or "").strip()
            no_proxy = bool(getattr(self.agent_config, "llm_no_proxy", False))
            if proxy or no_proxy:
                kwargs["http_client"] = httpx.AsyncClient(**self._http_client_kwargs())
            self._anthropic_client = AsyncAnthropic(**kwargs)
        return self._anthropic_client

    async def chat(
        self,
        messages: list[Message],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        max_tokens: int = 16384,
    ) -> LLMResponse:
        """统一入口:路由到 provider,带重试 + 熔断 + 监控。"""
        from core.runtime_limits import get_concurrency_gates

        gates = get_concurrency_gates()

        async def _gated(msgs, tls, temp, mx):
            async with gates.llm_slot():
                return await self._do_chat(msgs, tls, temp, mx)

        start = time.monotonic()
        try:
            resp = await with_retry(
                self._circuit.call,
                _gated,
                messages,
                tools,
                temperature,
                max_tokens,
                max_retries=self.agent_config.llm_max_retries,
                base_delay=self.agent_config.llm_retry_base_delay,
                max_delay=self.agent_config.llm_retry_max_delay,
            )
            elapsed = int((time.monotonic() - start) * 1000)
            self._monitor_call(resp, elapsed, messages, is_error=False)
            await self._persist_llm_call(resp, elapsed, is_error=False)
            await self._emit_llm_events(resp, elapsed)
            # 任务级预算记账(调用数 + 成本);超预算抛 BudgetExceededError 终止任务
            await self._charge_budget(resp)
            return resp
        except BudgetExceededError:
            # 预算熔断:不记为 LLM 错误、不触发熔断器,直接上抛由调度层标 stuck
            raise
        except Exception as exc:
            elapsed = int((time.monotonic() - start) * 1000)
            self._monitor_call(None, elapsed, messages, is_error=True, error=exc)
            await self._persist_llm_call(None, elapsed, is_error=True, error=exc)
            raise

    def _estimate_cost_cents(self, resp: LLMResponse | None) -> int:
        """按 token 数估算本次调用成本(美分,向上取整到整数)。"""
        if resp is None:
            return 0
        ac = self.agent_config
        cost = (
            (resp.input_tokens or 0) * ac.llm_price_input_cents_per_mtok
            + (resp.output_tokens or 0) * ac.llm_price_output_cents_per_mtok
        ) / 1_000_000.0
        import math
        return int(math.ceil(cost))

    async def _charge_budget(self, resp: LLMResponse | None) -> None:
        """把本次调用计入当前任务的 RuntimeLimits(若上下文已设置)。

        record_llm_call 会在超过 max_llm_calls / max_cost_cents 时抛
        BudgetExceededError(per_endpoint=False)→ 任务级熔断。
        """
        from core.llm_monitor import get_runtime_limits

        limits = get_runtime_limits()
        if limits is None:
            return
        await limits.record_llm_call(cost_cents=self._estimate_cost_cents(resp))

    async def _persist_llm_call(self, resp, elapsed_ms: int, is_error: bool, error=None) -> None:
        """把本次 LLM 调用落 llm_calls 表(§7.1 G2)。best-effort：无 task 上下文或 DB 失败时静默跳过，保留 jsonl 兜底。"""
        try:
            from core.llm_monitor import get_task_id, get_endpoint_id
            task_id = get_task_id()
            if not task_id:
                return
            raw_ep = get_endpoint_id()
            endpoint_id = int(raw_ep) if raw_ep and str(raw_ep).isdigit() else None
            from db.enums import AgentRole
            valid_roles = {r.value for r in AgentRole}
            role = self.agent_role if self.agent_role in valid_roles else "main"
            from db.session import session_scope
            from sqlalchemy import text
            async with session_scope() as session:
                await session.execute(text(
                    "INSERT INTO llm_calls (task_id, agent_role, run_id, endpoint_id, model, "
                    "input_tokens, output_tokens, elapsed_ms, caller, is_error, error) "
                    "VALUES (:t, :role, NULL, :eid, :model, :it, :ot, :el, :caller, :err, :emsg)"
                ), {
                    "t": task_id, "role": role, "eid": endpoint_id,
                    "model": self.config.model,
                    "it": (resp.input_tokens if resp else 0) or 0,
                    "ot": (resp.output_tokens if resp else 0) or 0,
                    "el": elapsed_ms, "caller": self.caller or "",
                    "err": is_error, "emsg": (str(error) if error else ""),
                })
        except Exception as exc:
            log.debug("llm_calls 落库跳过(非阻断): %s", exc)

    def _monitor_call(
        self,
        resp: LLMResponse | None,
        elapsed_ms: int,
        messages: list[Message],
        is_error: bool = False,
        error: Exception | None = None,
    ) -> None:
        req_text = messages[-1].content if messages else ""
        resp_text = resp.message.content if resp and resp.message else ""
        get_monitor().record(
            model=self.config.model,
            provider=self.config.provider,
            input_tokens=resp.input_tokens if resp else 0,
            output_tokens=resp.output_tokens if resp else 0,
            elapsed_ms=elapsed_ms,
            caller=self.caller,
            agent_role=self.agent_role,
            is_error=is_error,
            error=str(error) if error else "",
            req_text=req_text,
            resp_text=resp_text,
        )

    async def _emit_llm_events(self, resp: LLMResponse, elapsed_ms: int) -> None:
        """No-op: BaseAgent 已发 llm_request/llm_response/tool_call(含 stage)，避免重复且 agent=main。"""
        return

    async def _do_chat(
        self,
        messages: list[Message],
        tools: list[dict[str, Any]] | None,
        temperature: float,
        max_tokens: int,
    ) -> LLMResponse:
        if self.config.provider == "anthropic":
            return await self._chat_anthropic(messages, tools, temperature, max_tokens)
        return await self._chat_openai(messages, tools, temperature, max_tokens)

    # ── OpenAI 兼容协议 ──

    async def _chat_openai(
        self,
        messages: list[Message],
        tools: list[dict[str, Any]] | None,
        temperature: float,
        max_tokens: int,
    ) -> LLMResponse:
        client = self._get_openai_client()
        # DeepSeek 思考模式不支持 temperature
        kwargs: dict[str, Any] = {"model": self.config.model}
        if not (self.is_deepseek and self.config.thinking_mode):
            kwargs["temperature"] = temperature
        # 消息转换
        oai_messages = [_message_to_openai(m) for m in messages]
        kwargs["messages"] = oai_messages
        if max_tokens:
            kwargs["max_tokens"] = max_tokens
        if tools:
            kwargs["tools"] = [_tool_to_openai_schema(t) for t in tools]
        try:
            completion = await client.chat.completions.create(**kwargs)
        except Exception as exc:
            raise _map_openai_error(exc) from exc

        choice = completion.choices[0]
        msg = _openai_to_message(choice.message)
        usage = getattr(completion, "usage", None)
        return LLMResponse(
            message=msg,
            input_tokens=getattr(usage, "prompt_tokens", 0) if usage else 0,
            output_tokens=getattr(usage, "completion_tokens", 0) if usage else 0,
            elapsed_ms=0,
            model=self.config.model,
            finish_reason=getattr(choice, "finish_reason", "") or "",
        )

    # ── Anthropic 原生协议 ──

    async def _chat_anthropic(
        self,
        messages: list[Message],
        tools: list[dict[str, Any]] | None,
        temperature: float,
        max_tokens: int,
    ) -> LLMResponse:
        client = self._get_anthropic_client()
        # system 单独提取
        system_parts = [m.content for m in messages if m.role == "system"]
        system_text = "\n\n".join(system_parts)
        conv = [m for m in messages if m.role != "system"]
        api_messages = [_message_to_anthropic(m) for m in conv]
        kwargs: dict[str, Any] = {
            "model": self.config.model,
            "messages": api_messages,
            "max_tokens": max_tokens or 16384,
            "temperature": temperature,
        }
        if system_text:
            kwargs["system"] = system_text
        if tools:
            kwargs["tools"] = [_tool_to_anthropic_schema(t) for t in tools]
        try:
            response = await client.messages.create(**kwargs)
        except Exception as exc:
            raise _map_anthropic_error(exc) from exc

        msg = _anthropic_to_message(list(response.content))
        usage = getattr(response, "usage", None)
        return LLMResponse(
            message=msg,
            input_tokens=getattr(usage, "input_tokens", 0) if usage else 0,
            output_tokens=getattr(usage, "output_tokens", 0) if usage else 0,
            elapsed_ms=0,
            model=self.config.model,
            finish_reason=getattr(response, "stop_reason", "") or "",
        )


def build_client(
    config: LLMConfig | None = None,
    caller: str = "",
    agent_role: str = "",
) -> LLMClient:
    """从配置管理器取活跃配置构建客户端。"""
    from core.llm_config import get_llm_config_manager

    if config is None:
        store = get_llm_config_manager().load()
        config = store.get_active()
    if config is None or not config.is_valid:
        raise LLMConnectionError("无可用 LLM 配置(检查 .env / llm_configs.json)")
    return LLMClient(config=config, caller=caller, agent_role=agent_role)