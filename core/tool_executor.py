"""工具执行器 — 统一重试/熔断/超时包裹。

对应文档 §6.1.1「第 2 层:工具调用重试」。tool_executor 统一包裹所有工具调用,
Agent 层不感知重试(工具失败后返回错误字符串作为 Observation,LLM 决定下一步)。

工具超时按类型不同(§6.1.1 工具超时表):
  GitNexus context/cypher/query: 30s
  code_io read_file: 10s
  code_io search: 30s
  skill_mcp: 5s
  默认: 30s

重试次数:
  GitNexus/code_io: 2 次,退避 2s/4s
  skill_mcp: 1 次,退避 1s

熔断器:每个工具类别独立(llm/gitnexus/code_io/skill)。
MCP 并发闸门:GLOBAL_MCP_CONCURRENCY 信号量。
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from core.circuit_breaker import CircuitBreaker, get_circuit_registry
from core.config import AgentConfig, get_config
from core.errors import ToolError, ToolTimeoutError
from core.retry import with_retry

log = logging.getLogger("audit.tool_executor")

# 工具类别 → (超时秒, 重试次数, 退避基数)
TOOL_PROFILES: dict[str, tuple[int, int, float]] = {
    "gitnexus": (30, 2, 2.0),   # context/cypher/query
    "code_io": (30, 2, 2.0),    # read_file/search_code
    "skill": (5, 1, 1.0),       # skill_load/skill_search
    "note": (10, 1, 1.0),
    "decompile": (120, 0, 1.0),  # decompile_jar: 覆盖 CFR 内部超时,不重试避免重复起子进程
    "default": (30, 2, 2.0),
}

# 工具名 → 类别映射
def _tool_category(tool_name: str) -> str:
    name = tool_name.lower()
    if name.startswith("gitnexus_") or name in ("context", "cypher", "query",
                                                  "route_map", "api_impact", "impact"):
        return "gitnexus"
    if name.startswith("code_io_") or name in ("read_file", "search_code", "list_files"):
        return "code_io"
    if name.startswith("skill_") or name in ("skill_load", "skill_search"):
        return "skill"
    if name.startswith("note_") or name in ("note_add", "note_get"):
        return "note"
    if name.startswith("decompile"):
        return "decompile"
    # 跨服务兜底工具可能触发 CFR 反编译,按 decompile 类别给足超时不重试
    if name in ("resolve_feign_downstream", "feign_contract_fields"):
        return "decompile"
    return "default"


def tool_timeout(tool_name: str) -> int:
    return TOOL_PROFILES[_tool_category(tool_name)][0]


# MCP 全局并发信号量(惰性创建)
_mcp_semaphore: asyncio.Semaphore | None = None


def get_mcp_semaphore(config: AgentConfig | None = None) -> asyncio.Semaphore:
    global _mcp_semaphore
    if _mcp_semaphore is None:
        cfg = config or get_config()
        _mcp_semaphore = asyncio.Semaphore(cfg.global_mcp_concurrency)
    return _mcp_semaphore


@dataclass
class ToolResult:
    success: bool
    output: str
    elapsed_ms: int
    error: str = ""
    tool_name: str = ""
    retried: int = 0


class ToolExecutor:
    """统一工具执行器:重试 + 熔断 + 超时 + 并发闸门。

    用法:
        executor = ToolExecutor()
        result = await executor.execute("read_file", '{"path":"a.java"}', tool_func)
        # result.output 作为 Observation 传给 LLM
    """

    def __init__(self, config: AgentConfig | None = None) -> None:
        self.config = config or get_config()
        self._registry = get_circuit_registry()

    async def execute(
        self,
        tool_name: str,
        tool_input: str,
        tool_func: Callable[[str, str], Awaitable[str]] | None = None,
    ) -> ToolResult:
        """执行工具,带重试/熔断/超时/并发闸门。

        tool_func: 实际工具函数 (tool_name, tool_input) -> str。
        失败时返回错误字符串(不抛),作为 Observation 传给 LLM(ReAct 核心)。
        """
        if tool_func is None:
            return ToolResult(
                success=False, output="工具执行错误:未提供工具函数",
                elapsed_ms=0, error="no tool_func", tool_name=tool_name,
            )

        category = _tool_category(tool_name)
        timeout, max_retries, base_delay = TOOL_PROFILES[category]
        circuit = self._registry.get(
            f"tool:{category}",
            failure_threshold=self.config.circuit_failure_threshold,
            recovery_timeout=self.config.circuit_recovery_timeout,
            enabled=self.config.circuit_breaker_enabled,
        )
        semaphore = get_mcp_semaphore(self.config)
        start = asyncio.get_event_loop().time()

        async def _wrapped() -> str:
            async with semaphore:
                try:
                    result = await asyncio.wait_for(
                        tool_func(tool_name, tool_input),
                        timeout=timeout,
                    )
                    return str(result) if result is not None else "(无输出)"
                except asyncio.TimeoutError:
                    raise ToolTimeoutError(f"工具 {tool_name} 超时({timeout}s)")
                except ToolError:
                    raise
                except Exception as exc:
                    raise ToolError(f"{type(exc).__name__}: {exc}")

        try:
            output = await with_retry(
                circuit.call,
                _wrapped,
                max_retries=max_retries,
                base_delay=base_delay,
                max_delay=30.0,
            )
            elapsed = int((asyncio.get_event_loop().time() - start) * 1000)
            return ToolResult(
                success=True, output=output, elapsed_ms=elapsed, tool_name=tool_name,
            )
        except Exception as exc:
            elapsed = int((asyncio.get_event_loop().time() - start) * 1000)
            err_msg = f"工具执行失败({tool_name}): {exc}"
            log.warning(err_msg)
            return ToolResult(
                success=False, output=err_msg, elapsed_ms=elapsed,
                error=str(exc), tool_name=tool_name,
            )


# ── 工具定义(OpenAI function 格式,供 Agent 注入)──

def gitnexus_tools() -> list[dict[str, Any]]:
    """GitNexus MCP 工具定义(§13.2)。"""
    return [
        {
            "name": "context",
            "description": "获取符号的 360° 上下文(callers/callees)。追踪调用链。",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "符号名(类/方法)"},
                    "kind": {"type": "string", "description": "Method / Class"},
                },
                "required": ["name"],
            },
        },
        {
            "name": "cypher",
            "description": "直接执行 Cypher 查询代码知识图谱。找 sink/SecurityConfig/Filter。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Cypher 查询语句"},
                },
                "required": ["query"],
            },
        },
        {
            "name": "query",
            "description": "语义搜索代码。按关键词找执行流/模式。",
            "parameters": {
                "type": "object",
                "properties": {
                    "q": {"type": "string", "description": "搜索关键词"},
                },
                "required": ["q"],
            },
        },
        {
            "name": "route_map",
            "description": "API 路由映射,发现全部 HTTP 接口。",
            "parameters": {
                "type": "object",
                "properties": {
                    "repo": {"type": "string", "description": "仓库名(可选)"},
                },
            },
        },
    ]


def code_io_tools() -> list[dict[str, Any]]:
    """code_io_mcp 工具定义(补充 GitNexus 不覆盖的文件读取)。"""
    return [
        {
            "name": "read_file",
            "description": "读取文件内容。预提取不够时读其他文件/行范围。",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "文件路径"},
                    "start_line": {"type": "integer", "description": "起始行(可选)"},
                    "end_line": {"type": "integer", "description": "结束行(可选)"},
                },
                "required": ["path"],
            },
        },
        {
            "name": "search_code",
            "description": "跨文件搜索代码。找变量/函数引用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "搜索模式"},
                    "file_suffix": {"type": "string", "description": "文件后缀过滤(可选)"},
                },
                "required": ["pattern"],
            },
        },
    ]


def skill_tools() -> list[dict[str, Any]]:
    """skill_mcp 工具定义(§6.4 按需加载)。"""
    return [
        {
            "name": "skill_load",
            "description": "加载完整 SKILL.md 方法论到上下文。支持子文件:name 或 name/subfile。",
            "parameters": {
                "type": "object",
                "properties": {
                    "skill_name": {"type": "string", "description": "Skill 名或 name/subfile"},
                },
                "required": ["skill_name"],
            },
        },
        {
            "name": "skill_search",
            "description": "搜索 Skill 知识库,返回匹配的方法论列表。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "搜索关键词"},
                },
                "required": ["query"],
            },
        },
    ]


def all_tools() -> list[dict[str, Any]]:
    """所有工具定义合并(供 endpoint_auditor 等 Agent 注入)。"""
    return gitnexus_tools() + code_io_tools() + skill_tools()