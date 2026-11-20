"""Tool registry: build tool sets, generate descriptions, adapt to callable.

Follows DeepAudit's pattern: tools are assembled into a dict keyed by name,
injected into agents via constructor, and described to the LLM via text
in the system prompt (not function-calling API parameters).
"""
from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable

from core.tools.base import AgentTool, ToolResult, parse_action_input
from core.tools.feign_tools import (
    FeignContractFieldsTool,
    ListFeignClientsTool,
    ResolveFeignDownstreamTool,
)
from core.tools.file_tools import (
    DecompileJarTool,
    ListFilesTool,
    ReadFileTool,
    RouteMapTool,
    SearchCodeTool,
)

logger = logging.getLogger("audit.tools")

# Type alias: the old callable contract (tool_name, tool_input_str) -> str
ToolExecutorCallable = Callable[[str, str], Awaitable[str]]


def build_tools(repo_path: str) -> dict[str, AgentTool]:
    """Build the standard tool set for a repository.

    Returns a dict {tool_name: AgentTool instance}. This dict is:
    - Injected into BaseAgent.__init__ as the ``tools`` parameter
    - Used to generate text descriptions for the system prompt
    - Used directly for tool execution in the ReAct loop
    """
    tools: dict[str, AgentTool] = {
        "route_map": RouteMapTool(repo_path),
        "read_file": ReadFileTool(repo_path),
        "search_code": SearchCodeTool(repo_path),
        "list_files": ListFilesTool(repo_path),
        "decompile_jar": DecompileJarTool(repo_path),
    }
    # 跨服务边界验证兜底工具(只读;禁用时不注册)
    try:
        from core.config import get_config
        if get_config().cross_service_enabled:
            tools["list_feign_clients"] = ListFeignClientsTool(repo_path)
            tools["resolve_feign_downstream"] = ResolveFeignDownstreamTool(repo_path)
            tools["feign_contract_fields"] = FeignContractFieldsTool(repo_path)
    except Exception:  # noqa: BLE001
        logger.warning("feign 兜底工具注册失败(非阻断)", exc_info=True)
    return tools


def to_openai_schema(tool: AgentTool) -> dict[str, Any]:
    """Convert an AgentTool to an OpenAI function-calling tool schema.

    Used by BaseAgent when calling llm.chat(tools=...) in native
    function-calling mode (replaces the text-ReAct approach).
    """
    return {
        "type": "function",
        "function": {
            "name": tool.name,
            "description": tool.description,
            "parameters": tool.parameters_schema,
        },
    }


def tools_to_openai_schemas(tools: dict[str, AgentTool]) -> list[dict[str, Any]]:
    """Convert a tool dict to a list of OpenAI function schemas."""
    return [to_openai_schema(t) for t in tools.values()]


def get_tools_description(tools: dict[str, AgentTool]) -> str:
    """Generate a text description of available tools for the system prompt.

    This is the DeepAudit approach: tool names and descriptions are injected
    as plain text into the prompt, NOT passed as OpenAI function-calling
    schema. The LLM learns to call tools by outputting Action/Action Input.
    """
    lines = []
    for name, tool in tools.items():
        lines.append(f"- {name}: {tool.description}")
    return "\n".join(lines)


def make_tool_executor(tools: dict[str, AgentTool]) -> ToolExecutorCallable:
    """Adapt a tool dict into the legacy callable interface.

    This bridges the new AgentTool-based tools to code that still calls
    tool_executor(tool_name, tool_input_string) directly, such as
    Orchestrator._local_preextractor.

    The returned callable parses the raw input string into kwargs via
    parse_action_input, then dispatches to the matching AgentTool.
    """

    async def executor(tool_name: str, tool_input: str) -> str:
        name = (tool_name or "").strip()
        tool = tools.get(name)
        if not tool:
            available = list(tools.keys())
            return f"unknown tool: {name}. available: {available}"
        kwargs = parse_action_input(tool_input)
        result = await tool.execute(**kwargs)
        return result.to_string()

    return executor
