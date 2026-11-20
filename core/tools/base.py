"""Agent tool base class.

Follows DeepAudit's AgentTool pattern: tools are class instances with
name/description/execute(). Tool descriptions are injected into the system
prompt as TEXT (not as OpenAI function-calling parameters). This avoids
tool_call_id threading bugs and works with any LLM provider.
"""
from __future__ import annotations

import json
import logging
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Optional

logger = logging.getLogger("audit.tools")


@dataclass
class ToolResult:
    """Tool execution result."""

    success: bool
    data: Any = None
    error: Optional[str] = None
    duration_ms: int = 0

    def to_string(self, max_length: int = 8000) -> str:
        """Convert to string for LLM consumption (the Observation text)."""
        if not self.success:
            return f"Error: {self.error}"
        if isinstance(self.data, str):
            result = self.data
        elif isinstance(self.data, (dict, list)):
            result = json.dumps(self.data, ensure_ascii=False, indent=2)
        else:
            result = str(self.data)
        if len(result) > max_length:
            result = result[:max_length] + f"\n... (truncated, total {len(result)} chars)"
        return result


class AgentTool(ABC):
    """Base class for all agent tools.

    Subclasses implement name, description, and _execute(**kwargs).
    The execute() wrapper handles timing and exception catching.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Tool name (used in 'Action: <name>')."""
        ...

    @property
    @abstractmethod
    def description(self) -> str:
        """Tool description (injected into system prompt for LLM)."""
        ...


    @property
    def parameters_schema(self) -> dict[str, Any]:
        """JSON Schema for function-calling. Subclasses override.
        Default: empty object (no parameters)."""
        return {"type": "object", "properties": {}, "required": []}

    @abstractmethod
    async def _execute(self, **kwargs) -> ToolResult:
        """Execute the tool (subclass implements)."""
        ...

    async def execute(self, **kwargs) -> ToolResult:
        """Execute with timing and exception handling."""
        start = time.time()
        try:
            logger.debug("Tool '%s' executing with args: %s", self.name, kwargs)
            result = await self._execute(**kwargs)
        except Exception as e:
            logger.error("Tool '%s' error: %s", self.name, e, exc_info=True)
            result = ToolResult(
                success=False,
                data=f"tool exception: {e}",
                error=str(e),
            )
        result.duration_ms = int((time.time() - start) * 1000)
        logger.debug(
            "Tool '%s' done in %dms, success=%s",
            self.name, result.duration_ms, result.success,
        )
        return result


def parse_action_input(raw: str) -> dict[str, Any]:
    """Parse an Action Input string into a kwargs dict.

    Tries JSON first; falls back to key:value, then bare value.
    This bridges ReAct text format to tool.execute(**kwargs).
    """
    if not raw:
        return {}
    raw = raw.strip()
    # Strip markdown code fences if present
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw).strip()
    try:
        v = json.loads(raw)
        if isinstance(v, dict):
            return v
        return {"value": v}
    except (json.JSONDecodeError, ValueError):
        pass
    # key: value or key = value
    m = re.match(r'^\s*"?(\w+)"?\s*[:=]\s*"?(.*?)"?\s*$', raw)
    if m:
        return {m.group(1): m.group(2)}
    return {"value": raw}
