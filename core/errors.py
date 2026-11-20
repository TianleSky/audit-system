"""错误分级与恢复策略。

对应文档 §6.1.1「错误分类与恢复策略」。错误分 4 级,5 种恢复策略。
AgentError 基类带 recoverable + recovery_strategy,Agent 层按策略分流,
不能一刀切 try/except。
"""

from __future__ import annotations

from enum import Enum


class ErrorLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RecoveryStrategy(str, Enum):
    RETRY = "retry"
    RETRY_WITH_BACKOFF = "retry_with_backoff"
    SKIP = "skip"
    FALLBACK = "fallback"
    ABORT = "abort"


class AgentError(Exception):
    """所有 Agent/LLM/工具错误的基类。"""

    def __init__(
        self,
        message: str,
        *,
        level: ErrorLevel = ErrorLevel.MEDIUM,
        recoverable: bool = True,
        recovery_strategy: RecoveryStrategy = RecoveryStrategy.RETRY,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.level = level
        self.recoverable = recoverable
        self.recovery_strategy = recovery_strategy

    def __str__(self) -> str:
        return f"[{self.level.value}] {self.message}"


# ── LLM 调用错误(对应 §6.1.1 第一层重试表)──


class LLMError(AgentError):
    """LLM 调用错误基类。"""


class LLMRateLimitError(LLMError):
    """429 限流。固定退避 3 次。"""

    def __init__(self, message: str = "LLM rate limited") -> None:
        super().__init__(
            message,
            level=ErrorLevel.MEDIUM,
            recoverable=True,
            recovery_strategy=RecoveryStrategy.RETRY_WITH_BACKOFF,
        )


class LLMTimeoutError(LLMError):
    """请求超时。指数退避 3 次。"""

    def __init__(self, message: str = "LLM request timeout") -> None:
        super().__init__(
            message,
            level=ErrorLevel.MEDIUM,
            recoverable=True,
            recovery_strategy=RecoveryStrategy.RETRY_WITH_BACKOFF,
        )


class LLMConnectionError(LLMError):
    """连接错误。指数退避 3 次。"""

    def __init__(self, message: str = "LLM connection error") -> None:
        super().__init__(
            message,
            level=ErrorLevel.HIGH,
            recoverable=True,
            recovery_strategy=RecoveryStrategy.RETRY_WITH_BACKOFF,
        )


class LLMQuotaExceededError(LLMError):
    """配额耗尽。不可恢复,立即终止。"""

    def __init__(self, message: str = "LLM quota exceeded") -> None:
        super().__init__(
            message,
            level=ErrorLevel.CRITICAL,
            recoverable=False,
            recovery_strategy=RecoveryStrategy.ABORT,
        )


class LLMAuthenticationError(LLMError):
    """认证失败。不可恢复,立即终止。"""

    def __init__(self, message: str = "LLM authentication failed") -> None:
        super().__init__(
            message,
            level=ErrorLevel.CRITICAL,
            recoverable=False,
            recovery_strategy=RecoveryStrategy.ABORT,
        )


class LLMContextLengthError(LLMError):
    """上下文超限。裁剪到 50% 后重试 1 次。"""

    def __init__(self, message: str = "LLM context length exceeded") -> None:
        super().__init__(
            message,
            level=ErrorLevel.HIGH,
            recoverable=True,
            recovery_strategy=RecoveryStrategy.FALLBACK,
        )


class LLMInvalidResponseError(LLMError):
    """响应格式错误。短退避重试 2 次。"""

    def __init__(self, message: str = "LLM invalid response") -> None:
        super().__init__(
            message,
            level=ErrorLevel.LOW,
            recoverable=True,
            recovery_strategy=RecoveryStrategy.RETRY,
        )


# ── Agent 运行时错误(对应 §6.1.1 子 Agent 失败处理)──


class AgentCancelledError(AgentError):
    """用户取消。"""

    def __init__(self, message: str = "Agent cancelled by user") -> None:
        super().__init__(
            message,
            level=ErrorLevel.MEDIUM,
            recoverable=False,
            recovery_strategy=RecoveryStrategy.ABORT,
        )


class AgentTimeoutError(AgentError):
    """Agent 整体超时。"""

    def __init__(self, message: str = "Agent timed out") -> None:
        super().__init__(
            message,
            level=ErrorLevel.MEDIUM,
            recoverable=True,
            recovery_strategy=RecoveryStrategy.RETRY,
        )


class AgentStuckError(AgentError):
    """任务卡住或达到硬闸门。"""

    def __init__(self, message: str = "Agent stuck") -> None:
        super().__init__(
            message,
            level=ErrorLevel.HIGH,
            recoverable=False,
            recovery_strategy=RecoveryStrategy.ABORT,
        )


# ── 工具错误 ──


class ToolError(AgentError):
    """工具执行错误。"""

    def __init__(self, message: str, *, recoverable: bool = True,
                 recovery_strategy: RecoveryStrategy = RecoveryStrategy.RETRY) -> None:
        super().__init__(
            message,
            level=ErrorLevel.LOW,
            recoverable=recoverable,
            recovery_strategy=recovery_strategy,
        )


class ToolNotFoundError(ToolError):
    def __init__(self, message: str = "Tool not found") -> None:
        super().__init__(message, recoverable=False, recovery_strategy=RecoveryStrategy.SKIP)


class ToolTimeoutError(ToolError):
    def __init__(self, message: str = "Tool execution timeout") -> None:
        super().__init__(message, recovery_strategy=RecoveryStrategy.SKIP)