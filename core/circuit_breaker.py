"""熔断器。

对应文档 §6.1.1「熔断器必须接入」。5 次失败开启熔断,30s 后 HALF_OPEN 试探。
生产环境开启,测试/开发环境关闭(circuit_breaker_enabled)。
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from enum import Enum
from typing import Any, TypeVar

from core.errors import AgentError, ErrorLevel, RecoveryStrategy

log = logging.getLogger("audit.circuit_breaker")

T = TypeVar("T")


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitOpenError(AgentError):
    """熔断器开启时拒绝调用。"""

    def __init__(self, name: str, reset_at: float) -> None:
        super().__init__(
            f"熔断器 {name} 开启,直到 {time.strftime('%H:%M:%S', time.localtime(reset_at))}",
            level=ErrorLevel.HIGH,
            recoverable=True,
            recovery_strategy=RecoveryStrategy.RETRY_WITH_BACKOFF,
        )


class CircuitBreaker:
    """单实例熔断器。failure_threshold 次连续失败 → OPEN;recovery_timeout 后 → HALF_OPEN。

    HALF_OPEN 时允许一次试探调用:成功 → CLOSED,失败 → 重新 OPEN。
    """

    def __init__(
        self,
        name: str = "default",
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        enabled: bool = True,
    ) -> None:
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.enabled = enabled
        self._state = CircuitState.CLOSED
        self._failures = 0
        self._opened_at = 0.0
        self._lock = asyncio.Lock()

    @property
    def state(self) -> CircuitState:
        if not self.enabled:
            return CircuitState.CLOSED
        if self._state == CircuitState.OPEN:
            if time.monotonic() - self._opened_at >= self.recovery_timeout:
                return CircuitState.HALF_OPEN
            return CircuitState.OPEN
        return self._state

    def _before_call(self) -> None:
        st = self.state
        if st == CircuitState.OPEN:
            reset_at = self._opened_at + self.recovery_timeout
            raise CircuitOpenError(self.name, reset_at)

    def _on_success(self) -> None:
        self._failures = 0
        self._state = CircuitState.CLOSED

    def _on_failure(self) -> None:
        self._failures += 1
        if self._failures >= self.failure_threshold or self._state == CircuitState.HALF_OPEN:
            self._state = CircuitState.OPEN
            self._opened_at = time.monotonic()
            log.warning("熔断器 %s → OPEN (failures=%s)", self.name, self._failures)

    async def call(self, func: Callable[..., Awaitable[T]], *args: Any, **kwargs: Any) -> T:
        """包裹 async 调用,失败计数,达到阈值熔断。"""
        if not self.enabled:
            return await func(*args, **kwargs)
        self._before_call()
        try:
            result = await func(*args, **kwargs)
        except Exception:
            self._on_failure()
            raise
        self._on_success()
        return result

    def reset(self) -> None:
        self._failures = 0
        self._state = CircuitState.CLOSED


class CircuitRegistry:
    """按名称管理多个熔断器(LLM / GitNexus / code_io 等各自独立)。"""

    def __init__(self) -> None:
        self._breakers: dict[str, CircuitBreaker] = {}

    def get(
        self,
        name: str,
        *,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        enabled: bool = True,
    ) -> CircuitBreaker:
        if name not in self._breakers:
            self._breakers[name] = CircuitBreaker(name, failure_threshold, recovery_timeout, enabled)
        return self._breakers[name]

    def all_states(self) -> dict[str, str]:
        return {n: b.state.value for n, b in self._breakers.items()}

    def reset_all(self) -> None:
        for b in self._breakers.values():
            b.reset()


_registry = CircuitRegistry()


def get_circuit_registry() -> CircuitRegistry:
    return _registry