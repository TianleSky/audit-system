"""异步重试框架。

对应文档 §6.1.1「失败重试机制 第 1 层:LLM 调用重试」和「第 2 层:工具调用重试」。
按错误类型的 recovery_strategy 决定退避策略与重试次数,ABORT 策略立即上抛。
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

from core.errors import (
    AgentError,
    ErrorLevel,
    RecoveryStrategy,
)

log = logging.getLogger("audit.retry")

T = TypeVar("T")


def _backoff_delay(attempt: int, base: float, max_delay: float, strategy: RecoveryStrategy) -> float:
    """根据策略计算第 attempt 次重试(从 1 开始)前的等待秒数。"""
    if strategy == RecoveryStrategy.RETRY:
        # 短退避:1s, 2s
        return min(base * attempt, max_delay)
    if strategy == RecoveryStrategy.RETRY_WITH_BACKOFF:
        # 指数退避:base * 2^(attempt-1)
        return min(base * (2 ** (attempt - 1)), max_delay)
    return 0.0


async def with_retry(
    func: Callable[..., Awaitable[T]],
    *args: Any,
    max_retries: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 60.0,
    retry_on: tuple[type[BaseException], ...] = (AgentError,),
    abort_on: tuple[type[BaseException], ...] = (),
    on_retry: Callable[[BaseException, int], None] | None = None,
    **kwargs: Any,
) -> T:
    """调用 async func,按 AgentError.recovery_strategy 决定是否重试。

    - ABORT / recoverable=False → 立即上抛,不重试
    - RETRY / RETRY_WITH_BACKOFF → 按 max_retries 退避重试
    - SKIP / FALLBACK → 不在本层处理(交调用方),立即上抛
    - 非 AgentError 异常 → 若在 retry_on 中则重试,否则上抛
    """
    last_exc: BaseException | None = None
    for attempt in range(max_retries + 1):
        try:
            return await func(*args, **kwargs)
        except abort_on as exc:
            raise
        except AgentError as exc:
            last_exc = exc
            if not exc.recoverable:
                raise
            if exc.recovery_strategy in (RecoveryStrategy.ABORT, RecoveryStrategy.SKIP, RecoveryStrategy.FALLBACK):
                raise
            if attempt >= max_retries:
                raise
            delay = _backoff_delay(attempt + 1, base_delay, max_delay, exc.recovery_strategy)
            if on_retry:
                on_retry(exc, attempt + 1)
            log.warning("重试 %s/%s %s after %.1fs: %s", attempt + 1, max_retries,
                        type(exc).__name__, delay, exc.message)
            await asyncio.sleep(delay)
        except retry_on as exc:
            last_exc = exc
            if attempt >= max_retries:
                raise
            delay = _backoff_delay(attempt + 1, base_delay, max_delay, RecoveryStrategy.RETRY_WITH_BACKOFF)
            if on_retry:
                on_retry(exc, attempt + 1)
            log.warning("重试 %s/%s %s after %.1fs", attempt + 1, max_retries, type(exc).__name__, delay)
            await asyncio.sleep(delay)
    # 理论不可达
    assert last_exc is not None
    raise last_exc