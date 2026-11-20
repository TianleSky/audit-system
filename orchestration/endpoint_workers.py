"""固定 DB Worker Pool — 接口级并发审计(方案 §7.3)。

N 个 worker 协程从 endpoint_audit_task 表原子领取任务,
每个 worker 循环: claim → audit → mark success/retry/fail → release。
不再为全部 endpoint 一次性创建协程,内存不随接口总数线性增长。
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from db.repository import (
    claim_next_endpoint,
    mark_endpoint_failed,
    mark_endpoint_retrying,
    mark_endpoint_success,
    recover_stale_leases,
)

log = logging.getLogger("audit.workers")


class RetryableEndpointError(Exception):
    """可重试的接口级错误(网络超时、LLM 瞬时失败等)。"""


@dataclass
class EndpointAuditOutcome:
    """单接口审计结构化结果：findings + 源码提取统计。

    audit_fn 可返回本对象或裸 findings list(向后兼容):
    返回 Outcome 时 worker 会把统计透传给 mark_endpoint_success 落库。
    """

    findings: list = field(default_factory=list)
    source_status: str = "done"
    source_block_count: int = 0
    source_char_count: int = 0
    selected_types: list = field(default_factory=list)


@dataclass
class WorkerPoolStats:
    """Worker Pool 运行汇总。"""

    total_claimed: int = 0
    total_success: int = 0
    total_failed: int = 0
    total_retrying: int = 0
    findings_count: int = 0
    failed_endpoint_ids: list[int] = field(default_factory=list)


async def endpoint_worker(
    worker_no: int,
    task_id: str,
    *,
    audit_fn: Callable[[int], Awaitable[Any]],
    cancel_callback: Callable[[], bool] | None = None,
    max_attempts: int = 2,
    lease_seconds: int = 900,
    retry_base_delay: float = 10.0,
) -> WorkerPoolStats:
    """单个 worker 循环: 领取 → 执行 → 标记 → 释放。

    audit_fn(endpoint_id) -> EndpointAuditOutcome | list[findings]
    抛出 RetryableEndpointError 时标记 retrying;
    抛出其他异常时标记 failed。
    """
    worker_id = f"{task_id}:w{worker_no}"
    stats = WorkerPoolStats()

    while True:
        # 取消检查
        if cancel_callback and cancel_callback():
            log.info("worker %s 收到取消信号,停止领取", worker_id)
            break

        job = await claim_next_endpoint(
            task_id, worker_id,
            max_attempts=max_attempts,
            lease_seconds=lease_seconds,
        )
        if job is None:
            # 无更多待处理任务
            break

        endpoint_id = job["endpoint_id"]
        attempts = job["attempts"]
        stats.total_claimed += 1
        log.debug("worker %s 领取 endpoint=%s (attempt=%s)", worker_id, endpoint_id, attempts)

        try:
            outcome = await audit_fn(endpoint_id)
            if isinstance(outcome, EndpointAuditOutcome):
                await mark_endpoint_success(
                    task_id, endpoint_id,
                    source_status=outcome.source_status,
                    source_block_count=outcome.source_block_count,
                    source_char_count=outcome.source_char_count,
                    selected_types=outcome.selected_types,
                )
                findings = outcome.findings
            else:
                # 向后兼容: 旧契约 audit_fn 直接返回 findings list
                await mark_endpoint_success(task_id, endpoint_id)
                findings = outcome
            stats.total_success += 1
            stats.findings_count += len(findings) if findings else 0
        except RetryableEndpointError as exc:
            delay = retry_base_delay * (2 ** (attempts - 1))
            await mark_endpoint_retrying(
                task_id, endpoint_id,
                error=f"{type(exc).__name__}: {exc}",
                retry_delay_seconds=delay,
            )
            stats.total_retrying += 1
            log.warning(
                "worker %s endpoint=%s 可重试错误(attempt=%s): %s",
                worker_id, endpoint_id, attempts, exc,
            )
        except asyncio.CancelledError:
            # 任务被外部取消,标记为 retrying 以便下次恢复
            await mark_endpoint_retrying(
                task_id, endpoint_id,
                error="cancelled",
                retry_delay_seconds=0,
            )
            raise
        except Exception as exc:  # noqa: BLE001
            await mark_endpoint_failed(
                task_id, endpoint_id,
                error=f"{type(exc).__name__}: {exc}",
            )
            stats.total_failed += 1
            stats.failed_endpoint_ids.append(endpoint_id)
            log.error(
                "worker %s endpoint=%s 永久失败(attempt=%s): %s",
                worker_id, endpoint_id, attempts, exc,
            )

    return stats


async def run_endpoint_worker_pool(
    task_id: str,
    *,
    audit_fn: Callable[[int], Awaitable[Any]],
    worker_count: int = 4,
    cancel_callback: Callable[[], bool] | None = None,
    max_attempts: int = 2,
    lease_seconds: int = 900,
    retry_base_delay: float = 10.0,
) -> WorkerPoolStats:
    """启动 N 个 endpoint worker 并发执行,等待全部完成后汇总。

    返回 WorkerPoolStats 汇总。
    """
    # 先回收过期租约(crash 恢复)
    try:
        recovered = await recover_stale_leases(task_id)
        if recovered:
            log.info("回收 %d 条过期租约(task=%s)", recovered, task_id)
    except Exception as exc:  # noqa: BLE001
        log.warning("recover_stale_leases 失败(非阻断): %s", exc)

    workers = [
        endpoint_worker(
            i, task_id,
            audit_fn=audit_fn,
            cancel_callback=cancel_callback,
            max_attempts=max_attempts,
            lease_seconds=lease_seconds,
            retry_base_delay=retry_base_delay,
        )
        for i in range(worker_count)
    ]
    results = await asyncio.gather(*workers, return_exceptions=True)

    # 汇总
    pool_stats = WorkerPoolStats()
    for r in results:
        if isinstance(r, BaseException):
            log.error("worker 异常退出: %s", r)
            continue
        pool_stats.total_claimed += r.total_claimed
        pool_stats.total_success += r.total_success
        pool_stats.total_failed += r.total_failed
        pool_stats.total_retrying += r.total_retrying
        pool_stats.findings_count += r.findings_count
        pool_stats.failed_endpoint_ids.extend(r.failed_endpoint_ids)

    log.info(
        "endpoint worker pool 完成: claimed=%s success=%s failed=%s retrying=%s findings=%s",
        pool_stats.total_claimed, pool_stats.total_success,
        pool_stats.total_failed, pool_stats.total_retrying,
        pool_stats.findings_count,
    )
    return pool_stats
