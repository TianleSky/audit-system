"""TaskScheduler / Worker — 任务队列、租约、heartbeat、stuck 检测。
对应文档 §6.1.2 TaskScheduler 与 worker 隔离 + 任务状态机(C2)。

核心职责:
  1. 领取 pending 任务(FOR UPDATE SKIP LOCKED),写入 lease_owner / lease_expires_at / heartbeat
  2. 每 WORKER_HEARTBEAT_INTERVAL 秒续租 + 写心跳
  3. 扫描 lease_expires_at < NOW() 的运行态任务,标记 stuck(写 task_stuck 事件)
  4. 执行任务:调用 graph_task_executor(LangGraph 编排),按阶段推进 status,RuntimeLimits 做硬预算闸门
  5. 子 Agent 失败不终止;预算超限 → stuck;用户取消 → cancelled

持久化真相源是 DB;本类不缓存任务状态。EventManager(M11)负责 agent_events 持久化,
本类通过 progress_callback 把阶段事件传出去(由上层接 EventManager.emit)。
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable

from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import AgentConfig, get_config
from core.runtime_limits import (
    BudgetExceededError,
    ConcurrencyGates,
    RuntimeLimits,
    get_concurrency_gates,
)
from db.enums import TaskStatus
from db.session import session_scope

log = logging.getLogger("audit.scheduler")

# 进度回调:(task_id, phase, payload) -> None。由上层接 EventManager.emit
ProgressEmitter = Callable[[str, str, dict], Awaitable[None] | None]

# 任务执行器:接收 (task_dict, runtime_limits, cancel_callback) 返回 AuditRunResult
# 由上层注入(避免本层硬依赖 Orchestrator,便于测试 mock)
TaskExecutor = Callable[..., Awaitable[Any]]


RUNNING_STATUSES = (
    TaskStatus.PREPARING, TaskStatus.RECON_RUNNING,
    TaskStatus.AUDIT_RUNNING, TaskStatus.REPORT_RUNNING,
)


@dataclass
class LeaseInfo:
    """worker 持有的租约信息。"""

    task_id: str
    worker_id: str
    lease_expires_at: datetime
    heartbeat_at: datetime


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _worker_id() -> str:
    return f"worker-{uuid.uuid4().hex[:8]}"


# ──────────────────────────────────────────────────────────────
# SQL 片段(原生 text,贴合文档 §6.1.2)
# ──────────────────────────────────────────────────────────────

CLAIM_SQL = text("""
SELECT id FROM tasks
WHERE status = :pending
ORDER BY created_at
FOR UPDATE SKIP LOCKED
LIMIT :limit
""")

# 续租 + 心跳(单条 update)
RENEW_LEASE_SQL = text("""
UPDATE tasks
SET lease_expires_at = :expires_at,
    worker_heartbeat_at = :now
WHERE id = :task_id AND lease_owner = :worker_id
""")

# 扫描 stale 任务(lease 过期的运行态)
SCAN_STALE_SQL = text("""
UPDATE tasks
SET status = :stuck,
    failed_phase = COALESCE(failed_phase, current_phase),
    lease_owner = NULL,
    lease_expires_at = NULL
WHERE status IN (:preparing, :recon, :audit, :report)
  AND lease_expires_at IS NOT NULL
  AND lease_expires_at < :now
RETURNING id, failed_phase, current_phase
""")


class TaskScheduler:
    """任务调度器。单实例即可;多 worker 部署靠 DB 行锁协调。

    使用方式:
        scheduler = TaskScheduler(task_executor=my_executor, progress_emitter=emit)
        await scheduler.recover_stale_tasks()      # 启动时恢复
        await scheduler.run_worker_loop()          # 阻塞主循环

    或单次领取:
        lease = await scheduler.claim_next_task()
        if lease:
            await scheduler.execute_task(lease.task_id)
    """

    def __init__(
        self,
        task_executor: TaskExecutor | None = None,
        progress_emitter: ProgressEmitter | None = None,
        config: AgentConfig | None = None,
        gates: ConcurrencyGates | None = None,
        worker_id: str | None = None,
    ) -> None:
        self._executor = task_executor
        self._emitter = progress_emitter
        self._cfg = config or get_config()
        self._gates = gates or get_concurrency_gates()
        self.worker_id = worker_id or _worker_id()
        self._running = False
        self._heartbeat_task: asyncio.Task | None = None
        self._stuck_scan_task: asyncio.Task | None = None
        # 关闭时等待在途任务收尾的宽限秒数(超时后取消,交由租约恢复)
        self._shutdown_grace_seconds = getattr(self._cfg, "worker_shutdown_grace_seconds", 30)
        # task_id -> RuntimeLimits(执行期间持有)
        self._limits: dict[str, RuntimeLimits] = {}

    # ── 领取任务 ──

    async def claim_next_task(self) -> LeaseInfo | None:
        """领取一个 pending 任务(FOR UPDATE SKIP LOCKED),写入租约。"""
        lease_seconds = self._cfg.worker_lease_seconds
        now = utcnow()
        expires = now + timedelta(seconds=lease_seconds)
        async with session_scope() as session:
            row = (await session.execute(
                CLAIM_SQL,
                {"pending": TaskStatus.PENDING.value, "limit": 1},
            )).first()
            if row is None:
                return None
            task_id = row[0]
            await session.execute(
                text("""
                    UPDATE tasks
                    SET status = :preparing,
                        current_phase = 'preparing',
                        lease_owner = :worker_id,
                        lease_expires_at = :expires,
                        worker_heartbeat_at = :now
                    WHERE id = :task_id AND status = :pending
                """),
                {
                    "preparing": TaskStatus.PREPARING.value,
                    "worker_id": self.worker_id,
                    "expires": expires,
                    "now": now,
                    "task_id": task_id,
                    "pending": TaskStatus.PENDING.value,
                },
            )
        log.info("worker %s 领取任务 %s", self.worker_id, task_id)
        return LeaseInfo(task_id=task_id, worker_id=self.worker_id,
                         lease_expires_at=expires, heartbeat_at=now)

    # ── 续租 / 心跳 ──

    async def renew_lease(self, task_id: str) -> bool:
        """续租:把 lease_expires_at 往后推。返回 False 表示租约已丢失(被别人抢)。"""
        expires = utcnow() + timedelta(seconds=self._cfg.worker_lease_seconds)
        async with session_scope() as session:
            result = await session.execute(
                RENEW_LEASE_SQL,
                {"expires_at": expires, "now": utcnow(),
                 "task_id": task_id, "worker_id": self.worker_id},
            )
            return result.rowcount > 0

    async def heartbeat_loop(self, task_id: str, stop_event: asyncio.Event) -> None:
        """后台心跳:每 WORKER_HEARTBEAT_INTERVAL 秒续租一次。
        续租失败(租约丢失)时触发 stop_event,让执行协程退出。
        """
        interval = self._cfg.worker_heartbeat_interval
        while not stop_event.is_set():
            try:
                ok = await self.renew_lease(task_id)
                if not ok:
                    log.error("任务 %s 租约丢失,触发停止", task_id)
                    stop_event.set()
                    return
            except Exception as exc:
                log.warning("心跳续租异常(忽略,下次重试): %s", exc)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval)
            except asyncio.TimeoutError:
                pass

    # ── stuck 检测 ──

    async def recover_stale_tasks(self) -> list[str]:
        """扫描 lease 过期的运行态任务,标记 stuck。返回被标记的 task_id 列表。
        worker 启动时调用。"""
        stuck_ids: list[str] = []
        now = utcnow()
        async with session_scope() as session:
            rows = (await session.execute(
                SCAN_STALE_SQL,
                {
                    "stuck": TaskStatus.STUCK.value,
                    "preparing": TaskStatus.PREPARING.value,
                    "recon": TaskStatus.RECON_RUNNING.value,
                    "audit": TaskStatus.AUDIT_RUNNING.value,
                    "report": TaskStatus.REPORT_RUNNING.value,
                    "now": now,
                },
            )).all()
            for r in rows:
                stuck_ids.append(r[0])
                log.warning("恢复 stale 任务 %s -> stuck (failed_phase=%s)", r[0], r[1])
        return stuck_ids

    async def stuck_scan_loop(self, interval: int = 30) -> None:
        """后台 stuck 扫描循环。多 worker 部署时每个 worker 都跑(行锁保证幂等)。"""
        while self._running:
            try:
                await self.recover_stale_tasks()
            except Exception as exc:
                log.warning("stuck 扫描异常(忽略): %s", exc)
            await asyncio.sleep(interval)

    # ── 自动退避重试(7x24 自愈)──

    async def requeue_retryable_tasks(self) -> list[str]:
        """把 stuck(及可选 failed)且未达最大重试次数、退避已到期的任务重排回 pending。

        指数退避:每次重排后 next_retry_at = now + base * 2**retry_count。
        retry_count 递增;达到 max_retries 后不再自动重试(留待人工处理)。
        行锁 + 状态守卫保证多 worker 幂等。返回被重排的 task_id 列表。
        """
        base = self._cfg.task_retry_base_delay
        statuses = [TaskStatus.STUCK.value]
        if self._cfg.task_retry_on_failed:
            statuses.append(TaskStatus.FAILED.value)
        now = utcnow()
        requeued: list[str] = []
        async with session_scope() as session:
            rows = (await session.execute(
                text("""
                    UPDATE tasks
                    SET status = :pending,
                        current_phase = NULL,
                        lease_owner = NULL,
                        lease_expires_at = NULL,
                        worker_heartbeat_at = NULL,
                        retry_count = retry_count + 1,
                        next_retry_at = :now + (:base * POWER(2, retry_count)) * INTERVAL '1 second'
                    WHERE status = ANY(:statuses)
                      AND retry_count < COALESCE(max_retries, :default_max)
                      AND (next_retry_at IS NULL OR next_retry_at <= :now)
                    RETURNING id, retry_count
                """),
                {
                    "pending": TaskStatus.PENDING.value,
                    "statuses": statuses,
                    "now": now,
                    "base": base,
                    "default_max": self._cfg.task_max_retries,
                },
            )).all()
            for r in rows:
                requeued.append(r[0])
                log.warning("任务 %s 自动重排队(第 %d 次重试)", r[0], r[1])
        for tid in requeued:
            await self._emit(tid, "task_start", {"reason": "auto_retry"})
        return requeued

    async def retry_scan_loop(self) -> None:
        """后台自动重试循环。"""
        interval = self._cfg.task_retry_scan_interval
        while self._running:
            try:
                await self.requeue_retryable_tasks()
            except Exception as exc:
                log.warning("重试扫描异常(忽略): %s", exc)
            await asyncio.sleep(interval)

    # ── 执行任务 ──

    async def execute_task(self, task_id: str) -> None:
        """执行单个任务:读 task → 建 RuntimeLimits → 跑 executor → 更新终态。
        子 Agent 失败不终止(由 executor 内部处理);预算超限 → stuck;异常 → failed。
        """
        task = await self._load_task(task_id)
        if task is None:
            log.error("任务 %s 不存在", task_id)
            return
        if task["status"] == TaskStatus.CANCELLED.value:
            log.info("任务 %s 已取消,跳过", task_id)
            return

        limits = RuntimeLimits.from_task(task)
        self._limits[task_id] = limits
        stop_event = asyncio.Event()

        # 启动心跳
        hb = asyncio.create_task(self.heartbeat_loop(task_id, stop_event))
        final_status = TaskStatus.COMPLETED
        final_error = ""
        try:
            await self._emit(task_id, "task_start", {"repo_source": task.get("repo_type"),
                                                      "audit_mode": task.get("audit_mode")})
            result = await self._executor(
                task=task,
                runtime_limits=limits,
                cancel_callback=limits.make_cancel_callback(),
                progress_callback=lambda phase, payload: self._on_progress(task_id, phase, payload),
            )
            if result is None or not getattr(result, "success", False):
                final_status = TaskStatus.FAILED
                final_error = getattr(result, "error", "") if result else "executor returned None"
            else:
                terminal_status = getattr(result, "terminal_status", TaskStatus.COMPLETED.value)
                try:
                    final_status = TaskStatus(terminal_status)
                except ValueError:
                    log.warning("任务 %s 返回未知终态 %s,按 completed 处理", task_id, terminal_status)
                    final_status = TaskStatus.COMPLETED
                warnings = getattr(result, "warnings", []) or []
                if final_status == TaskStatus.DEGRADED and warnings:
                    final_error = "; ".join(str(w) for w in warnings)
                await self._emit(task_id, "task_complete", {
                    "findings_count": len(getattr(result, "findings", []) or []),
                    "outcome_status": final_status.value,
                    "degraded": final_status == TaskStatus.DEGRADED,
                    "warnings": getattr(result, "warnings", []) or [],
                })
        except BudgetExceededError as exc:
            if exc.per_endpoint:
                # 单接口超限:不应在此层捕获,executor 内部处理。兜底标 failed。
                final_status = TaskStatus.FAILED
                final_error = str(exc)
            else:
                final_status = TaskStatus.STUCK
                final_error = exc.reason
                snap = await limits.snapshot()
                await self._emit(task_id, "task_stuck", {
                    "reason": exc.reason, "failed_phase": task.get("current_phase"),
                    "budget_snapshot": snap.to_dict(),
                })
                await _safe_alert("budget_exceeded", f"任务预算熔断: {exc.reason}",
                                  severity="warning", task_id=task_id,
                                  metadata={"reason": exc.reason, "detail": exc.detail})
        except asyncio.CancelledError:
            final_status = TaskStatus.CANCELLED
            raise
        except Exception as exc:
            log.exception("任务 %s 执行异常", task_id)
            final_status = TaskStatus.FAILED
            final_error = f"{type(exc).__name__}: {exc}"
            await self._emit(task_id, "task_error", {"error": final_error})
            await _safe_alert("task_failed", f"任务执行异常: {final_error}",
                              severity="warning", task_id=task_id,
                              metadata={"phase": task.get("current_phase")})
        finally:
            stop_event.set()
            if hb is not None:
                hb.cancel()
                try:
                    await hb
                except (asyncio.CancelledError, Exception):
                    pass
            self._limits.pop(task_id, None)
            await self._finalize(task_id, final_status, final_error)

    async def _on_progress(self, task_id: str, phase: str, payload: dict) -> None:
        """executor 通过 progress_callback 上报阶段;映射到 status / current_phase 推进。"""
        from core.event_display import HOOK_EVENTS, HOOK_NEXT_START

        hook_spec = HOOK_EVENTS.get(phase)
        stage_to_set: str | None = None
        if hook_spec:
            _, _, completed_stage = hook_spec
            stage_to_set = completed_stage
            next_spec = HOOK_NEXT_START.get(phase)
            if next_spec:
                _, next_stage = next_spec
                stage_to_set = next_stage

        status_map = {
            "intent_parsed": None, "repo_prepared": TaskStatus.PREPARING,
            "recon_done": TaskStatus.RECON_RUNNING, "reflection_auth_done": TaskStatus.RECON_RUNNING,
            "arch_audit_done": TaskStatus.RECON_RUNNING,
            "audit_done": TaskStatus.AUDIT_RUNNING, "reflection_vuln_done": TaskStatus.AUDIT_RUNNING,
            "report_done": TaskStatus.REPORT_RUNNING,
        }
        stage_status_map = {
            "intent": TaskStatus.PREPARING, "preparing": TaskStatus.PREPARING,
            "gitnexus_index": TaskStatus.PREPARING,
            "asset_mapping": TaskStatus.RECON_RUNNING, "recon": TaskStatus.RECON_RUNNING,
            "project_overview": TaskStatus.RECON_RUNNING, "arch_audit": TaskStatus.RECON_RUNNING,
            "reflection_auth": TaskStatus.RECON_RUNNING,
            "audit": TaskStatus.AUDIT_RUNNING, "reflection_vuln": TaskStatus.AUDIT_RUNNING,
            "endpoint_auditor": TaskStatus.AUDIT_RUNNING, "summary": TaskStatus.AUDIT_RUNNING,
            "dispute_resolve": TaskStatus.AUDIT_RUNNING,
            "report": TaskStatus.REPORT_RUNNING,
        }
        new_status = status_map.get(phase)
        if new_status is None and stage_to_set:
            new_status = stage_status_map.get(stage_to_set)

        if new_status:
            cp = stage_to_set or _phase_for_status(new_status)
            await self._update_status(task_id, new_status, current_phase=cp)
        elif stage_to_set:
            await self._update_phase_only(task_id, stage_to_set)
        # 细粒度 SSE 由 start.progress_hook 负责;此处不再发原始 hook 名事件

    async def _finalize(self, task_id: str, status: TaskStatus, error: str) -> None:
        async with session_scope() as session:
            await session.execute(
                text("""
                    UPDATE tasks
                    SET status = :status,
                        lease_owner = NULL,
                        lease_expires_at = NULL,
                        worker_heartbeat_at = NULL
                    WHERE id = :task_id
                """),
                {"status": status.value, "task_id": task_id},
            )
        log.info("任务 %s 终态: %s%s", task_id, status.value, f" ({error})" if error else "")

    async def _update_status(self, task_id: str, status: TaskStatus, current_phase: str | None = None) -> None:
        async with session_scope() as session:
            params: dict[str, Any] = {"status": status.value, "task_id": task_id}
            if current_phase:
                params["current_phase"] = current_phase
                params["last_successful_phase"] = current_phase
            await session.execute(
                text("UPDATE tasks SET status = :status"
                     + (", current_phase = :current_phase, last_successful_phase = :last_successful_phase"
                        if current_phase else "")
                     + " WHERE id = :task_id"),
                params,
            )

    async def _update_phase_only(self, task_id: str, phase: str) -> None:
        async with session_scope() as session:
            await session.execute(
                text("UPDATE tasks SET current_phase = :phase, last_successful_phase = :phase WHERE id = :task_id"),
                {"phase": phase, "task_id": task_id},
            )

    async def _load_task(self, task_id: str) -> dict | None:
        async with session_scope() as session:
            row = (await session.execute(
                text("""SELECT id, repo_path, repo_type, audit_mode, project_type, is_public,
                        has_auth, target_interfaces, vuln_types, gateway_auth,
                        status, current_phase, failed_phase, last_successful_phase,
                        max_iterations, timeout_seconds, hard_deadline_seconds,
                        max_endpoints, max_llm_calls, max_tool_calls,
                        max_tool_calls_per_endpoint, max_cost_cents, audit_plan
                        FROM tasks WHERE id = :id"""),
                {"id": task_id},
            )).first()
            if row is None:
                return None
            cols = row._mapping.keys() if hasattr(row, "_mapping") else range(len(row))
            return dict(zip(cols, row)) if hasattr(row, "_mapping") else {}

    async def _emit(self, task_id: str, event_type: str, metadata: dict) -> None:
        if self._emitter:
            try:
                r = self._emitter(task_id, event_type, metadata)
                if asyncio.iscoroutine(r):
                    await r
            except Exception as exc:
                log.warning("progress emitter 异常(忽略): %s", exc)

    # ── 取消 ──

    async def cancel_task(self, task_id: str) -> bool:
        """用户取消:置 status=cancelled。执行中的任务通过 stop_event / cancel_callback 退出。"""
        async with session_scope() as session:
            result = await session.execute(
                text("UPDATE tasks SET status = :cancelled WHERE id = :task_id"
                     " AND status IN (:preparing, :recon, :audit, :report, :pending, :awaiting)"),
                {
                    "cancelled": TaskStatus.CANCELLED.value, "task_id": task_id,
                    "preparing": TaskStatus.PREPARING.value,
                    "recon": TaskStatus.RECON_RUNNING.value,
                    "audit": TaskStatus.AUDIT_RUNNING.value,
                    "report": TaskStatus.REPORT_RUNNING.value,
                    "pending": TaskStatus.PENDING.value,
                                    },
            )
            ok = result.rowcount > 0
        if ok:
            await self._emit(task_id, "task_cancel", {"reason": "user_aborted"})
        return ok

    # ── worker 主循环 ──

    async def run_worker_loop(self, poll_interval: float = 2.0) -> None:
        """分发主循环:并发消化待办队列,受 max_concurrent_tasks 信号量约束。

        与旧实现的区别:领取到任务后**派发为后台任务并发执行**,不阻塞下一次领取。
        这样 max_concurrent_tasks>1 时多个任务真正并行跑(每任务内部的 endpoint 子任务
        仍受各自的 per-task 信号量隔离)。空闲(无可领取任务)时释放槽位并轮询等待。
        """
        self._running = True
        stuck_task = asyncio.create_task(self.stuck_scan_loop())
        retry_task = asyncio.create_task(self.retry_scan_loop())
        running: set[asyncio.Task] = set()
        try:
            while self._running:
                # 先占一个并发槽位(阻塞直到有空位)
                await self._gates.acquire_task_slot()
                if not self._running:
                    self._gates.release_task_slot()
                    break
                lease = await self.claim_next_task()
                if lease is None:
                    # 无待办:释放槽位,轮询等待
                    self._gates.release_task_slot()
                    await asyncio.sleep(poll_interval)
                    continue
                # 派发为后台任务,执行结束后释放槽位
                t = asyncio.create_task(self._run_task_and_release(lease.task_id))
                running.add(t)
                t.add_done_callback(running.discard)
        finally:
            self._running = False
            # 等待在途任务自然收尾(有界),再取消后台扫描
            if running:
                log.info("worker 关闭中,等待 %d 个在途任务收尾 ...", len(running))
                try:
                    await asyncio.wait(running, timeout=self._shutdown_grace_seconds)
                except Exception:  # noqa: BLE001
                    pass
                for t in list(running):
                    if not t.done():
                        t.cancel()
            for bg in (stuck_task, retry_task):
                bg.cancel()
                try:
                    await bg
                except (asyncio.CancelledError, Exception):
                    pass

    async def _run_task_and_release(self, task_id: str) -> None:
        """执行单任务并保证释放并发槽位(即使异常/取消)。"""
        try:
            await self.execute_task(task_id)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 — execute_task 内部已兜底;此处仅防御
            log.exception("任务 %s 派发执行异常", task_id)
        finally:
            self._gates.release_task_slot()

    def stop(self) -> None:
        self._running = False


async def _safe_alert(kind: str, message: str, **kwargs) -> None:
    """触发告警,任何异常都吞掉(告警不得影响任务终态处理)。"""
    try:
        from core.alerts import fire_alert
        await fire_alert(kind, message, **kwargs)
    except Exception:  # noqa: BLE001
        pass


def _phase_for_status(status: TaskStatus) -> str | None:
    """status → current_phase 文本(对齐 DB phase 字段)。"""
    return {
        TaskStatus.PREPARING: "preparing",
        TaskStatus.RECON_RUNNING: "recon",
        TaskStatus.AUDIT_RUNNING: "audit",
        TaskStatus.REPORT_RUNNING: "report",
    }.get(status)
