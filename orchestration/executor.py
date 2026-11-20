"""图任务执行器 —— TaskScheduler 与 LangGraph 图的桥接。

替代原先 imperative _run_phases 的方式:
- 仍构造 Orchestrator 实例以复用其 dispatch_* 阶段方法与中间状态存储;
- 编排交给 LangGraph 图(阶段顺序 / 条件跳过 / checkpoint 断点恢复);
- 用 PostgreSQL checkpointer(thread_id=task_id)实现进程崩溃/重启后从节点续跑;
- 返回 AuditRunResult 兼容对象(success/findings/error),供 TaskScheduler 判终态。

签名与旧 task_executor 一致:(task, runtime_limits, cancel_callback, progress_callback)。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from core.llm_monitor import (
    reset_call_context,
    reset_runtime_limits,
    set_call_context,
    set_runtime_limits,
)
from core.runtime_limits import BudgetExceededError
from orchestration.graph import (
    build_audit_graph,
    initial_state,
    open_checkpointer_or_none,
    resume_audit,
    run_audit,
)
from orchestration.outcome import evaluate_task_outcome
from orchestration.runtime import attach_runtime, build_default_runtime, detach_runtime

log = logging.getLogger("audit.orchestration")


@dataclass
class GraphAuditResult:
    """TaskScheduler / start.py 期望的结果协议(success/findings/error)。"""

    success: bool = False
    error: str = ""
    findings: list = field(default_factory=list)
    report: Any = None
    completed_phases: list[str] = field(default_factory=list)
    phase_errors: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    degraded: bool = False
    terminal_status: str = "completed"
    cancelled: bool = False
    current_phase: str = ""


def _load_checkpoint_from_task(task: dict) -> dict | None:
    """从 tasks.audit_plan._checkpoint 读取续跑状态。"""
    import json

    plan = task.get("audit_plan")
    if plan is None:
        return None
    if isinstance(plan, str):
        try:
            plan = json.loads(plan)
        except json.JSONDecodeError:
            return None
    if not isinstance(plan, dict):
        return None
    cp = plan.get("_checkpoint")
    return cp if isinstance(cp, dict) else None


def _apply_checkpoint(state: dict, checkpoint: dict) -> dict:
    """Merge checkpoint into initial_state, skipping completed phases."""
    for key in (
        "completed_phases", "index_status", "require_asset_fallback",
        "audit_mode_restricted", "endpoints_count", "overview_done",
        "phases", "need_report", "enable_reflection", "index_error",
    ):
        if key in checkpoint and checkpoint[key] is not None:
            state[key] = checkpoint[key]
    if "completed_phases" in checkpoint:
        # intent/prepare 在续跑时仍需标记完成(路由跳过)
        cp = list(checkpoint["completed_phases"])
        for extra in ("intent", "prepare", "gitnexus_index"):
            if extra not in cp:
                cp.insert(0, extra)
        state["completed_phases"] = cp
    return state


async def graph_task_executor(
    task: dict,
    runtime_limits: Any = None,
    cancel_callback: Any = None,
    progress_callback: Any = None,
    *,
    llm: Any,
    resume: bool = False,
    orchestrator: Any = None,
) -> GraphAuditResult:
    """执行一次审计任务(经 LangGraph 图)。

    llm 必填(由调度层注入激活的 LLMClient)。resume=True 时从 checkpoint 续跑。
    orchestrator: 可选,传入已有 Orchestrator(保留 mock 工厂 / 测试注入);默认新建实例。
    """
    from orchestration.orchestrator import Orchestrator

    task_id = task["id"]

    if orchestrator is not None:
        orch = orchestrator
        if orch.task_id != task_id:
            log.warning("[graph] orchestrator.task_id=%s != task.id=%s,使用 task.id",
                        orch.task_id, task_id)
    else:
        orch = Orchestrator(
            llm=llm,
            task_id=task_id,
            cancel_callback=cancel_callback,
            progress_callback=progress_callback,
        )
    if cancel_callback is not None:
        orch.cancel_callback = cancel_callback
    if progress_callback is not None:
        orch._progress_callback = progress_callback
    if llm is not None and orch.llm is not llm:
        orch.llm = llm
    rt = build_default_runtime(
        task_id,
        llm,
        config=orch.config,
        cancel_callback=cancel_callback,
        progress_callback=progress_callback,
        runtime_limits=runtime_limits,
    )
    rt.orchestrator = orch
    attach_runtime(rt)

    run_id = await orch._start_agent_run("main")
    token = set_call_context(task_id=task_id)
    limits_token = set_runtime_limits(runtime_limits)
    try:
        async with open_checkpointer_or_none() as cp:
            graph = build_audit_graph(cp)
            do_resume = resume
            # 自动断点恢复:进程重启后若 checkpointer 已保存该任务的未完成状态,则续跑
            if cp is not None and not resume:
                try:
                    snap = await graph.aget_state({"configurable": {"thread_id": task_id}})
                    if snap is not None and getattr(snap, "values", None) and getattr(snap, "next", None):
                        do_resume = True
                        log.info("[graph] 检测到未完成 checkpoint,自动恢复 task=%s next=%s",
                                 task_id, snap.next)
                except Exception as exc:  # noqa: BLE001 — 查询失败则按全新运行
                    log.debug("[graph] 查询 checkpoint 状态失败(按全新运行): %s", exc)
            checkpoint = _load_checkpoint_from_task(task)
            if do_resume and cp is not None:
                final = await resume_audit(graph, task_id)
            else:
                state = initial_state(task)
                if checkpoint:
                    state = _apply_checkpoint(state, checkpoint)
                    log.info("[graph] 从 checkpoint 续跑 task=%s after=%s",
                             task_id, "checkpoint")
                final = await run_audit(graph, state, task_id)

        cancelled = bool(final.get("cancelled"))
        error = final.get("error") or ""
        phase_errors = dict(final.get("phase_errors") or {})
        # dispatch_* 软失败写入 orch._result.phase_errors,合并进图状态
        main_pe = getattr(orch._result, "phase_errors", None) or {}
        if main_pe:
            phase_errors.update(main_pe)
        completed = final.get("completed_phases") or []
        outcome = evaluate_task_outcome(
            cancelled=cancelled,
            error=error,
            phase_errors=phase_errors,
        )

        result = GraphAuditResult(
            success=outcome.success,
            error=outcome.error,
            findings=list(orch._findings),
            report=orch._report,
            completed_phases=list(completed),
            phase_errors=dict(phase_errors),
            warnings=list(outcome.warnings),
            degraded=outcome.degraded,
            terminal_status=outcome.status.value,
            cancelled=cancelled,
            current_phase=str(final.get("current_phase") or ""),
        )

        if run_id is not None:
            status = "completed"
            if cancelled:
                status = "stopped"
            elif not outcome.success:
                status = "failed"
            await orch._finish_agent_run(run_id, status, result.error or "; ".join(result.warnings))
        return result
    except BudgetExceededError as exc:
        # 任务级预算熔断:上抛给 TaskScheduler.execute_task,由其标 stuck(可退避重试)
        log.warning("graph_task_executor 预算熔断 task=%s: %s", task_id, exc)
        if run_id is not None:
            await orch._finish_agent_run(run_id, "failed", f"budget: {exc}")
        raise
    except Exception as exc:  # noqa: BLE001 — 顶层兜底,标 failed 供调度处理
        log.exception("graph_task_executor 异常 task=%s", task_id)
        if run_id is not None:
            await orch._finish_agent_run(run_id, "failed", f"{type(exc).__name__}: {exc}")
        return GraphAuditResult(success=False, error=f"{type(exc).__name__}: {exc}")
    finally:
        reset_runtime_limits(limits_token)
        reset_call_context(token)
        detach_runtime(task_id)
