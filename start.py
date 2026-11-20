"""一键启动脚本 (文档 §11.6)。
检查环境 → 恢复 stale 任务 → 启动 worker → 启动 FastAPI(端口 7788)。
跨平台 Windows/macOS/Linux。

用法:
    python start.py            # 完整启动(worker + web)
    python start.py --web-only # 仅启动 web(DB 不可用时的降级模式)
    python start.py --port 8000
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import os

log = logging.getLogger("audit.start")


def check_python() -> None:
    if sys.version_info < (3, 10):
        print("ERROR: Python >= 3.10 required, got " + sys.version)
        sys.exit(1)


def setup_path() -> None:
    """把 _site 和当前目录加入 sys.path(与测试一致的 PYTHONPATH trick)。"""
    here = os.path.dirname(os.path.abspath(__file__))
    site = os.path.join(here, "_site")
    for p in (here, site):
        if p not in sys.path:
            sys.path.insert(0, p)


def setup_logging(level: str = "INFO") -> None:
    """控制台 + 轮转文件日志。文件走 RotatingFileHandler,避免 7x24 运行时无限增长。

    通过环境变量控制:
      AGENT_LOG_DIR         日志目录(默认 data/logs)
      AGENT_LOG_MAX_BYTES   单文件上限(默认 20MB)
      AGENT_LOG_BACKUPS     保留份数(默认 10)
    设 AGENT_LOG_FILE=0 可关闭文件日志(仅控制台)。
    """
    from logging.handlers import RotatingFileHandler

    lvl = getattr(logging, level.upper(), logging.INFO)
    fmt = logging.Formatter(
        "%(asctime)s [%(name)s] %(levelname)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    )
    root = logging.getLogger()
    root.setLevel(lvl)
    # 清掉可能已存在的 handler(避免重复日志)
    for h in list(root.handlers):
        root.removeHandler(h)

    console = logging.StreamHandler()
    console.setFormatter(fmt)
    root.addHandler(console)

    if os.environ.get("AGENT_LOG_FILE", "1") != "0":
        try:
            here = os.path.dirname(os.path.abspath(__file__))
            log_dir = os.environ.get("AGENT_LOG_DIR") or os.path.join(here, "data", "logs")
            os.makedirs(log_dir, exist_ok=True)
            max_bytes = int(os.environ.get("AGENT_LOG_MAX_BYTES", str(20 * 1024 * 1024)))
            backups = int(os.environ.get("AGENT_LOG_BACKUPS", "10"))
            fh = RotatingFileHandler(
                os.path.join(log_dir, "audit-server.log"),
                maxBytes=max_bytes, backupCount=backups, encoding="utf-8",
            )
            fh.setFormatter(fmt)
            root.addHandler(fh)
        except Exception as exc:  # 文件日志失败不应阻断启动
            root.warning("文件日志初始化失败,仅用控制台: %s", exc)


def check_fastapi() -> bool:
    try:
        import fastapi  # noqa
        import uvicorn  # noqa
        return True
    except ImportError:
        log.error("FastAPI/uvicorn 未安装。请运行: python -m pip install fastapi uvicorn[standard]")
        return False


async def check_db() -> bool:
    """检查 PostgreSQL 可达。不可达时返回 False(降级为 web-only)。"""
    try:
        from db.session import get_engine
        from sqlalchemy import text
        engine = get_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        log.info("PostgreSQL 连接正常")
        return True
    except Exception as exc:
        log.warning("PostgreSQL 不可达(%s) — 以 web-only 模式启动(无任务执行)", exc)
        return False


async def start_worker():
    """启动 TaskScheduler worker:恢复 stale 任务 + 主循环。
    任务执行器注入一个调用 Orchestrator 的适配器。返回 scheduler 供优雅关闭。
    """
    from core.task_scheduler import TaskScheduler
    from core.event_manager import ensure_event_manager, safe_emit

    # Maps phase names emitted by Orchestrator to human-readable messages + SSE event types
    from core.event_display import HOOK_EVENTS, HOOK_NEXT_START, enrich_metadata, emit_fields_for_stage

    _HOOK_EVENT_TYPES = {v[0] for v in HOOK_EVENTS.values()}
    _HOOK_PHASE_KEYS = set(HOOK_EVENTS.keys())

    async def progress_emitter(task_id: str, event_type: str, metadata: dict) -> None:
        """Bridge: TaskScheduler → EventManager for task lifecycle events only.

        Phase-level events are emitted by progress_hook inside task_executor
        (which has richer context). This emitter only handles task_start,
        task_complete, task_error, task_stuck, task_cancel from execute_task.
        """
        # Skip phase progress events — progress_hook already handles those
        if event_type in _HOOK_EVENT_TYPES or event_type in _HOOK_PHASE_KEYS:
            return
        mgr = ensure_event_manager(task_id)
        await safe_emit(mgr, event_type=event_type, agent_name="main",
                        message=event_type, metadata=metadata)

    async def task_executor(task, runtime_limits, cancel_callback, progress_callback):
        """把 TaskScheduler 与 LangGraph 审计图桥接。"""
        from core.llm import LLMClient
        from core.llm_config import get_llm_config_manager
        from core.event_manager import ensure_event_manager, safe_emit
        from core.llm_monitor import set_event_callback, reset_event_callback
        from orchestration.executor import graph_task_executor

        task_id = task["id"]
        mgr = ensure_event_manager(task_id)

        # SSE event callback: called by LLMClient and BaseAgent via contextvar
        async def _event_cb(event_type, message, phase, metadata, agent_name,
                            tool_name=None, tool_input=None,
                            tool_output=None, tool_duration_ms=None):
            await safe_emit(mgr, event_type=event_type, agent_name=agent_name,
                            message=message, phase=phase, metadata=metadata,
                            tool_name=tool_name, tool_input=tool_input,
                            tool_output=tool_output, tool_duration_ms=tool_duration_ms)

        _evt_token = set_event_callback(_event_cb, "main")

        # 跟踪 fire-and-forget 的进度钩子任务:避免 (1) 任务被 GC 提前销毁,
        # (2) 任务结束时仍有未 flush 的进度事件丢失/泄漏。
        _bg_hooks: set[asyncio.Task] = set()

        def progress_hook(phase: str, payload: dict) -> None:
            # Sync callback: schedule async work without blocking the agent
            t = asyncio.create_task(_async_progress_hook(phase, payload))
            _bg_hooks.add(t)
            t.add_done_callback(_bg_hooks.discard)

        async def _async_progress_hook(phase: str, payload: dict) -> None:
            # Forward to scheduler (for status updates)
            try:
                r = progress_callback(phase, payload)
                if asyncio.iscoroutine(r):
                    await r
            except Exception:
                pass
            # Emit detailed SSE event
            hook_spec = HOOK_EVENTS.get(phase)
            if hook_spec:
                sse_type, msg, stage = hook_spec
                db_agent, db_phase = emit_fields_for_stage(stage)
                await safe_emit(
                    mgr,
                    event_type=sse_type,
                    agent_name=db_agent,
                    message=msg,
                    phase=db_phase,
                    metadata=enrich_metadata(stage, payload),
                )
            else:
                await safe_emit(
                    mgr,
                    event_type="info",
                    agent_name="main",
                    message=phase,
                    metadata=payload,
                )

            next_spec = HOOK_NEXT_START.get(phase)
            if next_spec:
                next_msg, next_stage = next_spec
                db_agent, db_phase = emit_fields_for_stage(next_stage)
                await safe_emit(
                    mgr,
                    event_type="phase_start",
                    agent_name=db_agent,
                    message=next_msg,
                    phase=db_phase,
                    metadata=enrich_metadata(next_stage, payload),
                )

            if phase == "audit_done":
                findings = payload.get("findings", 0)
                if findings:
                    await safe_emit(mgr, event_type="finding_new", agent_name="audit",
                                    message=f"发现 {findings} 个漏洞", phase="audit",
                                    metadata={"count": findings})

        llm = LLMClient(get_llm_config_manager().load().get_active())
        try:
            result = await graph_task_executor(
                task,
                runtime_limits=runtime_limits,
                cancel_callback=cancel_callback,
                progress_callback=progress_hook,
                llm=llm,
            )

            # Emit terminal event
            if result and getattr(result, "success", False):
                degraded = bool(getattr(result, "degraded", False))
                await safe_emit(mgr, event_type="task_complete", agent_name="main",
                                message="任务降级完成" if degraded else "任务完成", phase="report",
                                metadata={
                                    "findings_count": len(getattr(result, "findings", []) or []),
                                    "outcome_status": getattr(result, "terminal_status", "completed"),
                                    "degraded": degraded,
                                    "warnings": getattr(result, "warnings", []) or [],
                                })
            else:
                err = getattr(result, "error", "unknown") if result else "executor returned None"
                await safe_emit(mgr, event_type="task_error", agent_name="main",
                                message=f"任务失败: {err}", metadata={"error": err})
            return result
        finally:
            # 1) 等待/清理未完成的进度钩子任务(有界等待,避免卡死终态)
            if _bg_hooks:
                pending = list(_bg_hooks)
                done, still = await asyncio.wait(pending, timeout=5.0)
                for t in still:
                    t.cancel()
            # 2) 关闭 LLM 的 httpx 连接池(防连接泄漏)
            await llm.aclose()
            # 3) 复位事件回调 contextvar
            reset_event_callback(_evt_token)

    scheduler = TaskScheduler(task_executor=task_executor, progress_emitter=progress_emitter)
    # 恢复 stale 任务
    stuck = await scheduler.recover_stale_tasks()
    if stuck:
        log.warning("恢复 %d 个 stale 任务", len(stuck))
    # 后台运行 worker 循环(持有引用,避免被 GC;优雅关闭时 cancel)
    scheduler._worker_loop_task = asyncio.create_task(scheduler.run_worker_loop())
    log.info("TaskScheduler worker 已启动")
    return scheduler


def run_web(port: int, with_worker: bool) -> None:
    """启动 FastAPI(uvicorn)。worker 通过 lifespan 启动,优雅关闭时停止。"""
    import contextlib

    import uvicorn

    if with_worker:
        from web.app import create_app

        @contextlib.asynccontextmanager
        async def lifespan(app):
            scheduler = None
            db_ok = await check_db()
            if db_ok and os.environ.get("AGENT_AUTO_MIGRATE", "1") != "0":
                try:
                    from db.migrate import ensure_database
                    from db.session import get_engine
                    applied = await ensure_database(get_engine())
                    if applied:
                        log.info("数据库迁移已应用: %s", applied)
                    else:
                        log.info("数据库 schema 已是最新")
                except Exception as exc:  # noqa: BLE001
                    log.error("数据库自动迁移失败,跳过 worker 启动: %s", exc)
                    db_ok = False
            if db_ok:
                scheduler = await start_worker()
            else:
                log.warning("DB 不可用或迁移失败,跳过 worker 启动")
            try:
                yield
            finally:
                # 优雅关闭:停 worker 主循环,让在途任务的心跳/租约自然释放
                if scheduler is not None:
                    log.info("收到关闭信号,停止 worker ...")
                    scheduler.stop()
                    wl = getattr(scheduler, "_worker_loop_task", None)
                    if wl is not None:
                        wl.cancel()
                        try:
                            await asyncio.wait_for(asyncio.shield(wl), timeout=10.0)
                        except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                            pass
                # 关闭 DB 连接池,释放所有连接
                try:
                    from db.session import dispose_engine
                    await dispose_engine()
                    log.info("DB 连接池已释放")
                except Exception as exc:  # noqa: BLE001
                    log.warning("释放 DB 连接池失败: %s", exc)

        app = create_app(lifespan=lifespan)
        uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")
    else:
        # web-only:直接用 web.app:app 模块
        os.environ.setdefault("AGENT_ENV", "development")
        uvicorn.run("web.app:app", host="0.0.0.0", port=port, log_level="info",
                    reload=False)


def main() -> None:
    # Windows: Psycopg async requires SelectorEventLoop (ProactorEventLoop is incompatible).
    # Subprocess calls use asyncio.to_thread(subprocess.run) to stay compatible.
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        # Uvicorn bypasses the policy via its own loop factory on Windows; patch it
        # so it returns SelectorEventLoop instead of ProactorEventLoop.
        import uvicorn.loops.asyncio as _uv_asyncio
        _uv_asyncio.asyncio_loop_factory = lambda use_subprocess=False: asyncio.SelectorEventLoop

    parser = argparse.ArgumentParser(description="白盒代码审计系统一键启动")
    parser.add_argument("--port", type=int, default=7788, help="监听端口(默认 7788)")
    parser.add_argument("--web-only", action="store_true", help="仅启动 web,不启动 worker")
    parser.add_argument("--log-level", default="INFO", help="日志级别")
    args = parser.parse_args()

    check_python()
    setup_path()
    setup_logging(args.log_level)

    log.info("=== 白盒代码审计系统启动 ===")
    log.info("Python %s", sys.version.split()[0])

    if not check_fastapi():
        sys.exit(1)

    with_worker = not args.web_only
    if with_worker:
        log.info("模式: 完整启动(web + worker)")
    else:
        log.info("模式: web-only")

    try:
        run_web(args.port, with_worker)
    except KeyboardInterrupt:
        log.info("收到中断,退出")


if __name__ == "__main__":
    main()
