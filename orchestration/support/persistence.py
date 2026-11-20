"""Database persistence helpers used by the orchestrator."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from agents.report_agent import ReportOutput, report_insert_sql
from core.intent import AuditIntent
from sqlalchemy import text


def _session_scope_factory(session_scope_factory: Callable[[], Any] | None) -> Callable[[], Any]:
    if session_scope_factory is not None:
        return session_scope_factory
    from db.session import session_scope

    return session_scope


async def persist_audit_plan(
    task_id: str,
    audit_plan: dict | None,
    planning_status: str = "success",
    session_scope_factory: Callable[[], Any] | None = None,
) -> None:
    """Merge audit_plan into tasks.audit_plan (best-effort, non-blocking).

    Preserves any existing keys already written to the column; only merges
    task-scope fields (selected_types / skipped_types /
    rationale / planning_status) so summary output written elsewhere is not
    clobbered.
    """
    if audit_plan is None:
        plan_json = {}
    else:
        plan_json = audit_plan
    async with _session_scope_factory(session_scope_factory)() as session:
        await session.execute(text(
            "UPDATE tasks SET audit_plan = COALESCE(audit_plan, '{}'::jsonb) "
            "|| jsonb_build_object("
            "  'selected_types', CAST(:selected_types AS jsonb),"
            "  'skipped_types', CAST(:skipped_types AS jsonb),"
            "  'rationale', CAST(:rationale AS text),"
            "  'planning_status', CAST(:planning_status AS text)"
            ") WHERE id = :task_id"
        ), {
            "task_id": task_id,
            "selected_types": json.dumps(plan_json.get("selected_types", []), ensure_ascii=False),
            "skipped_types": json.dumps(plan_json.get("skipped_types", []), ensure_ascii=False),
            "rationale": str(plan_json.get("rationale", "")),
            "planning_status": planning_status,
        })


async def ensure_task_row(
    task_id: str,
    intent: AuditIntent,
    session_scope_factory: Callable[[], Any] | None = None,
) -> None:
    """Insert a task row when entry points bypass the web layer."""
    params = intent.to_task_params()
    async with _session_scope_factory(session_scope_factory)() as session:
        await session.execute(text("""
            INSERT INTO tasks (
                id, repo_path, repo_type, audit_mode, project_type,
                is_public, has_auth, target_interfaces, vuln_types, gateway_auth,
                max_iterations, timeout_seconds, hard_deadline_seconds,
                max_endpoints, max_llm_calls, max_tool_calls,
                max_tool_calls_per_endpoint, max_cost_cents,
                status, current_phase
            ) VALUES (
                :id, :repo_path, :repo_type, :audit_mode, :project_type,
                :is_public, :has_auth, CAST(:target_interfaces AS jsonb), CAST(:vuln_types AS jsonb), :gateway_auth,
                :max_iterations, :timeout_seconds, :hard_deadline_seconds,
                :max_endpoints, :max_llm_calls, :max_tool_calls,
                :max_tool_calls_per_endpoint, :max_cost_cents,
                'preparing', 'preparing'
            )
            ON CONFLICT (id) DO NOTHING
        """), {
            "id": task_id,
            "repo_path": intent.repo_path,
            "repo_type": params.get("repo_type", "local"),
            "audit_mode": params.get("audit_mode", "full_project"),
            "project_type": params.get("project_type", "toc"),
            "is_public": params.get("is_public", True),
            "has_auth": params.get("has_auth", False),
            "target_interfaces": json.dumps(params.get("target_interfaces", []), ensure_ascii=False),
            "vuln_types": json.dumps(params.get("vuln_types", []), ensure_ascii=False),
            "gateway_auth": params.get("gateway_auth", "unknown"),
            "max_iterations": params.get("max_iterations", 2000),
            "timeout_seconds": params.get("timeout_seconds", 1800),
            "hard_deadline_seconds": params.get("hard_deadline_seconds", 7200),
            "max_endpoints": params.get("max_endpoints", 1000),
            "max_llm_calls": params.get("max_llm_calls", 100_000),
            "max_tool_calls": params.get("max_tool_calls", 100_000),
            "max_tool_calls_per_endpoint": params.get("max_tool_calls_per_endpoint", 500),
            "max_cost_cents": params.get("max_cost_cents", 100_000),
        })


async def persist_summary(
    task_id: str,
    vuln_summary: str,
    chain_attack_analysis: str,
    summary_struct: dict | None,
    session_scope_factory: Callable[[], Any] | None = None,
) -> None:
    """Merge summary data into tasks.audit_plan."""
    async with _session_scope_factory(session_scope_factory)() as session:
        await session.execute(text(
            "UPDATE tasks SET audit_plan = COALESCE(audit_plan, '{}'::jsonb) "
            "|| jsonb_build_object("
            "  'vuln_summary', CAST(:vuln_summary AS text),"
            "  'chain_attack_analysis', CAST(:chain_attack AS text),"
            "  'summary', CAST(:summary_json AS jsonb)"
            ") WHERE id = :task_id"
        ), {
            "task_id": task_id,
            "vuln_summary": vuln_summary,
            "chain_attack": chain_attack_analysis,
            "summary_json": json.dumps(summary_struct or {}, ensure_ascii=False),
        })


async def persist_report(
    task_id: str,
    output: ReportOutput,
    session_scope_factory: Callable[[], Any] | None = None,
) -> None:
    """Insert the rendered report."""
    async with _session_scope_factory(session_scope_factory)() as session:
        await session.execute(text(report_insert_sql()), {
            "task_id": task_id,
            "template_id": output.template_id,
            "format": output.format,
            "content": output.content,
        })


async def start_agent_run(
    task_id: str,
    role: str,
    session_scope_factory: Callable[[], Any] | None = None,
) -> int | None:
    """Insert an agent_runs row and return its id."""
    async with _session_scope_factory(session_scope_factory)() as session:
        result = await session.execute(text(
            "INSERT INTO agent_runs (task_id, agent_role, status, started_at) "
            "VALUES (:task_id, :role, 'running', now()) RETURNING id"
        ), {"task_id": task_id, "role": role})
        row = result.fetchone()
        return row[0] if row else None


async def finish_agent_run(
    run_id: int | None,
    status: str,
    error: str = "",
    session_scope_factory: Callable[[], Any] | None = None,
) -> None:
    """Update an agent_runs row to terminal status."""
    if run_id is None:
        return
    async with _session_scope_factory(session_scope_factory)() as session:
        await session.execute(text(
            "UPDATE agent_runs SET status = :status, error_msg = :error, "
            "finished_at = now() WHERE id = :id"
        ), {"status": status, "error": error, "id": run_id})


def build_agent_run_recorder(task_id: str):
    """构造 agent_runs 生命周期记账器(注入 AgentBase,避免 core 层依赖 DB)。

    start 失败返回 None(不记账),finish 对 None run_id 空操作;
    异常由 AgentBase 内部吸掉(仅告警不阻断)。
    """
    from core.agent_base import RunRecorder

    async def _start(tid: str, role: str) -> int | None:
        return await start_agent_run(tid or task_id, role)

    async def _finish(run_id: int | None, status: str, error: str = "") -> None:
        await finish_agent_run(run_id, status, error)

    return RunRecorder(start=_start, finish=_finish)
