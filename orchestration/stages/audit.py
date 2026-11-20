"""Vulnerability audit and endpoint reproof stage services."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any

from agents.audit_context import (
    build_business_data_json,
    build_endpoint_context,
    build_task_scope_plan,
)
from agents.endpoint_auditor import (
    EndpointAuditor,
    Finding,
    finding_to_params,
    vulnerability_upsert_sql,
)
from agents.reflection_agent import ReflectionResult
from core.agent_base import AgentResult
from core.config import AgentConfig, RoleLimits, compute_role_limits, get_config
from core.handoff import TaskHandoff
from core.intent import AuditIntent
from core.llm import LLMClient
from core.runtime_limits import BudgetExceededError
from db.catalog import resolve_task_vuln_catalog

log = logging.getLogger("audit.main")

# 墙钟超时的预提取+持久化余量(秒):外层 wait_for = endpoint_timeout + PREPARE_BUDGET
PREPARE_BUDGET: int = 120


@dataclass
class EndpointAuditRunStats:
    """逐接口审计队列汇总(来自 endpoint_audit_task)。"""

    total: int = 0
    success: int = 0
    failed: int = 0
    pending: int = 0
    running: int = 0
    failed_endpoint_ids: list[int] = field(default_factory=list)


async def _load_endpoint_audit_stats(
    task_id: str, endpoint_ids: list[int],
) -> EndpointAuditRunStats:
    if not endpoint_ids:
        return EndpointAuditRunStats()
    try:
        from db.session import session_scope
        from sqlalchemy import text

        async with session_scope() as session:
            rows = (await session.execute(
                text(
                    "SELECT status, COUNT(*) AS cnt FROM endpoint_audit_task "
                    "WHERE task_id = :t AND endpoint_id = ANY(:ids) "
                    "GROUP BY status"
                ),
                {"t": task_id, "ids": endpoint_ids},
            )).fetchall()
            failed_rows = (await session.execute(
                text(
                    "SELECT endpoint_id FROM endpoint_audit_task "
                    "WHERE task_id = :t AND endpoint_id = ANY(:ids) AND status = 'failed' "
                    "ORDER BY endpoint_id"
                ),
                {"t": task_id, "ids": endpoint_ids},
            )).fetchall()
    except Exception as exc:
        log.warning("endpoint_audit_task 统计失败(非阻断): %s", exc)
        return EndpointAuditRunStats(total=len(endpoint_ids))

    counts = {str(row[0]): int(row[1]) for row in rows}
    return EndpointAuditRunStats(
        total=len(endpoint_ids),
        success=counts.get("success", 0),
        failed=counts.get("failed", 0),
        pending=counts.get("pending", 0),
        running=counts.get("running", 0),
        failed_endpoint_ids=[int(row[0]) for row in failed_rows],
    )


def _audit_agent_result(
    stats: EndpointAuditRunStats, findings_count: int,
) -> AgentResult:
    incomplete = stats.pending + stats.running
    if stats.failed == 0 and incomplete == 0:
        return AgentResult(
            success=True,
            final_answer=f"漏洞审计完成: {findings_count} 个发现",
            termination_reason="audit_complete",
        )
    if stats.success > 0 and (stats.failed > 0 or incomplete > 0):
        return AgentResult(
            success=False,
            final_answer=(
                f"漏洞审计部分完成: {findings_count} 个发现, "
                f"{stats.success}/{stats.total} 接口成功, "
                f"{stats.failed} 失败"
                + (f", {incomplete} 未完成" if incomplete else "")
            ),
            error=(
                f"{stats.failed}/{stats.total} endpoints failed"
                + (f", {incomplete} incomplete" if incomplete else "")
            ),
            termination_reason="audit_partial",
        )
    if stats.failed > 0 and stats.success == 0:
        return AgentResult(
            success=False,
            final_answer=f"漏洞审计失败: 0/{stats.total} 接口成功",
            error=f"all {stats.failed}/{stats.total} endpoints failed",
            termination_reason="audit_failed",
        )
    if incomplete > 0:
        return AgentResult(
            success=False,
            final_answer=f"漏洞审计未完成: {incomplete}/{stats.total} 接口未结束",
            error=f"{incomplete} endpoints pending/running",
            termination_reason="audit_incomplete",
        )
    return AgentResult(
        success=True,
        final_answer=f"漏洞审计完成: {findings_count} 个发现",
        termination_reason="audit_complete",
    )


def _handoff_status_for_audit(result: AgentResult) -> str:
    reason = result.termination_reason or ""
    if reason == "audit_complete":
        return "success"
    if reason == "audit_partial":
        return "partial"
    if reason.startswith("blocked"):
        return "blocked"
    if reason in ("audit_failed", "audit_incomplete", "cancelled"):
        return "failed"
    return "failed" if not result.success else "success"


def _audit_known_gaps(
    result: AgentResult,
    stats: EndpointAuditRunStats,
    audit_plan: dict | None,
) -> list[str]:
    gaps: list[str] = []
    if not result.success and not audit_plan:
        gaps.append(f"audit blocked: {result.error or result.termination_reason}")
    if stats.failed_endpoint_ids:
        preview = stats.failed_endpoint_ids[:20]
        suffix = "..." if len(stats.failed_endpoint_ids) > 20 else ""
        gaps.append(
            f"{stats.failed} endpoint audit failed (ids={preview}{suffix})"
        )
    incomplete = stats.pending + stats.running
    if incomplete:
        gaps.append(f"{incomplete} endpoints not completed (pending/running)")
    return gaps


def _vuln_catalog(vuln_types: list[str] | str | None = None) -> list[dict]:
    return resolve_task_vuln_catalog(vuln_types)


def _task_attrs_from_intent(intent: AuditIntent | None) -> dict:
    return {
        "project_type": intent.project_type if intent else "",
        "is_public": intent.is_public if intent else True,
        "gateway_auth": intent.gateway_auth if intent else "unknown",
        "vuln_types": list(intent.vuln_types) if intent else [],
    }


def _repo_path(orch: Any) -> str:
    return orch._repo_info.repo_path if orch._repo_info else ""


def _is_cancelled(cancel_callback) -> bool:
    if cancel_callback is None:
        return False
    try:
        return bool(cancel_callback())
    except Exception:
        return False


async def _load_endpoints(task_id: str, endpoints: list[dict] | None) -> list[dict]:
    if endpoints is not None:
        return endpoints
    try:
        from db.repository import load_endpoints

        loaded = await load_endpoints(task_id)
        log.info("从数据库查询到 %d 个接口(task=%s)", len(loaded), task_id)
        return loaded
    except Exception as exc:
        log.warning("从数据库查询接口失败(非阻断): %s", exc)
        return endpoints or []



async def _persist_audit_plan(task_id: str, audit_plan: dict | None, *, status: str = "success") -> None:
    try:
        from orchestration.support.persistence import persist_audit_plan
        await persist_audit_plan(task_id, audit_plan, planning_status=status)
    except Exception as exc:  # noqa: BLE001
        log.warning("audit_plan persistence failed (non-blocking): %s", exc)
        from core.quality_issues import record_persistence_issue
        record_persistence_issue(task_id, "persist_audit_plan", f"status={status}", str(exc))


async def _persist_endpoint_findings(
    task_id: str,
    endpoint_id: int,
    findings: list[tuple[int, Finding]],
) -> None:
    if not findings:
        return
    try:
        from core.event_manager import ensure_event_manager, safe_emit
        from db.session import session_scope
        from sqlalchemy import text

        sql = text(vulnerability_upsert_sql())
        params_list = [
            finding_to_params(task_id, finding_endpoint_id, finding)
            for finding_endpoint_id, finding in findings
        ]
        async with session_scope() as session:
            for params in params_list:
                await session.execute(sql, params)
        log.info("Persisted %d findings to DB for endpoint %s", len(params_list), endpoint_id)

        mgr = ensure_event_manager(task_id)
        for params, (_, finding) in zip(params_list, findings):
            await safe_emit(
                mgr,
                event_type="finding_new",
                agent_name="audit",
                phase="audit",
                message=f"{finding.vuln_name or finding.vuln_type} @ endpoint {endpoint_id}",
                metadata={
                    "endpoint_id": endpoint_id,
                    "vuln_type": finding.vuln_type,
                    "vuln_name": finding.vuln_name or finding.vuln_type,
                    "severity": finding.severity,
                    "status": finding.status,
                },
                finding_id=params["id"],
                target_type="endpoint",
                target_id=str(endpoint_id),
            )
    except Exception as exc:
        log.warning(
            "Finding persistence failed (non-blocking): endpoint=%s error=%s",
            endpoint_id, exc,
        )
        from core.quality_issues import record_persistence_issue
        record_persistence_issue(
            task_id, "persist_endpoint_findings",
            f"endpoint={endpoint_id}, findings={len(findings)}", str(exc),
        )


async def _audit_single_endpoint(
    *,
    llm: LLMClient,
    task_id: str,
    endpoint: dict,
    vuln_catalog: list[dict],
    task_attrs: dict,
    source_provider=None,
    tool_executor=None,
    tools: dict | None = None,
    repo_path: str = "",
    config: AgentConfig | None = None,
    cancel_callback=None,
    limits: RoleLimits | None = None,
    run_recorder=None,
) -> Any:
    """审计单接口,返回 EndpointAuditOutcome(findings + 源码提取统计)。

    延迟 import EndpointAuditOutcome/RetryableEndpointError 避免循环依赖。
    """
    from orchestration.endpoint_workers import (
        EndpointAuditOutcome,
        RetryableEndpointError,
    )

    endpoint_id = endpoint.get("id")
    gitnexus_context = None
    source_status = "done"
    if source_provider:
        try:
            gitnexus_context = await source_provider.prepare(endpoint)
            source_status = getattr(gitnexus_context, "status", "done") or "done"
        except Exception as exc:
            log.warning("preextract failed %s: %s", endpoint.get("path"), exc)
            source_status = "failed"

    business_data = build_business_data_json(
        endpoint, vuln_catalog, task_attrs,
    )
    ctx = build_endpoint_context(endpoint, gitnexus_context, business_data)

    auditor = EndpointAuditor(
        llm=llm,
        endpoint_context=ctx,
        vuln_catalog=vuln_catalog,
        task_attrs=task_attrs,
        tool_executor=tool_executor,
        tools=tools,
        repo_path=repo_path,
        config=config,
        limits=limits,
        cancel_callback=cancel_callback,
        task_id=task_id,
        run_recorder=run_recorder,
    )
    try:
        result = await auditor.run()
    except Exception as exc:
        log.error("endpoint_auditor 失败 %s: %s", endpoint.get("path"), exc)
        raise
    if not result.success:
        log.warning("endpoint_auditor 未成功 %s: %s", endpoint.get("path"), result.error)
        msg = result.error or result.termination_reason or "endpoint audit failed"
        if result.termination_reason == "timeout":
            # 超时属瞬时资源竞争(LLM 排队/工具慢),纳入可重试,
            # 避免被包成 RuntimeError 后绕过重试白名单直接永久失败。
            raise RetryableEndpointError(msg)
        raise RuntimeError(msg)
    metrics = getattr(gitnexus_context, "metrics", None) or {}
    return EndpointAuditOutcome(
        findings=[(endpoint_id, f) for f in auditor.findings],
        source_status=source_status,
        source_block_count=int(metrics.get("block_count", 0) or 0),
        source_char_count=int(metrics.get("char_count", 0) or 0),
        selected_types=list(getattr(auditor, "selected_types", None) or []),
    )


async def _run_per_endpoint(
    *,
    llm: LLMClient,
    task_id: str,
    endpoints: list[dict],
    vuln_catalog: list[dict],
    task_attrs: dict,
    source_provider=None,
    tool_executor=None,
    tools: dict | None = None,
    repo_path: str = "",
    config: AgentConfig | None = None,
    cancel_callback=None,
    limits: RoleLimits | None = None,
) -> tuple[list[tuple[int, Finding]], EndpointAuditRunStats]:
    """固定 DB Worker Pool 并发审计(方案 §7.3)。

    N 个 worker 从 endpoint_audit_task 原子领取,不再一次性创建全部协程。
    """
    from core.llm_monitor import reset_call_context, set_call_context
    from db.repository import ensure_endpoint_tasks
    from orchestration.endpoint_workers import (
        EndpointAuditOutcome,
        RetryableEndpointError,
        run_endpoint_worker_pool,
    )
    from orchestration.support.persistence import build_agent_run_recorder

    # agent_runs 记账器:逐接口 EndpointAuditor 每次 run 一条记录
    run_recorder = build_agent_run_recorder(task_id)

    ep_map = {ep["id"]: ep for ep in endpoints}
    endpoint_ids = [ep["id"] for ep in endpoints if ep.get("id") is not None]

    cfg = config or get_config()
    role_limits = limits or compute_role_limits("endpoint_auditor", cfg)

    # 确保 DB 中存在任务行(幂等)
    try:
        await ensure_endpoint_tasks(task_id, endpoint_ids)
    except Exception as exc:
        log.warning("endpoint_audit_task 入队失败(非阻断): %s", exc)

    # 收集 findings(线程安全: 单事件循环内 list.append 是原子的)
    all_findings: list[tuple[int, Finding]] = []

    async def _audit_fn(endpoint_id: int) -> Any:
        """Worker 回调: 审计单个 endpoint 并持久化 findings。

        墙钟超时(方案B): prepare+run+persist 整段包在 wait_for 内,
        外层超时映射为 RetryableEndpointError;内层 auditor.run() 超时
        (termination_reason="timeout") 由 _audit_single_endpoint 同样映射,
        两种超时在 error 文案中可区分。
        返回 EndpointAuditOutcome(worker 透传统计落库)。
        """
        ep = ep_map.get(endpoint_id)
        if ep is None:
            return []
        token = set_call_context(task_id=task_id, endpoint_id=str(endpoint_id))
        wall_timeout = cfg.endpoint_timeout + PREPARE_BUDGET
        try:
            try:
                outcome = await asyncio.wait_for(
                    _audit_single_endpoint(
                        llm=llm,
                        task_id=task_id,
                        endpoint=ep,
                        vuln_catalog=vuln_catalog,
                        task_attrs=task_attrs,
                        source_provider=source_provider,
                        tool_executor=tool_executor,
                        tools=tools,
                        repo_path=repo_path,
                        config=cfg,
                        cancel_callback=cancel_callback,
                        limits=role_limits,
                        run_recorder=run_recorder,
                    ),
                    timeout=wall_timeout,
                )
            except asyncio.TimeoutError as exc:
                raise RetryableEndpointError(
                    f"endpoint wall-clock timeout({wall_timeout}s)"
                ) from exc
            if not isinstance(outcome, EndpointAuditOutcome):
                # 向后兼容: 测试桩/旧实现直接返回 findings list
                outcome = EndpointAuditOutcome(findings=outcome or [])
            await _persist_endpoint_findings(task_id, endpoint_id, outcome.findings)
            all_findings.extend(outcome.findings)
            return outcome
        except RetryableEndpointError:
            raise
        except (TimeoutError, ConnectionError, OSError) as exc:
            raise RetryableEndpointError(str(exc)) from exc
        finally:
            reset_call_context(token)

    pool_stats = await run_endpoint_worker_pool(
        task_id,
        audit_fn=_audit_fn,
        worker_count=cfg.endpoint_worker_concurrency,
        cancel_callback=cancel_callback,
        max_attempts=cfg.endpoint_max_attempts,
        lease_seconds=cfg.endpoint_lease_seconds,
        retry_base_delay=cfg.endpoint_retry_base_delay,
    )

    log.info(
        "逐接口审计完成: %s 个接口, %s 个发现 (success=%s failed=%s)",
        len(endpoints), len(all_findings),
        pool_stats.total_success, pool_stats.total_failed,
    )
    worker_stats = EndpointAuditRunStats(
        total=len(endpoint_ids),
        success=pool_stats.total_success,
        failed=pool_stats.total_failed,
        failed_endpoint_ids=pool_stats.failed_endpoint_ids,
    )
    return all_findings, worker_stats


async def run_vulnerability_audit(
    *,
    llm: LLMClient,
    task_id: str,
    endpoints: list[dict] | None,
    vuln_catalog: list[dict] | None = None,
    task_attrs: dict | None = None,
    source_provider=None,
    tool_executor=None,
    tools: dict | None = None,
    repo_path: str = "",
    config: AgentConfig | None = None,
    cancel_callback=None,
    limits: RoleLimits | None = None,
) -> tuple[AgentResult, dict | None, list[tuple[int, Finding]]]:
    """调度 + 数据整合 + 逐接口 EndpointAuditor。编排层不调 LLM。"""
    if _is_cancelled(cancel_callback):
        return (
            AgentResult(success=False, error="cancelled", termination_reason="cancelled"),
            None,
            [],
        )

    catalog = vuln_catalog if vuln_catalog is not None else resolve_task_vuln_catalog()
    attrs = task_attrs or {}

    if not catalog:
        from core.agent_contract import contract_error
        from orchestration.support.artifacts import upsert_agent_artifact
        await upsert_agent_artifact(
            task_id=task_id,
            phase="audit",
            agent="audit",
            artifact_type="audit_plan",
            artifact_key="global",
            status="blocked",
            errors=[contract_error(
                "vuln_catalog_empty",
                "vuln_catalog is empty; cannot run endpoint audit",
                retry_suggestion="check vuln_catalog configuration or user vuln_types filter",
                source="audit_stage",
            )],
            next_action="manual_review",
            consumable_by=[],
        )
        return (
            AgentResult(
                success=False,
                error="audit blocked: vuln_catalog is empty",
                termination_reason="blocked:vuln_catalog",
            ),
            None,
            [],
        )

    plan = build_task_scope_plan(catalog)
    log.info(
        "任务级审计范围: selected_types=%s (逐接口规划在 EndpointAuditor)",
        plan.get("selected_types"),
    )
    await _persist_audit_plan(task_id, plan, status="success")
    from orchestration.support.artifacts import upsert_agent_artifact as _upsert
    await _upsert(
        task_id=task_id,
        phase="audit",
        agent="audit",
        artifact_type="audit_plan",
        artifact_key="global",
        status="success",
        result_json={"audit_plan": plan},
        consumable_by=[],
    )

    loaded_endpoints = await _load_endpoints(task_id, endpoints)
    endpoint_ids = [
        ep["id"] for ep in loaded_endpoints if ep.get("id") is not None
    ]
    all_findings, worker_stats = await _run_per_endpoint(
        llm=llm,
        task_id=task_id,
        endpoints=loaded_endpoints,
        vuln_catalog=catalog,
        task_attrs=attrs,
        source_provider=source_provider,
        tool_executor=tool_executor,
        tools=tools,
        repo_path=repo_path,
        config=config,
        cancel_callback=cancel_callback,
        limits=limits,
    )
    db_stats = await _load_endpoint_audit_stats(task_id, endpoint_ids)
    if db_stats.success + db_stats.failed + db_stats.pending + db_stats.running > 0:
        endpoint_stats = db_stats
    else:
        endpoint_stats = worker_stats
    result = _audit_agent_result(endpoint_stats, len(all_findings))
    if endpoint_stats.failed:
        log.warning(
            "逐接口审计存在失败: success=%s failed=%s pending=%s total=%s",
            endpoint_stats.success,
            endpoint_stats.failed,
            endpoint_stats.pending + endpoint_stats.running,
            endpoint_stats.total,
        )
    return result, plan, all_findings


def _audit_params_from_orch(orch: Any, *, endpoints: list[dict], task_attrs: dict) -> dict:
    return {
        "llm": orch.llm,
        "task_id": orch.task_id,
        "endpoints": endpoints,
        "vuln_catalog": _vuln_catalog(task_attrs.get("vuln_types")),
        "task_attrs": task_attrs,
        "source_provider": getattr(orch, "source_provider", None),
        "tool_executor": orch.tool_executor,
        "tools": orch._tools,
        "repo_path": _repo_path(orch),
        "config": orch.config,
        "cancel_callback": orch.cancel_callback,
        "limits": orch._task_limits("endpoint_auditor"),
    }


async def dispatch_audit_stage(
    orch: Any,
    endpoints: list[dict],
    intent: AuditIntent,
) -> list[tuple[int, Finding]]:
    """Run vulnerability audit and prepare the handoff for vuln reflection."""
    if orch.add_sub_agent_dispatch("audit"):
        log.warning("audit duplicate dispatch; using existing result")
        return orch._findings

    task_attrs = _task_attrs_from_intent(intent)
    runner = getattr(orch, "_audit_runner", None) or run_vulnerability_audit
    result, audit_plan, all_findings = await runner(**_audit_params_from_orch(
        orch, endpoints=endpoints, task_attrs=task_attrs,
    ))
    endpoint_ids = [ep["id"] for ep in endpoints if ep.get("id") is not None]
    endpoint_stats = await _load_endpoint_audit_stats(orch.task_id, endpoint_ids)

    orch._sub_agents["audit"] = {
        "audit_plan": audit_plan,
        "all_findings": all_findings,
        "result": result,
        "endpoint_stats": endpoint_stats,
    }
    if not result.success:
        audit_error = result.error or result.final_answer or "audit failed"
        if result.termination_reason:
            audit_error = f"{result.termination_reason}: {audit_error}"
        orch._result.add_error("audit", audit_error)

    orch._findings = all_findings
    orch._audit_plan = audit_plan
    evidence_refs: list[dict] = []
    for endpoint_id, finding in orch._findings:
        for ev in (finding.evidence or [])[:3]:
            if isinstance(ev, dict):
                evidence_refs.append({
                    "source": "audit",
                    "file_path": str(ev.get("file_path", "")),
                    "line": ev.get("line"),
                    "endpoint_id": endpoint_id,
                    "vulnerability_id": finding.vuln_type,
                    "claim_supported": ev.get("taint_flow", ""),
                })
    key_findings = [
        {
            "vuln_type": finding.vuln_type,
            "vuln_name": finding.vuln_name or finding.vuln_type,
            "severity": finding.severity,
            "status": finding.status,
            "business_description": finding.business_description[:200] if finding.business_description else "",
            "description": finding.description[:200] if finding.description else "",
            "exploit_conditions": finding.exploit_conditions[:200] if finding.exploit_conditions else "",
            "poc": finding.poc[:200] if finding.poc else "",
            "fix_suggestion": finding.fix_suggestion[:200] if finding.fix_suggestion else "",
            "endpoint_id": endpoint_id,
        }
        for endpoint_id, finding in orch._findings
    ]
    audit_status = _handoff_status_for_audit(result)
    orch._handoffs["audit"] = TaskHandoff(
        from_phase="audit",
        to_phase="reflection_vuln",
        summary=result.final_answer or (
            f"Audit found {len(orch._findings)} findings"
            if audit_status == "success"
            else f"Audit {audit_status}: {result.error or result.termination_reason}"
        ),
        status=audit_status,
        work_completed=[
            f"Endpoints total={endpoint_stats.total} "
            f"success={endpoint_stats.success} failed={endpoint_stats.failed} "
            f"pending={endpoint_stats.pending + endpoint_stats.running}",
            f"Found {len(orch._findings)} findings",
        ],
        key_findings=key_findings,
        artifact_refs=[
            {
                "artifact_type": "audit_plan",
                "artifact_key": "global",
                "description": "task-scope catalog snapshot in tasks.audit_plan (orch._audit_plan for reflection_vuln)",
            },
            {
                "artifact_type": "vulnerabilities",
                "artifact_key": "default",
                "description": f"{len(orch._findings)} findings persisted",
            },
        ],
        evidence_refs=evidence_refs[:30],
        known_gaps=_audit_known_gaps(result, endpoint_stats, orch._audit_plan),
        next_action=(
            "continue"
            if audit_status in ("success", "partial")
            else "manual_review"
        ),
        context_data={
            "audit_plan_status": "present" if orch._audit_plan else "missing",
            "selected_type_count": len((orch._audit_plan or {}).get("selected_types", [])),
            "endpoint_count": len(endpoints),
            "endpoint_audit_success": endpoint_stats.success,
            "endpoint_audit_failed": endpoint_stats.failed,
            "endpoint_audit_pending": endpoint_stats.pending + endpoint_stats.running,
            "failed_endpoint_ids": endpoint_stats.failed_endpoint_ids[:50],
        },
    )
    orch._progress("audit_done", {"findings": len(orch._findings)})
    return orch._findings


async def reproof_endpoints_stage(
    orch: Any,
    endpoint_ids: list[int],
    reason: str,
    dispute_round: int,
) -> list[ReflectionResult]:
    """Re-run endpoint audit for disputed endpoints and reflect the new findings."""
    try:
        id_set = set(endpoint_ids)
        subset = [ep for ep in orch._endpoints if ep.get("id") in id_set]
        if not subset:
            return []

        runner = getattr(orch, "_audit_runner", None) or run_vulnerability_audit
        result, _, new_findings = await runner(**_audit_params_from_orch(
            orch,
            endpoints=subset,
            task_attrs=_task_attrs_from_intent(orch._intent),
        ))
        if not result.success:
            orch._result.add_error("reproof_audit", result.error or "reproof audit failed")

        is_public = bool(getattr(orch._intent, "is_public", True)) if orch._intent else True
        targets = orch._build_vuln_reflection_targets(
            new_findings,
            subset,
            is_public=is_public,
        )
        if not targets:
            return []

        reflection = orch._make_reflection_agent()
        return await reflection.reflect_batch(
            targets,
            audit_plan=orch._audit_plan,
            handoff=orch._handoffs.get("audit"),
        )
    except BudgetExceededError:
        raise
    except Exception as exc:  # noqa: BLE001
        log.exception("reproof_endpoints failed(round=%s, reason=%s): %s", dispute_round, reason, exc)
        orch._result.add_error("reproof_audit", f"{type(exc).__name__}: {exc}")
        return []
