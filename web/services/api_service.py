"""General web API service functions outside task CRUD/SSE."""

from __future__ import annotations

import json
import logging
import os
import time
from typing import Any

from sqlalchemy import text

from core.config import get_config
from db.session import session_scope
from web.services.task_service import (
    _row_to_dict,
    _session_scope as _task_session_scope,
    get_task,
    get_task_endpoints,
    get_task_findings,
    get_task_report,
)

log = logging.getLogger("audit.web")


def _session_scope():
    return _task_session_scope()


async def reload_skills():

    from core.skill_loader import reload_registry

    reg = reload_registry()

    return {"count": reg.count if hasattr(reg, "count") else 0}





async def list_skills():

    from core.skill_loader import get_registry, is_skill_enabled

    reg = get_registry()

    if hasattr(reg, "skills"):

        return [{"name": s.name, "enabled": is_skill_enabled(s.name)} for s in reg.skills.values()]

    return []





async def get_skills_switch():

    """读取 skill 全局总开关 + 逐个 skill 开关状态。"""

    from core.skill_loader import get_registry, is_skills_enabled, is_skill_enabled

    reg = get_registry()

    return {

        "skills_enabled": is_skills_enabled(),

        "skills": [

            {"name": s.name, "enabled": is_skill_enabled(s.name)}

            for s in reg.skills.values()

        ] if hasattr(reg, "skills") else [],

    }





async def set_skills_switch(enabled: bool):

    """设置全局总开关。"""

    from core.skill_loader import set_skills_enabled, is_skills_enabled

    set_skills_enabled(enabled)

    return {"skills_enabled": is_skills_enabled()}





async def set_skill_switch(skill_name: str, enabled: bool):

    """设置单个 skill 开关。"""

    from core.skill_loader import set_skill_enabled, is_skill_enabled

    set_skill_enabled(skill_name, enabled)

    return {"name": skill_name, "enabled": is_skill_enabled(skill_name)}





async def reload_catalog():

    from db.catalog import reload_catalog as _reload

    cat = _reload()

    return {"count": cat.count, "errors": cat.errors}





async def list_templates():

    async with _session_scope() as session:

        rows = (await session.execute(text(

            "SELECT id, template_key, name, format, is_default, enabled "

            "FROM report_templates ORDER BY is_default DESC, id"

        ))).all()

        return [_row_to_dict(r) for r in rows]





async def get_config_snapshot():

    cfg = get_config()

    return {

        "env": cfg.env.value,

        "max_concurrent_tasks": cfg.max_concurrent_tasks,

        "global_llm_concurrency": cfg.global_llm_concurrency,

        "global_mcp_concurrency": cfg.global_mcp_concurrency,

        "max_endpoint_concurrency_per_task": cfg.max_endpoint_concurrency_per_task,

        "enable_reflection": cfg.enable_reflection,

        "database_url": cfg.database_url,

        "log_level": cfg.log_level,

    }





async def get_healthz() -> dict:

    """深度健康检查:进程存活 + DB 可达 + 运行态任务快照。供 7x24 存活探针使用。"""

    import time as _time



    out: dict[str, Any] = {"status": "ok", "checks": {}, "ts": _time.time()}

    # DB 连通性 + 任务态计数

    try:

        async with _session_scope() as session:

            await session.execute(text("SELECT 1"))

            rows = (await session.execute(text(

                "SELECT status, COUNT(*) AS cnt FROM tasks GROUP BY status"

            ))).all()

        counts = {r.status: r.cnt for r in rows}

        out["checks"]["db"] = "ok"

        out["tasks"] = counts

        # 有 stuck 任务时降级为 degraded(仍存活,但需关注)

        if counts.get("stuck"):

            out["status"] = "degraded"

    except Exception as exc:  # noqa: BLE001

        out["status"] = "error"

        out["checks"]["db"] = f"error: {type(exc).__name__}: {exc}"

    return out





_PROCESS_START = time.time()





async def get_metrics() -> dict:

    """全局运行指标:进程 / 任务吞吐 / LLM 用量 / 熔断器 / 漏洞分布。



    供监控轮询(Prometheus-friendly 的 JSON;可外接 exporter)。best-effort,

    单项失败不影响其余。

    """

    import os as _os



    out: dict[str, Any] = {

        "ts": time.time(),

        "process": {"pid": _os.getpid(), "uptime_seconds": int(time.time() - _PROCESS_START)},

    }



    # LLM 用量聚合(进程内)

    try:

        from core.llm_monitor import get_monitor

        snap = get_monitor().snapshot()

        calls = snap.get("total_calls", 0)

        errors = snap.get("total_errors", 0)

        out["llm"] = {

            "calls": calls,

            "errors": errors,

            "error_rate": round(errors / calls, 4) if calls else 0.0,

            "input_tokens": snap.get("total_input_tokens", 0),

            "output_tokens": snap.get("total_output_tokens", 0),

        }

    except Exception as exc:  # noqa: BLE001

        out["llm"] = {"error": f"{type(exc).__name__}: {exc}"}



    # 熔断器状态(closed/open/half_open)

    try:

        from core.circuit_breaker import get_circuit_registry

        states = get_circuit_registry().all_states()

        out["circuit_breakers"] = states

        out["circuit_open_count"] = sum(1 for s in states.values() if s == "open")

    except Exception as exc:  # noqa: BLE001

        out["circuit_breakers"] = {"error": f"{type(exc).__name__}: {exc}"}



    # 任务态计数 + 重试积压 + 漏洞分布(单次 DB 往返)

    try:

        async with _session_scope() as session:

            trows = (await session.execute(text(

                "SELECT status, COUNT(*) AS cnt FROM tasks GROUP BY status"

            ))).all()

            task_counts = {r.status: r.cnt for r in trows}

            retry_backlog = (await session.execute(text(

                "SELECT COUNT(*) FROM tasks WHERE status = 'pending' AND next_retry_at IS NOT NULL"

            ))).scalar() or 0

            srows = (await session.execute(text(

                "SELECT COALESCE(final_severity, severity) AS severity, COUNT(*) AS cnt FROM vulnerabilities GROUP BY COALESCE(final_severity, severity)"

            ))).all()

            sev_counts = {r.severity: r.cnt for r in srows}

        out["tasks"] = {

            "by_status": task_counts,

            "total": sum(task_counts.values()),

            "running": sum(task_counts.get(s, 0) for s in

                           ("preparing", "recon_running", "audit_running", "report_running")),

            "stuck": task_counts.get("stuck", 0),

            "failed": task_counts.get("failed", 0),

            "retry_backlog": retry_backlog,

        }

        out["findings"] = {"by_severity": sev_counts, "total": sum(sev_counts.values())}

    except Exception as exc:  # noqa: BLE001

        out["tasks"] = {"error": f"{type(exc).__name__}: {exc}"}



    return out







async def list_skills_detail():

    from core.skill_loader import get_registry, is_skill_enabled

    reg = get_registry()

    result = []

    for s in reg.skills.values():

        result.append({

            "name": s.name,

            "description": s.description,

            "enabled": is_skill_enabled(s.name),

            "vuln_types": s.vuln_types,

            "languages": s.languages,

            "frameworks": s.frameworks,

            "priority": s.priority,

            "authority": s.authority,

            "category": s.category,

            "tags": s.tags,

            "body_size": s.body_size,

            "knowledge_files": s.knowledge_files,

            "is_builtin": s.is_builtin,

        })

    return result





async def get_skill_detail(skill_name: str):

    from core.skill_loader import get_registry, find_skill_path, is_skill_enabled

    reg = get_registry()

    entry = reg.skills.get(skill_name)

    if entry is None:

        return None

    body = entry.body

    return {

        "name": entry.name,

        "description": entry.description,

        "enabled": is_skill_enabled(entry.name),

        "vuln_types": entry.vuln_types,

        "languages": entry.languages,

        "frameworks": entry.frameworks,

        "priority": entry.priority,

        "authority": entry.authority,

        "category": entry.category,

        "tags": entry.tags,

        "body": body,

        "body_size": entry.body_size,

        "knowledge_files": entry.knowledge_files,

        "is_builtin": entry.is_builtin,

        "errors": reg.errors,

    }





async def list_llm_configs():

    from core.llm_config import get_llm_config_manager

    mgr = get_llm_config_manager()

    store = mgr.load()

    models = []

    for key, m in store.list_models():

        models.append({

            "key": key,

            "name": m.name or key,

            "provider": m.provider,

            "base_url": m.base_url,

            "model": m.model,

            "api_key_masked": m.masked_key(),

            "enabled": m.enabled,

            "thinking_mode": m.thinking_mode,

            "is_placeholder": m.is_placeholder,

            "is_valid": m.is_valid,

            "is_active": key == store.active_key,

        })

    return {"models": models, "active_key": store.active_key, "version": store.version}





async def save_llm_config(body: dict):

    from core.llm_config import get_llm_config_manager, LLMConfig, LLMConfigStore

    mgr = get_llm_config_manager()

    store = mgr.load()

    key = body.get("key") or ""

    if not key:

        raise ValueError("model key required")

    api_key = body.get("api_key", "")

    # empty api_key means keep existing

    if not api_key and key in store.models:

        api_key = store.models[key].api_key

    cfg = LLMConfig(

        provider=body.get("provider", "openai"),

        base_url=body.get("base_url", ""),

        api_key=api_key,

        model=body.get("model", ""),

        name=body.get("name", "") or key,

        enabled=body.get("enabled", True),

        thinking_mode=body.get("thinking_mode", False),

    )

    store.models[key] = cfg

    mgr.save(store)

    return {"key": key, "active_key": store.active_key}





async def delete_llm_config(key: str):

    from core.llm_config import get_llm_config_manager

    mgr = get_llm_config_manager()

    store = mgr.load()

    if key not in store.models:

        return False

    del store.models[key]

    if store.active_key == key:

        valid = store.list_valid()

        store.active_key = valid[0][0] if valid else ""

    mgr.save(store)

    return True





async def set_active_llm(key: str):

    from core.llm_config import get_llm_config_manager

    mgr = get_llm_config_manager()

    store = mgr.load()

    if key not in store.models:

        return False

    store.active_key = key

    mgr.save(store)

    return True





async def list_vuln_catalog():

    from db.catalog import get_catalog

    cat = get_catalog()

    entries = []

    for eid, e in cat.entries.items():

        entries.append({

            "id": e.id,

            "name": e.name,

            "description": e.description,

            "category": e.category,

            "check_hints": e.check_hints,

            "maturity": e.maturity,

        })

    return {"entries": entries, "count": cat.count, "errors": cat.errors}





async def get_template_detail(template_id: int):

    async with _session_scope() as session:

        row = (await session.execute(text(

            "SELECT id, template_key, name, format, engine, body, "

            "variables_schema, is_default, enabled "

            "FROM report_templates WHERE id = :id"

        ), {"id": template_id})).first()

        return _row_to_dict(row) if row else None





async def get_llm_monitor_snapshot():

    from core.llm_monitor import get_monitor

    mon = get_monitor()

    return mon.snapshot()





async def get_task_metrics(task_id: str):

    from core.llm_monitor import get_monitor

    usage = get_monitor().task_usage(task_id)

    async with _session_scope() as session:

        runs = (await session.execute(text(

            "SELECT agent_role, rounds, token_usage, status, error_msg, "

            "started_at, finished_at FROM agent_runs "

            "WHERE task_id = :id ORDER BY started_at"

        ), {"id": task_id})).all()

        run_list = [_row_to_dict(r) for r in runs]

    return {

        "llm_usage": {"calls": usage.calls, "input_tokens": usage.input_tokens,

                       "output_tokens": usage.output_tokens, "seconds": usage.seconds},

        "agent_runs": run_list,

    }





async def get_task_security_profile(task_id: str) -> dict | None:

    async with _session_scope() as session:

        row = (await session.execute(text(

            "SELECT id, task_id, auth_framework, auth_mechanism, tech_stack, "

            "has_global_input_filter, has_global_output_filter, "

            "input_filter_conclusion, output_filter_conclusion, summary, "

            "reflection_status, reflection_feedback, "

            "filter_review_status, filter_effective, filter_scope, "

            "filter_review_reason, filter_review_evidence, filter_review_evidence_grade, "

            "updated_at "

            "FROM security_profile WHERE task_id = :id"

        ), {"id": task_id})).first()

        return _row_to_dict(row) if row else None





async def get_task_review_log(task_id: str, limit: int = 200) -> list[dict]:

    async with _session_scope() as session:

        rows = (await session.execute(text(

            "SELECT id, stage, target_type, target_id, endpoint_id, "

            "field_changed, original_value, revised_value, verdict, reason, "

            "evidence_ref, evidence_grade, created_at "

            "FROM review_log WHERE task_id = :id ORDER BY created_at DESC LIMIT :limit"

        ), {"id": task_id, "limit": limit})).all()

        return [_row_to_dict(r) for r in rows]





async def get_task_blackboard(task_id: str) -> list[dict]:

    async with _session_scope() as session:

        rows = (await session.execute(text(

            "SELECT id, kind, name, written_by, conclusion, "

            "scope_endpoint_ids, scope_param_names, scope_vuln_types, "

            "evidence_grade, evidence_ref, created_at "

            "FROM blackboard_facts WHERE task_id = :id ORDER BY created_at"

        ), {"id": task_id})).all()

        return [_row_to_dict(r) for r in rows]





async def get_task_overview(task_id: str) -> dict:

    async with _session_scope() as session:

        row = (await session.execute(text(

            "SELECT task_id, project_type_desc, main_modules, tech_frameworks, "

            "business_domain, summary, created_at FROM project_overview WHERE task_id = :id"

        ), {"id": task_id})).first()

        overview = _row_to_dict(row) if row else {}

        irows = (await session.execute(text(

            "SELECT function_tag, module_tag, endpoint_ids, description "

            "FROM interface_summary WHERE task_id = :id ORDER BY function_tag"

        ), {"id": task_id})).all()

        return {"overview": overview, "interfaces": [_row_to_dict(r) for r in irows]}





async def get_task_disputes(task_id: str) -> list[dict]:

    async with _session_scope() as session:

        rows = (await session.execute(text(

            "SELECT dispute_id, target_type, target_id, endpoint_id, conflict_type, "

            "required_action, retry_count, status, final_resolution, created_at, updated_at "

            "FROM dispute_case WHERE task_id = :id ORDER BY created_at"

        ), {"id": task_id})).all()

        return [_row_to_dict(r) for r in rows]





async def get_task_endpoint_tasks(task_id: str) -> list[dict]:

    async with _session_scope() as session:

        rows = (await session.execute(text(

            "SELECT id, endpoint_id, status, attempts, error, started_at, finished_at "

            "FROM endpoint_audit_task WHERE task_id = :id ORDER BY endpoint_id"

        ), {"id": task_id})).all()

        return [_row_to_dict(r) for r in rows]





async def get_task_report_findings(task_id: str) -> list[dict]:

    async with _session_scope() as session:

        rows = (await session.execute(text(

            "SELECT vulnerability_id, endpoint_id, vuln_type, business_risk_score, "

            "business_risk_level, repair_priority, push_fix_ready, push_fix_reason, "

            "business_impact_summary, affected_business_scope, recommended_fix, "

            "evidence_refs, review_log_refs, created_at "

            "FROM report_finding WHERE task_id = :id "

            "ORDER BY business_risk_score DESC"

        ), {"id": task_id})).all()

        return [_row_to_dict(r) for r in rows]





_AGENT_PIPELINE = [
    {'node': 'intent', 'label': '意图解析', 'agents': ['main']},
    {'node': 'prepare', 'label': '仓库准备', 'agents': ['main']},
    {'node': 'gitnexus_index', 'label': '索引构建', 'agents': ['main']},
    {'node': 'asset_mapping', 'label': '资产测绘', 'agents': ['asset_mapping']},
    {'node': 'arch_audit', 'label': '架构审计', 'agents': ['arch_audit']},
    {'node': 'reflection_auth', 'label': '鉴权反思', 'agents': ['reflection']},
    {'node': 'audit', 'label': '漏洞审计', 'agents': ['audit', 'endpoint_auditor']},
    {'node': 'reflection_vuln', 'label': '漏洞反思', 'agents': ['reflection']},
    {'node': 'summary', 'label': '结果汇总', 'agents': ['summary']},
    {'node': 'report', 'label': '报告生成', 'agents': ['main']},
]


_PHASE_ORDER = ["preparing", "recon", "audit", "report"]





def _read_llm_jsonl_for_task(task_id: str, limit: int = 100) -> list[dict]:

    """从 llm_usage.jsonl 读取指定任务的 LLM 调用摘要。"""

    from core.llm_monitor import USAGE_LOG

    import json as _json

    if not USAGE_LOG.exists():

        return []

    rows: list[dict] = []

    try:

        with USAGE_LOG.open("r", encoding="utf-8") as fh:

            for line in fh:

                line = line.strip()

                if not line:

                    continue

                try:

                    rec = _json.loads(line)

                except Exception:

                    continue

                if rec.get("task_id") != task_id:

                    continue

                rows.append(rec)

    except OSError:

        return []

    return rows[-limit:]





def _pipeline_status(task: dict, events: list[dict]) -> list[dict]:

    """根据任务状态与事件推断各流水线节点进度。"""

    status = task.get("status", "")

    current = task.get("current_phase") or ""

    last_ok = task.get("last_successful_phase") or ""

    completed_phases: set[str] = set()

    for evt in events:

        if evt.get("event_type") == "phase_complete":

            ph = evt.get("phase")

            if ph:

                completed_phases.add(ph)

        md = evt.get("metadata") or {}

        if isinstance(md, dict):

            for key in ("phase", "last_phase"):

                if md.get(key):

                    completed_phases.add(str(md[key]))



    phase_idx = _PHASE_ORDER.index(current) if current in _PHASE_ORDER else -1

    last_idx = _PHASE_ORDER.index(last_ok) if last_ok in _PHASE_ORDER else -1

    node_phase_map = {
        'intent': 'preparing', 'prepare': 'preparing', 'gitnexus_index': 'preparing',
        'asset_mapping': 'recon', 'arch_audit': 'recon', 'reflection_auth': 'recon',
        'audit': 'audit', 'reflection_vuln': 'audit', 'summary': 'audit',
        'report': 'report',
    }

    out = []

    for step in _AGENT_PIPELINE:

        ph = node_phase_map.get(step["node"], "")

        ph_idx = _PHASE_ORDER.index(ph) if ph in _PHASE_ORDER else -1

        if status in ("completed", "done", "success"):

            st = "done"

        elif status == "cancelled":

            st = "done" if ph_idx <= last_idx else "skipped"

        elif status == "failed" and ph_idx > last_idx:

            st = "failed" if ph_idx == phase_idx else ("done" if ph_idx < phase_idx else "pending")

        elif ph_idx < phase_idx or ph in completed_phases:

            st = "done"

        elif ph_idx == phase_idx and status.endswith("_running"):

            st = "running"

        elif ph_idx == phase_idx:

            st = "running"

        else:

            st = "pending"

        out.append({**step, "phase": ph, "status": st})

    return out





async def get_task_agent_flow(task_id: str, limit: int = 500) -> dict | None:

    """聚合 Agent 流转：流水线阶段、事件时间线、LLM 输入、DB 入库统计。"""

    task = await get_task(task_id)

    if task is None:

        return None



    async with _session_scope() as session:

        runs = (await session.execute(text(

            "SELECT id, agent_role, parent_run_id, rounds, token_usage, status, "

            "error_msg, started_at, finished_at "

            "FROM agent_runs WHERE task_id = :id ORDER BY started_at"

        ), {"id": task_id})).all()

        events = (await session.execute(text(

            "SELECT id, sequence, event_type, agent_name, phase, message, metadata, "

            "tool_name, tool_input, tool_output, tool_duration_ms, "

            "finding_id, target_type, target_id, tokens_used, created_at "

            "FROM agent_events WHERE task_id = :id ORDER BY sequence LIMIT :limit"

        ), {"id": task_id, "limit": limit})).all()

        llm_rows = (await session.execute(text(

            "SELECT id, agent_role, model, caller, input_tokens, output_tokens, "

            "elapsed_ms, is_error, error, created_at "

            "FROM llm_calls WHERE task_id = :id ORDER BY created_at LIMIT 200"

        ), {"id": task_id})).all()

        counts = {}

        for tbl, key in (

            ("endpoints", "endpoints"),

            ("vulnerabilities", "findings"),

            ("review_log", "review_log"),

            ("blackboard_facts", "blackboard_facts"),

            ("agent_events", "agent_events"),

        ):

            row = (await session.execute(text(

                f"SELECT COUNT(*) AS cnt FROM {tbl} WHERE task_id = :id"

            ), {"id": task_id})).first()

            counts[key] = int(row.cnt) if row else 0



    event_list = [_row_to_dict(r) for r in events]

    llm_logs = _read_llm_jsonl_for_task(task_id, limit=100)



    return {

        "task_id": task_id,

        "status": task.get("status"),

        "current_phase": task.get("current_phase"),

        "last_successful_phase": task.get("last_successful_phase"),

        "pipeline": _pipeline_status(task, event_list),

        "agent_runs": [_row_to_dict(r) for r in runs],

        "timeline": event_list,

        "llm_calls": [_row_to_dict(r) for r in llm_rows],

        "llm_logs": llm_logs,

        "db_records": counts,

    }





async def get_dashboard():

    """Aggregate stats for dashboard view."""

    async with _session_scope() as session:

        # Task counts by status

        task_rows = (await session.execute(text(

            "SELECT status, COUNT(*) as cnt FROM tasks GROUP BY status"

        ))).all()

        task_counts = {r.status: r.cnt for r in task_rows}

        total_tasks = sum(task_counts.values())



        # Findings by severity across all tasks

        sev_rows = (await session.execute(text(

            "SELECT COALESCE(final_severity, severity) as severity, COUNT(*) as cnt "
            "FROM vulnerabilities GROUP BY COALESCE(final_severity, severity)"

        ))).all()

        sev_counts = {r.severity: r.cnt for r in sev_rows}

        total_findings = sum(sev_counts.values())



        # Findings by status

        fstat_rows = (await session.execute(text(

            "SELECT status, COUNT(*) as cnt FROM vulnerabilities GROUP BY status"

        ))).all()

        finding_status = {r.status: r.cnt for r in fstat_rows}



        # Recent tasks with finding counts

        recent = (await session.execute(text(

            "SELECT t.id, t.repo_path, t.status, t.current_phase, t.created_at, "

            "COUNT(v.id) as finding_count "

            "FROM tasks t LEFT JOIN vulnerabilities v ON v.task_id = t.id "

            "GROUP BY t.id ORDER BY t.created_at DESC LIMIT 10"

        ))).all()

        recent_list = [_row_to_dict(r) for r in recent]



        # Total endpoints

        ep_row = (await session.execute(text(

            "SELECT COUNT(*) as cnt FROM endpoints"

        ))).first()

        total_endpoints = ep_row.cnt if ep_row else 0



    return {

        "tasks": {"total": total_tasks, "by_status": task_counts},

        "findings": {"total": total_findings, "by_severity": sev_counts, "by_status": finding_status},

        "endpoints": total_endpoints,

        "recent_tasks": recent_list,

    }





async def update_finding_status(task_id: str, finding_id: str, status: str):

    """Update a vulnerability's status (open/confirmed/false_positive/fixed)."""

    valid = {"open", "confirmed", "false_positive", "fixed"}

    if status not in valid:

        raise ValueError("invalid status")

    async with _session_scope() as session:

        result = await session.execute(text(

            "UPDATE vulnerabilities SET status = :status, updated_at = NOW() "

            "WHERE id = :id AND task_id = :task_id RETURNING id, status"

        ), {"id": finding_id, "task_id": task_id, "status": status})

        row = result.first()

        return _row_to_dict(row) if row else None





async def get_llm_calls(task_id: str, limit: int = 100, offset: int = 0):

    """Get detailed LLM call records for a task."""

    async with _session_scope() as session:

        rows = (await session.execute(text(

            "SELECT id, agent_role, model, caller, input_tokens, output_tokens, "

            "elapsed_ms, is_error, error, created_at "

            "FROM llm_calls WHERE task_id = :id "

            "ORDER BY created_at DESC LIMIT :limit OFFSET :offset"

        ), {"id": task_id, "limit": limit, "offset": offset})).all()

        return [_row_to_dict(r) for r in rows]





async def create_template(body: dict):

    async with _session_scope() as session:

        result = await session.execute(text("""

            INSERT INTO report_templates (template_key, name, format, engine, body, is_default, enabled)

            VALUES (:template_key, :name, :format, :engine, :body, false, true)

            RETURNING id, template_key, name, format, engine, is_default, enabled

        """), {

            "template_key": body.get("template_key", ""),

            "name": body.get("name", ""),

            "format": body.get("format", "markdown"),

            "engine": body.get("engine", "jinja2"),

            "body": body.get("body", ""),

        })

        row = result.first()

        return _row_to_dict(row) if row else None





async def update_template(template_id: int, body: dict):

    async with _session_scope() as session:

        result = await session.execute(text("""

            UPDATE report_templates SET

                name = COALESCE(:name, name),

                body = COALESCE(:body, body),

                enabled = COALESCE(:enabled, enabled)

            WHERE id = :id

            RETURNING id, template_key, name, format, engine, is_default, enabled

        """), {

            "id": template_id,

            "name": body.get("name"),

            "body": body.get("body"),

            "enabled": body.get("enabled"),

        })

        row = result.first()

        return _row_to_dict(row) if row else None





async def delete_template(template_id: int):

    async with _session_scope() as session:

        result = await session.execute(text(

            "DELETE FROM report_templates WHERE id = :id AND is_default = false"

        ), {"id": template_id})

        return result.rowcount > 0





