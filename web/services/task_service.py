"""Task and task-result service functions for the web API."""

from __future__ import annotations

import json
import sys
import time
import uuid

from sqlalchemy import text

from core.event_manager import ensure_event_manager
from core.intent import normalize_vuln_types
from db.session import session_scope


def _row_to_dict(row) -> dict:
    mapping = row._mapping
    return {k: mapping[k] for k in mapping.keys()}


def _coerce_auth_status(value) -> str:
    s = str(value or "").strip().lower()
    return s if s in ("auth", "unauth") else "unauth"


def _auth_description_from_evidence(value) -> str:
    if not value:
        return ""
    evidence = value
    if isinstance(value, str):
        try:
            evidence = json.loads(value)
        except (json.JSONDecodeError, ValueError, TypeError):
            return ""
    if not isinstance(evidence, dict):
        return ""
    parts: list[str] = []
    # 仲裁修正标注(P7)
    if str(evidence.get("decision_source") or "") == "arbitration":
        parts.append("[经复审修正]")
    # 平铺证据(规则引擎新结构): 优先 auth_description,其次 matched_by
    desc = str(
        evidence.get("auth_description")
        or evidence.get("description")
        or evidence.get("matched_by")
        or evidence.get("summary")
        or ""
    ).strip()
    trace = evidence.get("trace")
    if not desc and not isinstance(trace, dict):
        # 兼容存量嵌套结构 rule_engine
        rule_engine = evidence.get("rule_engine")
        if isinstance(rule_engine, dict):
            desc = str(rule_engine.get("matched_by") or "").strip()
            inner = rule_engine.get("evidence")
            if isinstance(inner, dict):
                trace = inner
    if desc:
        parts.append(desc)
    # 调用链首跳 file:line(溯源展示)
    if isinstance(trace, dict):
        chain = trace.get("call_chain") or []
        hop = chain[0] if isinstance(chain, list) and chain and isinstance(chain[0], dict) else None
        if hop is None and (trace.get("handler_file") or trace.get("callsite_line")):
            hop = {
                "file": trace.get("handler_file") or "",
                "line": trace.get("callsite_line") or trace.get("handler_line"),
            }
        if isinstance(hop, dict) and hop.get("file"):
            loc = str(hop.get("file"))
            if hop.get("line"):
                loc += f":{hop['line']}"
            parts.append(f"调用链首跳 {loc}")
    return " | ".join(parts)


def _session_scope():
    app = sys.modules.get("web.app")
    scope = getattr(app, "session_scope", session_scope)
    return scope()


async def create_task(body: dict) -> dict:

    task_id = body.get("id") or f"task_{int(time.time())}_{uuid.uuid4().hex[:8]}"

    gateway_auth = body.get("gateway_auth", "unauthenticated")

    if gateway_auth not in ("authenticated", "unauthenticated"):

        gateway_auth = "unauthenticated"

    vuln_types = normalize_vuln_types(body.get("vuln_types"))

    async with _session_scope() as session:

        await session.execute(text("""

            INSERT INTO tasks (

                id, repo_path, repo_type, audit_mode, project_type, is_public,

                target_interfaces, vuln_types, gateway_auth,

                max_iterations, timeout_seconds, hard_deadline_seconds,

                max_endpoints, max_llm_calls, max_tool_calls,

                max_tool_calls_per_endpoint, max_cost_cents,

                status, current_phase

            ) VALUES (

                :id, :repo_path, :repo_type, :audit_mode, :project_type, :is_public,

                CAST(:target_interfaces AS JSONB), CAST(:vuln_types AS JSONB), :gateway_auth,

                :max_iterations, :timeout_seconds, :hard_deadline_seconds,

                :max_endpoints, :max_llm_calls, :max_tool_calls,

                :max_tool_calls_per_endpoint, :max_cost_cents,

                'pending', NULL

            )

        """), {

            "id": task_id,

            "repo_path": body.get("repo_path", ""),

            "repo_type": body.get("repo_type", "local"),

            "audit_mode": body.get("audit_mode", "full_project"),

            "project_type": body.get("project_type", "toc"),

            "is_public": body.get("is_public", True),

            "has_auth": False,

            "target_interfaces": json.dumps(body.get("target_interfaces", [])),

            "vuln_types": json.dumps(vuln_types),

            "gateway_auth": gateway_auth,

            "max_iterations": body.get("max_iterations", 2000),

            "timeout_seconds": body.get("timeout_seconds", 7200),

            "hard_deadline_seconds": body.get("hard_deadline_seconds", 28800),

            "max_endpoints": body.get("max_endpoints", 5000),

            "max_llm_calls": body.get("max_llm_calls", 100000),

            "max_tool_calls": body.get("max_tool_calls", 500000),

            "max_tool_calls_per_endpoint": body.get("max_tool_calls_per_endpoint", 2000),

            "max_cost_cents": body.get("max_cost_cents", 500000),

        })

    return {"id": task_id, "status": "pending"}





async def get_task(task_id: str) -> dict | None:

    async with _session_scope() as session:

        row = (await session.execute(text(

            "SELECT id, repo_path, repo_type, audit_mode, project_type, is_public, has_auth, "

            "target_interfaces, vuln_types, gateway_auth, "

            "max_iterations, timeout_seconds, hard_deadline_seconds, "

            "max_endpoints, max_llm_calls, max_tool_calls, "

            "max_tool_calls_per_endpoint, max_cost_cents, "

            "retry_count, max_retries, next_retry_at, "

            "status, current_phase, failed_phase, last_successful_phase, "

            "lease_owner, lease_expires_at, worker_heartbeat_at, event_sequence, created_at "

            "FROM tasks WHERE id = :id"

        ), {"id": task_id})).first()

        return _row_to_dict(row) if row else None





async def list_tasks(limit: int = 50, offset: int = 0) -> list[dict]:

    async with _session_scope() as session:

        rows = (await session.execute(text(

            "SELECT id, repo_path, status, current_phase, created_at "

            "FROM tasks ORDER BY created_at DESC LIMIT :limit OFFSET :offset"

        ), {"limit": limit, "offset": offset})).all()

        return [_row_to_dict(r) for r in rows]





async def cancel_task(task_id: str) -> bool:

    async with _session_scope() as session:

        result = await session.execute(text(

            "UPDATE tasks SET status = 'cancelled' WHERE id = :id "

            "AND status IN ('pending','preparing','recon_running','audit_running',"

            "'report_running')"

        ), {"id": task_id})

        return result.rowcount > 0






async def delete_task(task_id: str) -> bool:

    """Delete a task and its related data. Only non-running tasks can be deleted."""

    async with _session_scope() as session:

        result = await session.execute(text(

            "DELETE FROM tasks WHERE id = :id "

            "AND status NOT IN ('recon_running','audit_running','report_running')"

        ), {"id": task_id})

        return result.rowcount > 0





async def get_task_findings(task_id: str) -> list[dict]:

    async with _session_scope() as session:

        rows = (await session.execute(text(

            "SELECT id, endpoint_id, vuln_type, severity, status, maturity, "

            "reflection_status, reflection_verdict, reflection_feedback, "

            "original_severity, final_severity, evidence_grade, "

            "sensitive_data_impact, business_impact, risk_adjustment_reason, "
            "tp_confidence, fp_confidence, false_positive_reason, confidence_breakdown, "

            "vuln_name, business_description, description, proof, "
            "exploit_conditions, poc, fix_suggestion, evidence, created_at, updated_at "

            "FROM vulnerabilities WHERE task_id = :id ORDER BY "
            "CASE COALESCE(final_severity, severity)::text "
            "WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 "
            "WHEN 'low' THEN 4 ELSE 5 END, created_at"

        ), {"id": task_id})).all()

        endpoints = [_row_to_dict(r) for r in rows]

        for ep in endpoints:

            ep["auth_status"] = _coerce_auth_status(ep.get("auth_status"))

        return endpoints





async def get_task_endpoints(task_id: str) -> list[dict]:

    async with _session_scope() as session:

        rows = (await session.execute(text(

            "SELECT id, http_method, path, controller, function_name, "

            "file_path, start_line, end_line, "

            "auth_status, auth_type, auth_methods, auth_evidence, "

            "auth_reflection_status, auth_effective, auth_bypass_risk, "

            "auth_review_status, auth_review_reason, description "

            "FROM endpoints WHERE task_id = :id ORDER BY path"

        ), {"id": task_id})).all()

        endpoints = [_row_to_dict(r) for r in rows]

        desc_rows = (await session.execute(text(

            "SELECT endpoint_id, business_description "

            "FROM vulnerabilities WHERE task_id = :id "

            "AND COALESCE(business_description, '') <> '' "

            "ORDER BY endpoint_id, length(business_description) DESC, updated_at DESC"

        ), {"id": task_id})).all()

        desc_candidates = []
        for row in desc_rows:
            item = _row_to_dict(row)
            endpoint_id = item.get("endpoint_id")
            desc = str(item.get("business_description") or "").strip()
            if endpoint_id is not None and desc:
                desc_candidates.append((endpoint_id, desc))

        business_desc_by_endpoint = {}
        for endpoint_id, desc in sorted(desc_candidates, key=lambda item: len(item[1]), reverse=True):
            if endpoint_id not in business_desc_by_endpoint:
                business_desc_by_endpoint[endpoint_id] = desc

        for ep in endpoints:
            ep["business_description"] = business_desc_by_endpoint.get(ep.get("id"), "")
            ep["auth_description"] = _auth_description_from_evidence(ep.get("auth_evidence"))

        return endpoints





async def get_task_report(task_id: str) -> dict | None:

    async with _session_scope() as session:

        row = (await session.execute(text(

            "SELECT id, template_id, format, content, generated_at "

            "FROM reports WHERE task_id = :id ORDER BY generated_at DESC LIMIT 1"

        ), {"id": task_id})).first()

        return _row_to_dict(row) if row else None





async def get_events_history(task_id, after_sequence=0, include_thinking=True, include_tool_calls=True, limit=500):

    async with _session_scope() as session:

        rows = (await session.execute(text(

            "SELECT id, task_id, sequence, event_type, agent_name, phase, "

            "message, metadata, tool_name, tool_input, tool_output, tool_duration_ms, "

            "finding_id, target_type, target_id, tokens_used, created_at "

            "FROM agent_events WHERE task_id = :id AND sequence > :after "

            "ORDER BY sequence LIMIT :limit"

        ), {"id": task_id, "after": after_sequence, "limit": limit})).all()

        result = []

        for r in rows:

            evt = _row_to_dict(r)

            etype = evt.get("event_type", "")

            if not include_thinking and etype.startswith("thinking_"):

                continue

            if not include_tool_calls and etype in ("tool_call", "tool_result", "tool_error"):

                continue

            result.append(evt)

        return result





async def stream_events(task_id, after_sequence=0, include_thinking=True, include_tool_calls=True):

    task = await get_task(task_id)

    if task is None:

        yield _sse_error("task_not_found", "task " + task_id + " not found")

        return

    mgr = ensure_event_manager(task_id)

    async for chunk in mgr.stream(after_sequence=after_sequence,

                                  include_thinking=include_thinking,

                                  include_tool_calls=include_tool_calls):

        yield chunk





def _sse_error(etype, message):

    payload = {"type": etype, "message": message, "sequence": None}

    data = json.dumps(payload, ensure_ascii=False)

    return "event: " + etype + "\ndata: " + data + "\n\n"





