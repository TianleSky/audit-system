"""Pure data conversion helpers used by the orchestrator."""

from __future__ import annotations

from typing import Any

from agents.endpoint_auditor import Finding
from agents.recon_common import EndpointData
from agents.severity_rubric import display_severity
from core.intent import AuditIntent


def endpoints_to_dicts(endpoints: list[EndpointData]) -> list[dict]:
    """Convert EndpointData objects to dictionaries with stable synthetic ids."""
    out: list[dict] = []
    for idx, ep in enumerate(endpoints, start=1):
        out.append({
            "id": idx,
            "http_method": ep.http_method,
            "path": ep.path,
            "controller": ep.controller,
            "function_name": ep.function_name,
            "file_path": ep.file_path,
            "start_line": ep.start_line,
            "end_line": ep.end_line,
            "auth_status": ep.auth_status,
            "auth_type": ep.auth_type,
            "auth_methods": ep.auth_methods,
            "auth_evidence": ep.auth_evidence,
            "inputs": ep.inputs,
            "outputs": ep.outputs,
            "description": ep.description,
            "security_annotations": ep.security_annotations,
        })
    return out


def security_profile_to_dict(sp: Any) -> dict | None:
    if sp is None:
        return None
    return {
        "auth_framework": sp.auth_framework,
        "auth_mechanism": sp.auth_mechanism,
        "tech_stack": sp.tech_stack,
        "has_global_input_filter": sp.has_global_input_filter,
        "has_global_output_filter": sp.has_global_output_filter,
        "input_filter_conclusion": sp.input_filter_conclusion,
        "output_filter_conclusion": sp.output_filter_conclusion,
        "auth_methods": sp.auth_methods,
        "summary": sp.summary,
    }


def filter_endpoints_for_interface_mode(
    endpoints: list[dict], intent: AuditIntent
) -> list[dict]:
    """Keep only requested interfaces when running in interface audit mode."""
    if intent.audit_mode != "interface" or not intent.target_interfaces:
        return endpoints
    targets = {t.strip() for t in intent.target_interfaces if t.strip()}
    matched: list[dict] = []
    for ep in endpoints:
        path = ep.get("path", "")
        if path in targets:
            matched.append(ep)
            continue
        for target in targets:
            prefix = target.rstrip("*")
            if prefix and path.startswith(prefix):
                matched.append(ep)
                break
    return matched


def findings_to_vuln_dicts(
    findings: list[tuple[int, Finding]], endpoints: list[dict]
) -> list[dict]:
    """Convert findings to report-friendly vulnerability dictionaries."""
    ep_map = {ep.get("id"): ep for ep in endpoints}
    out: list[dict] = []
    for endpoint_id, finding in findings:
        ep = ep_map.get(endpoint_id, {})
        out.append({
            "endpoint_id": endpoint_id,
            "method": ep.get("http_method", ""),
            "path": ep.get("path", ""),
            "vuln_type": finding.vuln_type,
            "vuln_name": finding.vuln_name or finding.vuln_type,
            "severity": display_severity(finding),
            "status": finding.status,
            "evidence": finding.evidence,
            "business_description": finding.business_description,
            "description": finding.description,
            "proof": finding.proof,
            "exploit_conditions": finding.exploit_conditions,
            "poc": finding.poc,
            "fix_suggestion": finding.fix_suggestion,
        })
    return out


async def sync_findings_severity_from_db(
    task_id: str,
    findings: list[tuple[int, Finding]],
) -> None:
    """Refresh in-memory findings with DB severity/final_severity after reflection."""
    if not findings:
        return
    try:
        from sqlalchemy import text

        from db.session import session_scope
    except ImportError:
        return

    async with session_scope() as session:
        rows = (await session.execute(text(
            "SELECT endpoint_id, vuln_type, severity, final_severity, status "
            "FROM vulnerabilities WHERE task_id = :tid"
        ), {"tid": task_id})).fetchall()

    by_key = {(r[0], r[1]): r for r in rows}
    for endpoint_id, finding in findings:
        row = by_key.get((endpoint_id, finding.vuln_type))
        if not row:
            continue
        if row[2]:
            finding.severity = row[2]
        finding.final_severity = row[3] or ""
        if row[4]:
            finding.status = row[4]
