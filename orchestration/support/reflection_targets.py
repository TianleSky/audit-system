"""Reflection target construction helpers."""

from __future__ import annotations

from agents.endpoint_auditor import Finding
from agents.reflection_agent import ReflectionTarget


def build_auth_reflection_targets(
    endpoints: list[dict], security_profile: dict | None
) -> list[ReflectionTarget]:
    """Build global auth and filter reflection targets."""
    targets: list[ReflectionTarget] = []
    if security_profile:
        auth_data = {
            "auth_framework": security_profile.get("auth_framework", ""),
            "auth_mechanism": security_profile.get("auth_mechanism", ""),
            "auth_methods": security_profile.get("auth_methods") or {},
            "endpoint_count": len(endpoints),
        }
        targets.append(ReflectionTarget(
            target_type="auth",
            target_id="global_auth",
            original_conclusion=auth_data,
        ))
        targets.append(ReflectionTarget(
            target_type="filter",
            target_id="security_profile",
            original_conclusion=security_profile,
        ))
    elif endpoints:
        targets.append(ReflectionTarget(
            target_type="auth",
            target_id="global_auth",
            original_conclusion={"endpoint_count": len(endpoints)},
        ))
    return targets


def build_auth_reproof_targets(endpoints: list[dict]) -> list[ReflectionTarget]:
    """Build per-endpoint auth targets for disputed-result reproof."""
    targets: list[ReflectionTarget] = []
    for ep in endpoints:
        data = {
            "method": ep.get("http_method", ""),
            "path": ep.get("path", ""),
            "function_name": ep.get("function_name", ""),
            "auth_status": ep.get("auth_status", "unauth"),
            "auth_type": ep.get("auth_type", ""),
            "auth_evidence_summary": summarize_evidence(ep.get("auth_evidence")),
        }
        if not should_reflect_auth(data):
            continue
        targets.append(ReflectionTarget(
            target_type="auth",
            target_id=ep.get("id", 0),
            endpoint_id=ep.get("id"),
            original_conclusion=data,
        ))
    return targets


def build_vuln_reflection_targets(
    findings: list[tuple[int, Finding]], endpoints: list[dict], *, is_public: bool = True
) -> list[ReflectionTarget]:
    """Build finding targets plus access-control review targets."""
    ep_map = {ep.get("id"): ep for ep in endpoints}
    targets: list[ReflectionTarget] = []
    finding_ep_ids: set = set()
    for idx, (endpoint_id, finding) in enumerate(findings, start=1):
        finding_ep_ids.add(endpoint_id)
        ep = ep_map.get(endpoint_id, {})
        data = {
            "method": ep.get("http_method", ""),
            "path": ep.get("path", ""),
            "vuln_type": finding.vuln_type,
            "vuln_name": finding.vuln_name or finding.vuln_type,
            "severity": finding.severity,
            "severity_rationale": finding.severity_rationale,
            "status": finding.status,
            "business_description": finding.business_description,
            "description": finding.description,
            "proof": finding.proof,
            "exploit_conditions": finding.exploit_conditions,
            "poc": finding.poc,
            "fix_suggestion": finding.fix_suggestion,
            "evidence_summary": summarize_finding_evidence(finding),
        }
        if not should_reflect_vuln(data):
            continue
        targets.append(ReflectionTarget(
            target_type="vuln",
            target_id=idx,
            endpoint_id=endpoint_id,
            original_conclusion=data,
        ))

    idx = len(targets)
    for ep in endpoints:
        eid = ep.get("id")
        if eid in finding_ep_ids:
            continue
        if not access_control_risk(ep, is_public):
            continue
        idx += 1
        targets.append(ReflectionTarget(
            target_type="vuln",
            target_id=idx,
            endpoint_id=eid,
            original_conclusion={
                "method": ep.get("http_method", ""),
                "path": ep.get("path", ""),
                "vuln_type": "access_control",
                "status": "open",
                "auth_status": ep.get("auth_status", "unauth"),
                "auth_effective": ep.get("auth_effective"),
                "auth_bypass_risk": bool(ep.get("auth_bypass_risk", False)),
                "is_public": is_public,
                "evidence_summary": (
                    "Access-control review: no finding exists, but auth is missing, "
                    "ineffective, bypassable, or public-facing. Severity must be "
                    "determined by reflection from actual context."
                ),
            },
        ))
    return targets


def access_control_risk(ep: dict, is_public: bool) -> bool:
    """Return whether the endpoint needs access-control reflection."""
    auth_status = ep.get("auth_status", "unauth")
    auth_effective = ep.get("auth_effective")
    auth_bypass = bool(ep.get("auth_bypass_risk", False))
    if auth_bypass:
        return True
    if auth_status == "unauth":
        return True
    if auth_effective is False:
        return True
    return False


def summarize_evidence(evidence: dict | None) -> str:
    """Compress auth evidence into a short summary for reflection."""
    if not evidence or not isinstance(evidence, dict):
        return ""
    parts = []
    for key in ("rule", "annotation", "file_path", "line"):
        value = evidence.get(key)
        if value:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def summarize_finding_evidence(finding: Finding) -> str:
    """Compress finding evidence into a short summary."""
    if not finding.evidence:
        return finding.description or ""
    lines = []
    for ev in finding.evidence[:5]:
        sink = ev.get("sink_key", "")
        file_path = ev.get("file_path", "")
        line = ev.get("line", "")
        flow = ev.get("taint_flow", "")
        lines.append(f"[{sink}] {file_path}:{line} {flow}".strip())
    return "; ".join(lines)


def should_reflect_auth(data: dict) -> bool:
    """Auth reflection is intentionally two-state; every endpoint can reflect."""
    return True


def should_reflect_vuln(data: dict) -> bool:
    """Skip findings that have already been marked false positive."""
    return data.get("status") != "false_positive"
