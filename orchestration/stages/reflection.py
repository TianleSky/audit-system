"""Reflection stage services."""

from __future__ import annotations

import logging
from typing import Any

from agents.endpoint_auditor import Finding
from agents.reflection_agent import ReflectionResult
from core.runtime_limits import BudgetExceededError

log = logging.getLogger("audit.main")


async def dispatch_reflection_auth_stage(
    orch: Any,
    endpoints: list[dict],
    security_profile: dict | None,
) -> list[ReflectionResult]:
    """Run auth/filter reflection and persist architecture review data."""
    if not orch._reflection_enabled:
        return []
    targets = orch._build_auth_reflection_targets(endpoints, security_profile)
    if not targets:
        return []
    if orch.add_sub_agent_dispatch("reflection"):
        log.warning("reflection duplicate dispatch; skipping auth reflection")
        return []
    reflection = orch._make_reflection_agent()
    results = await reflection.reflect_batch(
        targets,
        security_profile=security_profile,
        handoff=orch._handoffs.get("recon"),
    )
    orch._reflection_auth = results
    disagreements = [
        r for r in results if r.conclusion not in ("agree", "insufficient_evidence")
    ]
    if disagreements:
        log.warning("auth reflection found %d disagreements", len(disagreements))
        orch._result.add_error(
            "reflection_auth_disagreements",
            str(len(disagreements)) + " auth/filter conclusions flagged by reflection",
        )
        orch._progress("reflection_auth_disagreement", {"count": len(disagreements)})
    try:
        from orchestration.review import persist_arch_reviews

        await persist_arch_reviews(orch.task_id, results)
    except Exception as exc:  # noqa: BLE001
        log.warning("architecture review persistence failed (non-blocking): %s", exc)
    orch._progress("reflection_auth_done", {"count": len(results)})
    return results


async def dispatch_reflection_vuln_stage(
    orch: Any,
    findings: list[tuple[int, Finding]],
    endpoints: list[dict],
    audit_plan: dict | None,
) -> list[ReflectionResult]:
    """Run vulnerability reflection for findings and access-control targets."""
    if not orch._reflection_enabled:
        return []
    await orch._enrich_endpoints_with_review()
    is_public = bool(getattr(orch._intent, "is_public", True)) if orch._intent else True
    targets = orch._build_vuln_reflection_targets(findings, endpoints, is_public=is_public)
    if not targets:
        return []
    if orch.add_sub_agent_dispatch("reflection"):
        log.warning("reflection duplicate dispatch; skipping vuln reflection")
        return []
    reflection = orch._make_reflection_agent()
    results = await reflection.reflect_batch(
        targets,
        audit_plan=audit_plan,
        handoff=orch._handoffs.get("audit"),
    )
    orch._reflection_vuln = results
    disagreements = [
        r for r in results if r.conclusion not in ("agree", "insufficient_evidence")
    ]
    if disagreements:
        log.warning("vuln reflection found %d disagreements", len(disagreements))
        orch._result.add_error(
            "reflection_vuln_disagreements",
            str(len(disagreements)) + " vuln conclusions flagged by reflection",
        )
        orch._progress("reflection_vuln_disagreement", {"count": len(disagreements)})
    orch._progress("reflection_vuln_done", {"count": len(results)})
    return results


async def reproof_auth_stage(
    orch: Any,
    endpoint_ids: list[int],
    dispute_round: int,
) -> list[ReflectionResult]:
    """Re-run auth reflection for disputed endpoints."""
    try:
        id_set = set(endpoint_ids)
        subset = [ep for ep in orch._endpoints if ep.get("id") in id_set]
        if not subset:
            return []

        targets = orch._build_auth_reproof_targets(subset)
        if not targets:
            return []

        reflection = orch._make_reflection_agent()
        return await reflection.reflect_batch(
            targets,
            handoff=orch._handoffs.get("arch"),
        )
    except BudgetExceededError:
        raise
    except Exception as exc:  # noqa: BLE001
        log.exception("reproof_auth failed(round=%s): %s", dispute_round, exc)
        orch._result.add_error("reproof_auth", f"{type(exc).__name__}: {exc}")
        return []

