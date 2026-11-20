"""Recon and architecture audit stage services."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from core.intent import AuditIntent
from core.repo_manager import RepoInfo
from core.runtime_limits import BudgetExceededError
from orchestration.support.endpoint_state import endpoints_for_arch_audit
from core.handoff import TaskHandoff

if TYPE_CHECKING:
    from core.gitnexus_indexer import IndexBuildResult

log = logging.getLogger("audit.main")


async def dispatch_gitnexus_index_stage(
    orch: Any,
    intent: AuditIntent,
    repo_info: RepoInfo,
) -> "IndexBuildResult":
    """Build the GitNexus index and export endpoint data when possible."""
    from core.gitnexus_indexer import IndexBuildResult, ensure_gitnexus_index

    result = await ensure_gitnexus_index(repo_info.repo_path, orch.config)
    if result.success:
        try:
            exported = await orch._export_gitnexus_endpoints(repo_info, intent)
            if not exported:
                log.warning("GitNexus index succeeded but endpoint export failed; falling back")
                orch._result.add_error("gitnexus_index", "export failed")
                return IndexBuildResult(success=False, error="export failed")
            orch._endpoints_dispatched = True
            orch._progress("recon_done", {"endpoints": len(orch._endpoints)})
        except Exception as exc:  # noqa: BLE001
            log.warning(
                "GitNexus index succeeded but endpoint export failed; falling back: %s",
                exc,
            )
            orch._result.add_error("gitnexus_index", f"export failed: {exc}")
            return IndexBuildResult(success=False, error=f"export failed: {exc}")
    return result


async def dispatch_asset_mapping_stage(
    orch: Any,
    intent: AuditIntent,
    repo_info: RepoInfo,
    *,
    mode: str = "full_scan",
) -> list[dict]:
    """Run asset mapping and absorb discovered endpoints into orchestrator state."""
    if orch.add_sub_agent_dispatch("asset_mapping"):
        log.warning("asset_mapping duplicate dispatch; using existing result")
        return orch._endpoints
    orch._endpoints_dispatched = True
    existing = endpoints_for_arch_audit(orch._endpoints)
    asset = orch._make_asset_agent(intent, repo_info, existing_endpoints=existing)
    orch._sub_agents["asset_mapping"] = asset
    handoff_status = "success"
    known_gaps: list[str] = []
    try:
        await asset.run(mode=mode)
        orch._absorb_asset_endpoints(asset, intent)
        orch._progress("recon_done", {"endpoints": len(orch._endpoints)})
    except BudgetExceededError:
        raise
    except Exception as exc:  # noqa: BLE001
        log.warning("asset_mapping failed (non-blocking): %s", exc)
        orch._result.add_error("asset_mapping", f"{type(exc).__name__}: {exc}")
        from core.agent_contract import contract_error
        from orchestration.support.artifacts import upsert_agent_artifact
        await upsert_agent_artifact(
            task_id=orch.task_id,
            phase="asset_mapping",
            agent="asset_mapping",
            artifact_type="endpoint_collection",
            artifact_key="default",
            status="failed" if not orch._endpoints else "partial",
            result_json={"endpoint_count": len(orch._endpoints or [])},
            errors=[contract_error(
                "asset_mapping_failed",
                f"{type(exc).__name__}: {exc}",
                retry_suggestion="retry asset mapping or inspect route_map/GitNexus availability",
                source="orchestration.stages.recon",
            )],
            next_action="manual_review" if not orch._endpoints else "continue",
            consumable_by=["arch_audit"] if orch._endpoints else [],
        )
        handoff_status = "failed" if not orch._endpoints else "partial"
        known_gaps.append(
            f"asset_mapping error: {type(exc).__name__}: {exc}"
        )
    orch._handoffs["recon"] = TaskHandoff(
        from_phase="asset_mapping",
        to_phase="arch_audit",
        summary=f"资产测绘完成: {len(orch._endpoints)} 个接口",
        status=handoff_status,
        work_completed=[
            f"Discovered {len(orch._endpoints)} endpoints",
        ],
        artifact_refs=[
            {
                "artifact_type": "endpoint_collection",
                "artifact_key": "default",
                "description": f"{len(orch._endpoints)} endpoints persisted to endpoints table",
            },
        ],
        context_data={
            "endpoint_count": len(orch._endpoints),
        },
        known_gaps=known_gaps,
        next_action="continue" if orch._endpoints else "manual_review",
    )
    return orch._endpoints


async def dispatch_arch_audit_stage(
    orch: Any,
    intent: AuditIntent,
    repo_info: RepoInfo,
    *,
    restricted: bool = False,
) -> dict | None:
    """Run architecture audit and persist filter facts best-effort."""
    if orch.add_sub_agent_dispatch("arch_audit"):
        log.warning("arch_audit duplicate dispatch; using existing result")
        return orch._security_profile
    endpoints = await orch._ensure_endpoints_for_arch_audit()
    arch = orch._make_arch_agent(intent, repo_info)
    orch._sub_agents["arch_audit"] = arch
    handoff_status = "success"
    known_gaps: list[str] = []
    evidence_refs: list[dict] = []
    arch_error_msg = ""
    try:
        sp = await arch.run(endpoints, restricted=restricted)
        orch._security_profile = orch._security_profile_to_dict(sp)
        orch._absorb_asset_endpoints_from_arch(arch, intent)
        orch._endpoints_dispatched = True
        orch._progress("arch_audit_done", {"endpoints": len(orch._endpoints)})
        sp_dict = orch._security_profile or {}
        for method in sp_dict.get("auth_methods", []) or []:
            if isinstance(method, dict) and method.get("location"):
                evidence_refs.append({
                    "source": "arch_audit",
                    "file_path": str(method.get("location", "")),
                    "claim_supported": f"auth method: {method.get('type', '')}",
                })
        try:
            from orchestration.review import persist_filter_blackboard_facts

            await persist_filter_blackboard_facts(
                orch.task_id,
                orch._security_profile,
                orch._endpoints,
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("filter blackboard fact persistence failed (non-blocking): %s", exc)
    except BudgetExceededError:
        raise
    except Exception as exc:  # noqa: BLE001
        log.warning("arch_audit failed (non-blocking): %s", exc)
        arch_error_msg = f"{type(exc).__name__}: {exc}"
        orch._result.add_error("arch_audit", arch_error_msg)
        handoff_status = "failed" if orch._security_profile is None else "partial"
        known_gaps.append(f"arch_audit error: {arch_error_msg}")
    from orchestration.support.artifacts import upsert_agent_artifact
    errors: list[dict] = []
    if arch_error_msg:
        from core.agent_contract import contract_error
        errors.append(contract_error(
            "arch_audit_failed",
            arch_error_msg,
            retry_suggestion="retry arch_audit or inspect auth/filter scan inputs",
            source="orchestration.stages.recon",
        ))
    await upsert_agent_artifact(
        task_id=orch.task_id,
        phase="arch_audit",
        agent="arch_audit",
        artifact_type="security_profile",
        artifact_key="default",
        status=handoff_status,
        result_json={
            "has_security_profile": orch._security_profile is not None,
            "auth_framework": (orch._security_profile or {}).get("auth_framework", ""),
            "endpoint_count": len(endpoints),
        },
        evidence_refs=evidence_refs,
        errors=errors,
        next_action="continue" if orch._security_profile else "manual_review",
        consumable_by=["reflection_auth"] if orch._security_profile else [],
    )
    orch._handoffs["arch"] = TaskHandoff(
        from_phase="arch_audit",
        to_phase="reflection_auth",
        summary=f"架构审计完成: security_profile={'有' if orch._security_profile else '无'}",
        status=handoff_status,
        work_completed=[
            f"Auth scan + filter profile for {len(endpoints)} endpoints",
        ],
        artifact_refs=[
            {
                "artifact_type": "security_profile",
                "artifact_key": "default",
                "description": "security_profile + endpoint auth fields persisted",
            },
        ],
        evidence_refs=evidence_refs,
        context_data={
            "has_security_profile": orch._security_profile is not None,
            "auth_framework": (orch._security_profile or {}).get("auth_framework", ""),
        },
        known_gaps=known_gaps,
        next_action="continue" if orch._security_profile else "manual_review",
    )
    return orch._security_profile
