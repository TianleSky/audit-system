"""GitNexus endpoint export helper."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from core.intent import AuditIntent
from core.repo_manager import RepoInfo
from agents.recon_common import parse_endpoints_from_route_map, persist_discovery_endpoints

from orchestration.support.converters import (
    endpoints_to_dicts,
    filter_endpoints_for_interface_mode,
)
from orchestration.support.endpoint_state import apply_endpoint_id_map


@dataclass
class GitNexusEndpointExport:
    endpoints: list[dict]
    discovered_count: int


async def export_gitnexus_endpoints(
    task_id: str,
    repo_info: RepoInfo,
    intent: AuditIntent,
) -> GitNexusEndpointExport | None:
    """Export GitNexus route data into persisted and in-memory endpoints."""
    from core.gitnexus_indexer import gitnexus_export_available

    if not gitnexus_export_available(repo_info.repo_path):
        return None
    from tools.gitnexus_audit.export_java_apis import export_java_apis

    routes = await asyncio.to_thread(export_java_apis, repo_info.repo_path)
    if not isinstance(routes, list):
        return None

    endpoint_data = parse_endpoints_from_route_map(routes)
    id_map = await persist_discovery_endpoints(task_id, endpoint_data)
    endpoints = endpoints_to_dicts(endpoint_data)
    apply_endpoint_id_map(endpoints, id_map)
    endpoints = filter_endpoints_for_interface_mode(endpoints, intent)
    return GitNexusEndpointExport(
        endpoints=endpoints,
        discovered_count=len(endpoint_data),
    )

