"""Endpoint state helpers for orchestration."""

from __future__ import annotations

from agents.recon_common import EndpointData, dicts_to_endpoints
from core.intent import AuditIntent

from orchestration.support.converters import (
    endpoints_to_dicts,
    filter_endpoints_for_interface_mode,
)

EndpointIdMap = dict[tuple[str, str], int]


def apply_endpoint_id_map(endpoints: list[dict], id_map: EndpointIdMap | None) -> None:
    """Replace synthetic ids with persisted ids when a DB id map is available."""
    if not id_map:
        return
    for ep in endpoints:
        db_id = id_map.get((ep.get("http_method", "").upper(), ep.get("path", "")))
        if db_id:
            ep["id"] = db_id


def absorb_agent_endpoints(
    agent_endpoints: list[EndpointData],
    endpoint_id_map: EndpointIdMap | None,
    intent: AuditIntent,
) -> list[dict]:
    """Convert agent endpoints, merge persisted ids, and apply interface filters."""
    endpoints = endpoints_to_dicts(agent_endpoints)
    apply_endpoint_id_map(endpoints, endpoint_id_map)
    return filter_endpoints_for_interface_mode(endpoints, intent)


def endpoints_for_arch_audit(endpoints: list[dict]) -> list[EndpointData]:
    """Return EndpointData objects for arch audit from current orchestrator state."""
    if not endpoints:
        return []
    return dicts_to_endpoints(endpoints)
