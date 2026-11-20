"""Endpoint enrichment helpers backed by persisted review data."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sqlalchemy import text


async def enrich_endpoints_with_review(
    task_id: str,
    endpoints: list[dict],
    session_scope_factory: Callable[[], Any] | None = None,
) -> int:
    """Fill endpoint review fields from the database and return updated count."""
    if session_scope_factory is None:
        from db.session import session_scope as session_scope_factory

    async with session_scope_factory() as session:
        rows = (await session.execute(text(
            "SELECT id, auth_effective, auth_bypass_risk, auth_review_status "
            "FROM endpoints WHERE task_id = :tid"
        ), {"tid": task_id})).fetchall()

    review_map = {row[0]: (row[1], row[2], row[3]) for row in rows}
    updated = 0
    for ep in endpoints:
        endpoint_id = ep.get("id")
        if endpoint_id not in review_map:
            continue
        effective, bypass, status = review_map[endpoint_id]
        ep["auth_effective"] = effective
        ep["auth_bypass_risk"] = bool(bypass)
        ep["auth_review_status"] = status
        updated += 1
    return updated

