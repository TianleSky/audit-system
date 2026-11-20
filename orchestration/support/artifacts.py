"""Helper to persist unified agent artifacts (P2-1).

Wraps the ``agent_artifacts`` table so every stage can record its structured
outcome (success / partial / failed / blocked) without each caller hand-coding
SQL.  Failures here are non-blocking: they are recorded via
``record_persistence_issue`` so the main pipeline never crashes.
"""

from __future__ import annotations

import json
import logging
import uuid
from typing import Any

from sqlalchemy import text

log = logging.getLogger("audit.artifacts")


async def upsert_agent_artifact(
    *,
    task_id: str,
    phase: str,
    agent: str,
    artifact_type: str,
    artifact_key: str = "",
    status: str,
    result_json: dict | None = None,
    evidence_refs: list | None = None,
    errors: list | None = None,
    quality_flags: list | None = None,
    next_action: str = "continue",
    consumable_by: list[str] | None = None,
) -> None:
    """Insert or update an agent_artifacts row (upsert on the natural key).

    ``consumable_by`` is optional metadata for tooling/docs. Downstream stages
    typically read ``tasks.*`` columns or in-memory orchestrator state instead
    of loading from ``agent_artifacts``. Pass ``[]`` when nothing reads the row.

    Failures are logged and recorded via ``record_persistence_issue`` but do
    not raise -- the main pipeline must never crash because of artifact logging.
    """
    try:
        from db.session import session_scope

        params = {
            "id": str(uuid.uuid4()),
            "task_id": task_id,
            "phase": phase,
            "agent": agent,
            "artifact_type": artifact_type,
            "artifact_key": artifact_key or "",
            "status": status,
            "schema_version": "agent_io_v1",
            "result_json": json.dumps(result_json or {}, ensure_ascii=False),
            "evidence_refs": json.dumps(evidence_refs or [], ensure_ascii=False),
            "errors": json.dumps(errors or [], ensure_ascii=False),
            "quality_flags": json.dumps(quality_flags or [], ensure_ascii=False),
            "next_action": next_action,
            "consumable_by": json.dumps(consumable_by or [], ensure_ascii=False),
        }
        async with session_scope() as session:
            await session.execute(text("""
                INSERT INTO agent_artifacts (
                    id, task_id, phase, agent, artifact_type, artifact_key,
                    status, schema_version, result_json, evidence_refs,
                    errors, quality_flags, next_action, consumable_by
                ) VALUES (
                    :id, :task_id, :phase, :agent, :artifact_type, :artifact_key,
                    :status, :schema_version, CAST(:result_json AS JSONB),
                    CAST(:evidence_refs AS JSONB), CAST(:errors AS JSONB),
                    CAST(:quality_flags AS JSONB), :next_action,
                    CAST(:consumable_by AS JSONB)
                )
                ON CONFLICT (task_id, phase, agent, artifact_type, artifact_key)
                DO UPDATE SET
                    status = EXCLUDED.status,
                    result_json = EXCLUDED.result_json,
                    evidence_refs = EXCLUDED.evidence_refs,
                    errors = EXCLUDED.errors,
                    quality_flags = EXCLUDED.quality_flags,
                    next_action = EXCLUDED.next_action,
                    consumable_by = EXCLUDED.consumable_by,
                    updated_at = NOW()
            """), params)
    except Exception as exc:  # noqa: BLE001
        log.warning("upsert_agent_artifact failed (non-blocking): %s", exc)
        from core.quality_issues import record_persistence_issue
        record_persistence_issue(
            task_id, "upsert_agent_artifact",
            f"{phase}/{agent}/{artifact_type}", str(exc),
        )
