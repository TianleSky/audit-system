"""Orchestrator-level input validation helpers (P2-1).

Lets the scheduler verify upstream inputs before dispatching a stage, so
downstream agents never have to guess whether ``None`` / ``[]`` means
"upstream failed" vs "upstream succeeded with no data".
"""

from __future__ import annotations


def validate_audit_inputs(endpoints: list[dict]) -> dict:
    """Check whether the audit stage has the inputs it needs.

    Returns a dict with ``status`` (``success`` / ``partial``),
    ``missing_fields``, and ``allowed_action`` (``continue`` / ``blocked``).
    """
    missing: list[str] = []
    if not endpoints:
        missing.append("endpoints")
    for ep in endpoints or []:
        for field in ("id", "http_method", "path"):
            if ep.get(field) in (None, ""):
                missing.append(f"endpoint.{field}")

    status = "success" if not missing else "partial"
    return {
        "status": status,
        "missing_fields": missing,
        "allowed_action": "continue" if endpoints else "blocked",
    }
