"""Audit task outcome evaluation.

This module keeps terminal task semantics in one place so orchestration can
continue to isolate non-fatal phase failures without pretending the task was
fully clean.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from db.enums import TaskStatus


@dataclass(frozen=True)
class TaskOutcome:
    """Final task outcome derived from graph state and orchestration warnings."""

    status: TaskStatus
    success: bool
    degraded: bool = False
    error: str = ""
    warnings: list[str] = field(default_factory=list)


def _warning_lines(phase_errors: Mapping[str, str]) -> list[str]:
    return [
        f"{phase}: {err}" if err else phase
        for phase, err in sorted(phase_errors.items())
    ]


def is_blocking_phase_error(error: object) -> bool:
    """Return True when a phase error represents a hard contract block."""
    text = str(error or "").strip().lower()
    return text.startswith("blocked:") or " blocked:" in text


def _first_blocking_phase_error(
    phase_errors: Mapping[str, str],
) -> tuple[str, str] | None:
    for phase, err in sorted(phase_errors.items()):
        if is_blocking_phase_error(err):
            return phase, err
    return None


def evaluate_task_outcome(
    *,
    cancelled: bool,
    error: str,
    phase_errors: Mapping[str, str] | None = None,
) -> TaskOutcome:
    """Classify the final task status.

    Rules for this first pass are intentionally conservative and simple:
    - explicit cancellation wins;
    - graph-level fatal error means failed;
    - otherwise any phase_errors mean degraded;
    - no errors means completed.
    """

    err = (error or "").strip()
    if cancelled:
        return TaskOutcome(
            status=TaskStatus.CANCELLED,
            success=False,
            error=err or "cancelled",
        )
    if err:
        return TaskOutcome(
            status=TaskStatus.FAILED,
            success=False,
            error=err,
        )

    phase_errors = phase_errors or {}
    blocking = _first_blocking_phase_error(phase_errors)
    if blocking:
        phase, blocked_error = blocking
        return TaskOutcome(
            status=TaskStatus.FAILED,
            success=False,
            error=f"{phase}: {blocked_error}",
            warnings=_warning_lines(phase_errors),
        )

    warnings = _warning_lines(phase_errors)
    if warnings:
        return TaskOutcome(
            status=TaskStatus.DEGRADED,
            success=True,
            degraded=True,
            warnings=warnings,
        )

    return TaskOutcome(status=TaskStatus.COMPLETED, success=True)
