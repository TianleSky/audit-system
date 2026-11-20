"""Unified agent I/O contract types (P2-1).

Provides shared status enum, error helper, and artifact dataclass so that
every stage can express its outcome in the same structured shape.  The DB
table ``agent_artifacts`` persists these for downstream consumption.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

ContractStatus = Literal[
    "success",
    "partial",
    "skipped",
    "failed",
    "blocked",
]

NextAction = Literal[
    "continue",
    "retry",
    "skip",
    "reproof_audit",
    "reproof_auth",
    "manual_review",
    "stop",
]


def contract_error(
    code: str,
    message: str,
    *,
    recoverable: bool = True,
    retry_suggestion: str = "",
    source: str = "",
) -> dict[str, Any]:
    """Build a structured contract error dict."""
    return {
        "code": code,
        "message": message,
        "recoverable": recoverable,
        "retry_suggestion": retry_suggestion,
        "source": source,
    }


@dataclass
class EvidenceRef:
    """Unified evidence reference used by handoffs, artifacts, etc."""

    evidence_id: str = ""
    evidence_hash: str = ""
    source: str = ""
    file_path: str = ""
    line: int | None = None
    endpoint_id: int | None = None
    vulnerability_id: str = ""
    claim_supported: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "evidence_hash": self.evidence_hash,
            "source": self.source,
            "file_path": self.file_path,
            "line": self.line,
            "endpoint_id": self.endpoint_id,
            "vulnerability_id": self.vulnerability_id,
            "claim_supported": self.claim_supported,
        }


@dataclass
class AgentArtifact:
    """Structured artifact produced by an agent stage."""

    schema_version: str = "agent_io_v1"
    task_id: str = ""
    phase: str = ""
    agent: str = ""
    artifact_type: str = ""
    artifact_key: str = ""
    status: ContractStatus = "success"
    result: dict[str, Any] = field(default_factory=dict)
    evidence_refs: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    quality_flags: list[dict[str, Any]] = field(default_factory=list)
    next_action: NextAction = "continue"
    consumable_by: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "task_id": self.task_id,
            "phase": self.phase,
            "agent": self.agent,
            "artifact_type": self.artifact_type,
            "artifact_key": self.artifact_key,
            "status": self.status,
            "result": self.result,
            "evidence_refs": self.evidence_refs,
            "errors": self.errors,
            "quality_flags": self.quality_flags,
            "next_action": self.next_action,
            "consumable_by": self.consumable_by,
        }
