"""TaskHandoff - structured context passed between agents.

Replaces the factory-function + return-value data passing in Orchestrator.
Inspired by DeepAudit's TaskHandoff but trimmed to what this codebase needs.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


def _summarize_context_value(value: Any) -> Any:
    """Keep prompt handoff context compact and non-authoritative."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, list):
        return {"type": "list", "count": len(value)}
    if isinstance(value, dict):
        return {"type": "object", "keys": [str(k) for k in list(value.keys())[:10]]}
    return {"type": type(value).__name__}


@dataclass
class TaskHandoff:
    from_phase: str
    to_phase: str
    summary: str = ""
    work_completed: list[str] = field(default_factory=list)
    key_findings: list[dict[str, Any]] = field(default_factory=list)
    context_data: dict[str, Any] = field(default_factory=dict)
    suggested_actions: list[dict[str, Any]] = field(default_factory=list)
    # P1-2: structured handoff extensions for downstream consumption.
    status: str = "success"  # success | partial | skipped | failed | blocked
    artifact_refs: list[dict[str, Any]] = field(default_factory=list)
    evidence_refs: list[dict[str, Any]] = field(default_factory=list)
    known_gaps: list[str] = field(default_factory=list)
    next_action: str = "continue"  # continue | retry | skip | reproof | manual_review | stop

    def to_prompt_context(self) -> str:
        lines = [f"## Handoff from {self.from_phase} phase", ""]
        if self.status and self.status != "success":
            lines.append(f"**Status:** {self.status}")
            lines.append("")
        if self.summary:
            lines += ["### Summary", self.summary, ""]
        if self.work_completed:
            lines.append("### Work completed")
            lines += [f"- {w}" for w in self.work_completed]
            lines.append("")
        if self.artifact_refs:
            lines.append("### Artifact references")
            for ref in self.artifact_refs[:20]:
                lines.append(
                    f"- {ref.get('artifact_type', '')}/{ref.get('artifact_key', '')}: "
                    f"{ref.get('description', '')}"
                )
            lines.append("")
        if self.evidence_refs:
            lines.append("### Evidence references")
            for ref in self.evidence_refs[:20]:
                parts = []
                if ref.get("file_path"):
                    parts.append(ref["file_path"])
                    if ref.get("line"):
                        parts[-1] += f":{ref['line']}"
                if ref.get("vulnerability_id"):
                    parts.append(f"vuln={ref['vulnerability_id']}")
                if ref.get("claim_supported"):
                    parts.append(ref["claim_supported"])
                lines.append(f"- {' '.join(parts) if parts else ref}")
            lines.append("")
        if self.key_findings:
            lines.append("### Key findings")
            for i, f in enumerate(self.key_findings[:15], 1):
                sev = f.get("severity", "medium")
                title = f.get("vuln_type", f.get("title", "unknown"))
                fp = f.get("file_path", "")
                lines.append(f"{i}. [{sev}] {title}  ({fp})")
            lines.append("")
        if self.known_gaps:
            lines.append("### Known gaps")
            lines += [f"- {g}" for g in self.known_gaps]
            lines.append("")
        if self.suggested_actions:
            lines.append("### Suggested next actions")
            for a in self.suggested_actions[:10]:
                lines.append(f"- {a.get('action','')}: {a.get('reason','')}")
            lines.append("")
        if self.next_action and self.next_action != "continue":
            lines.append(f"**Next action:** {self.next_action}")
            lines.append("")
        if self.context_data:
            lines.append("### Context summary")
            compact = {
                str(k): _summarize_context_value(v)
                for k, v in self.context_data.items()
            }
            lines.append(json.dumps(compact, ensure_ascii=False, indent=2, default=str))
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "from_phase": self.from_phase,
            "to_phase": self.to_phase,
            "summary": self.summary,
            "work_completed": self.work_completed,
            "key_findings": self.key_findings,
            "context_data": self.context_data,
            "suggested_actions": self.suggested_actions,
            "status": self.status,
            "artifact_refs": self.artifact_refs,
            "evidence_refs": self.evidence_refs,
            "known_gaps": self.known_gaps,
            "next_action": self.next_action,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TaskHandoff":
        return cls(
            from_phase=d.get("from_phase", ""),
            to_phase=d.get("to_phase", ""),
            summary=d.get("summary", ""),
            work_completed=d.get("work_completed", []),
            key_findings=d.get("key_findings", []),
            context_data=d.get("context_data", {}),
            suggested_actions=d.get("suggested_actions", []),
            status=d.get("status", "success"),
            artifact_refs=d.get("artifact_refs", []),
            evidence_refs=d.get("evidence_refs", []),
            known_gaps=d.get("known_gaps", []),
            next_action=d.get("next_action", "continue"),
        )
