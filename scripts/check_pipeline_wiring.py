#!/usr/bin/env python3
"""Static wiring checks for the audit pipeline.

Catches classes of bugs like the removed global coarse planning:
  - stages that run but do not affect downstream agents
  - artifacts persisted with consumable_by but no loader
  - doc/code drift on planning flows
  - orphan helpers only referenced from tests

Usage:
  python scripts/check_pipeline_wiring.py
  python scripts/check_pipeline_wiring.py --strict   # warnings also fail
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENTS = ROOT / "agents"
ORCH = ROOT / "orchestration"
DOCS = ROOT / "docs"
TESTS = ROOT / "tests"

SKIP_DIRS = {".venv", "__pycache__", ".git", "node_modules"}


@dataclass
class Finding:
    level: str  # error | warn | info
    check: str
    message: str


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)

    def add(self, level: str, check: str, message: str) -> None:
        self.findings.append(Finding(level, check, message))

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.level == "error"]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.level == "warn"]


def iter_py_files(*roots: Path) -> list[Path]:
    out: list[Path] = []
    for root in roots:
        if not root.exists():
            continue
        for path in root.rglob("*.py"):
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            out.append(path)
    return out


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def grep_count(pattern: str, paths: list[Path], *, ignore_tests: bool = False) -> int:
    rx = re.compile(pattern)
    total = 0
    for path in paths:
        if ignore_tests and path.parts[0:1] == ("tests",) or "tests" in path.parts:
            if path.is_relative_to(TESTS):
                continue
        text = read_text(path)
        total += len(rx.findall(text))
    return total


def grep_files(pattern: str, paths: list[Path], *, ignore_tests: bool = False) -> list[Path]:
    rx = re.compile(pattern)
    hits: list[Path] = []
    for path in paths:
        if ignore_tests and path.is_relative_to(TESTS):
            continue
        if rx.search(read_text(path)):
            hits.append(path)
    return hits


def function_call_sites(name: str, paths: list[Path]) -> list[Path]:
    rx = re.compile(rf"\b{re.escape(name)}\s*\(")
    hits: list[Path] = []
    for path in paths:
        if path.is_relative_to(TESTS):
            continue
        if rx.search(read_text(path)):
            hits.append(path)
    return hits


def function_defs(name: str, paths: list[Path]) -> list[Path]:
    rx = re.compile(rf"^\s*(async\s+)?def\s+{re.escape(name)}\s*\(", re.MULTILINE)
    hits: list[Path] = []
    for path in paths:
        if rx.search(read_text(path)):
            hits.append(path)
    return hits


def check_dead_callables(report: Report, paths: list[Path]) -> None:
    """Functions that exist in production code but are only called from tests."""
    suspects = [
        "_preextract_all_endpoints",
        "_infer_audit_language",
        "validate_audit_inputs",
        "validate_audit_plan_types",
    ]
    prod_paths = [p for p in paths if not p.is_relative_to(TESTS)]
    for name in suspects:
        defs = function_defs(name, prod_paths)
        if not defs:
            continue
        sites = function_call_sites(name, paths)
        non_test_sites = [p for p in sites if not p.is_relative_to(TESTS)]
        test_only = bool(sites) and not non_test_sites
        uncalled = not sites
        if uncalled or test_only:
            where = ", ".join(str(p.relative_to(ROOT)) for p in defs)
            report.add(
                "warn",
                "dead_callable",
                f"{name} defined in {where} but "
                f"{'never called' if uncalled else 'only referenced from tests'}",
            )


def check_artifact_read_write(report: Report, paths: list[Path]) -> None:
    prod = [p for p in paths if not p.is_relative_to(TESTS)]
    writes = grep_count(r"\bupsert_agent_artifact\s*\(", prod)
    reads = grep_count(
        r"(FROM\s+agent_artifacts|load_agent_artifact|fetch_agent_artifact)",
        prod,
    )
    if writes and reads == 0:
        report.add(
            "warn",
            "artifact_no_reader",
            f"upsert_agent_artifact called {writes} time(s) in prod code, "
            "but no agent_artifacts SELECT/loader found — artifacts may be write-only",
        )


def check_consumable_by(report: Report, paths: list[Path]) -> None:
    """Flag consumable_by targets that never read artifacts."""
    prod = [p for p in paths if not p.is_relative_to(TESTS)]
    text = "\n".join(read_text(p) for p in prod)
    declared: set[str] = set(re.findall(r'"consumable_by"\s*:\s*\[(.*?)\]', text, re.DOTALL))
    declared |= set(re.findall(r"consumable_by=\[(.*?)\]", text, re.DOTALL))
    agents: set[str] = set()
    for blob in declared:
        agents.update(re.findall(r'"([a-z_]+)"', blob))
    for agent in sorted(agents):
        if agent == "report":
            continue  # report reads tasks.audit_plan, not agent_artifacts
        reader_patterns = [
            rf"class\s+{''.join(p.capitalize() for p in agent.split('_'))}",
            rf'role\s*=\s*"{agent}"',
            rf"\b{agent}\b.*artifact",
            rf"load.*{agent}",
        ]
        if not any(re.search(p, text, re.IGNORECASE) for p in reader_patterns):
            report.add(
                "info",
                "consumable_by_unverified",
                f'consumable_by lists "{agent}" but no obvious artifact reader for that agent',
            )


def check_doc_drift(report: Report) -> None:
    audit_flow = DOCS / "audit-flow-guide.md"
    arch = DOCS / "ARCHITECTURE.md"
    for doc in (audit_flow, arch):
        if not doc.exists():
            continue
        text = read_text(doc)
        if re.search(r"粗规划|run_planning|parse_audit_plan", text):
            report.add(
                "warn",
                "doc_drift",
                f"{doc.relative_to(ROOT)} still documents removed global LLM coarse planning",
            )


def check_duplicate_planning(report: Report) -> None:
    audit_context = AGENTS / "audit_context.py"
    endpoint_auditor = AGENTS / "endpoint_auditor.py"
    if not audit_context.exists() or not endpoint_auditor.exists():
        return
    audit_text = read_text(audit_context)
    endpoint_text = read_text(endpoint_auditor)
    if "build_planning_prompt" in audit_text or "run_planning" in audit_text:
        report.add(
            "error",
            "duplicate_planning",
            "agents/audit_context.py still contains global LLM planning symbols",
        )
    if "_run_endpoint_planning" not in endpoint_text:
        report.add(
            "warn",
            "missing_endpoint_planning",
            "EndpointAuditor no longer has per-endpoint planning — verify intended design",
        )
    if "build_task_scope_plan" in audit_text and "_run_endpoint_planning" in endpoint_text:
        report.add(
            "info",
            "dual_planning_layers",
            "Both task-scope audit_plan (audit stage) and per-endpoint planning "
            "(EndpointAuditor) exist — ensure task-scope plan constrains endpoint planning",
        )


def check_audit_plan_wiring(report: Report) -> None:
    audit_stage = ROOT / "orchestration" / "stages" / "audit.py"
    endpoint = AGENTS / "endpoint_auditor.py"
    if not audit_stage.exists() or not endpoint.exists():
        return
    audit_text = read_text(audit_stage)
    endpoint_text = read_text(endpoint)
    if "audit_plan" in audit_text and "audit_plan" not in endpoint_text:
        if "vuln_catalog=vuln_catalog" in audit_text or "vuln_catalog=catalog" in audit_text:
            report.add(
                "warn",
                "audit_plan_not_wired",
                "audit stage sets audit_plan but EndpointAuditor does not receive it — "
                "task-scope selected_types may not constrain per-endpoint planning",
            )


def check_stale_tests(report: Report) -> None:
    for path in TESTS.rglob("*.py"):
        text = read_text(path)
        if "blocked:audit_plan" in text and "blocked:vuln_catalog" not in text:
            report.add(
                "warn",
                "stale_test_expectation",
                f"{path.relative_to(ROOT)} expects blocked:audit_plan but "
                "audit stage now uses blocked:vuln_catalog",
            )
        if "run_planning" in text or "build_planning_prompt" in text:
            report.add(
                "warn",
                "stale_test_symbol",
                f"{path.relative_to(ROOT)} references removed global planning symbols",
            )


def check_handoff_fields_used(report: Report, paths: list[Path]) -> None:
    """context_data keys that appear in handoffs but never in conditional logic."""
    prod = [p for p in paths if not p.is_relative_to(TESTS)]
    handoff_writes = grep_files(r"context_data\s*=\s*\{", prod)
    if not handoff_writes:
        return
    blob = "\n".join(read_text(p) for p in handoff_writes)
    keys = set(re.findall(r'"([a-z_]+)"\s*:', blob))
    all_prod = "\n".join(read_text(p) for p in prod)
    for key in sorted(keys):
        if key in {"endpoint_count"}:
            continue
        # written in handoff
        if f'"{key}"' not in blob:
            continue
        # used in logic (not just assignment/display)
        logic_hits = len(re.findall(rf"\b{key}\b", all_prod)) - len(re.findall(rf'"{key}"', all_prod))
        if logic_hits <= 0:
            report.add(
                "info",
                "handoff_field_display_only",
                f'handoff context_data key "{key}" is written but not used in downstream logic',
            )


def check_orphan_params(report: Report) -> None:
    """Reserved for future stage-runner param audits."""
    _ = report


def run_checks(*, strict: bool) -> int:
    report = Report()
    paths = iter_py_files(ROOT / "agents", ROOT / "orchestration", ROOT / "core", ROOT / "db", TESTS)

    check_dead_callables(report, paths)
    check_artifact_read_write(report, paths)
    check_consumable_by(report, paths)
    check_doc_drift(report)
    check_duplicate_planning(report)
    check_audit_plan_wiring(report)
    check_stale_tests(report)
    check_handoff_fields_used(report, paths)
    check_orphan_params(report)

    for f in report.findings:
        prefix = {"error": "ERROR", "warn": "WARN ", "info": "INFO "}[f.level]
        print(f"{prefix} [{f.check}] {f.message}")

    print()
    print(
        f"Summary: {len(report.errors)} error(s), "
        f"{len(report.warnings)} warning(s), "
        f"{len(report.findings) - len(report.errors) - len(report.warnings)} info"
    )

    if report.errors:
        return 1
    if strict and report.warnings:
        return 1
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit pipeline wiring static checks")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as failures (recommended for CI)",
    )
    args = parser.parse_args()
    raise SystemExit(run_checks(strict=args.strict))


if __name__ == "__main__":
    main()
