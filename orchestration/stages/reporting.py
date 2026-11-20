"""Summary and report generation stage services."""

from __future__ import annotations

import logging
from typing import Any

from agents.endpoint_auditor import Finding
from agents.report_agent import ReportOutput
from core.intent import AuditIntent
from core.runtime_limits import BudgetExceededError

log = logging.getLogger("audit.main")


async def dispatch_summary_stage(
    orch: Any,
    intent: AuditIntent,
    endpoints: list[dict],
    findings: list[tuple[int, Finding]],
    security_profile: dict | None,
) -> tuple[str, str]:
    """Run the summary agent and persist its structured output best-effort."""
    if orch.add_sub_agent_dispatch("summary"):
        return orch._vuln_summary, orch._chain_attack_analysis

    from agents.summary_agent import SummaryAgent
    from orchestration.support.converters import sync_findings_severity_from_db

    try:
        await sync_findings_severity_from_db(orch.task_id, findings)
    except Exception as exc:  # noqa: BLE001
        log.warning("Summary 前同步终审等级失败(非阻断): %s", exc)

    agent = SummaryAgent(
        llm=orch.llm,
        task_id=orch.task_id,
        config=orch.config,
        limits=orch._task_limits("summary", intent),
        cancel_callback=orch.cancel_callback,
        run_recorder=orch._run_recorder,
    )
    try:
        summary = await agent.run(endpoints, findings, security_profile)
        orch._vuln_summary = summary.vuln_summary
        orch._chain_attack_analysis = summary.chain_attack_analysis
        orch._summary_struct = summary.to_dict()
    except BudgetExceededError:
        raise
    except Exception as exc:  # noqa: BLE001
        log.warning("Summary phase failed (non-blocking): %s", exc)
        orch._vuln_summary = f"Summary failed: {exc}"
        orch._chain_attack_analysis = ""
        orch._summary_struct = {}

    try:
        await orch._persist_summary()
    except Exception as exc:  # noqa: BLE001
        log.warning("Summary persistence failed (non-blocking): %s", exc)

    orch._progress("summary_done", {
        "vuln_summary_len": len(orch._vuln_summary),
        "chain_attack_len": len(orch._chain_attack_analysis),
        "chain_attacks": len((orch._summary_struct or {}).get("chain_attacks", [])),
    })
    return orch._vuln_summary, orch._chain_attack_analysis


async def dispatch_report_stage(
    orch: Any,
    intent: AuditIntent,
    endpoints: list[dict],
    findings: list[tuple[int, Finding]],
    security_profile: dict | None,
) -> ReportOutput | None:
    """Generate a report and persist it best-effort."""
    if orch.add_sub_agent_dispatch("report"):
        log.warning("report duplicate dispatch; using existing result")
        return orch._report

    try:
        await orch.dispatch_summary(intent, endpoints, findings, security_profile)
    except BudgetExceededError:
        raise
    except Exception as exc:  # noqa: BLE001
        log.warning("summary before report failed (non-blocking): %s", exc)

    vulns = orch._findings_to_vuln_dicts(findings, endpoints)
    task = {"id": orch.task_id, "report_template_id": None, **intent.to_task_params()}
    factory = orch._report_factory or orch._default_report_factory
    report_agent = factory(
        llm=orch.llm,
        task_id=orch.task_id,
        config=orch.config,
        limits=orch._task_limits("report", intent),
        cancel_callback=orch.cancel_callback,
        run_recorder=getattr(orch, "_run_recorder", None),
    )
    if hasattr(report_agent, "generate_from_db"):
        try:
            output = await report_agent.generate_from_db(
                orch.task_id,
                orch._report_templates,
            )
        except BudgetExceededError:
            raise
        except Exception as exc:  # noqa: BLE001
            log.warning("DB-driven report failed, falling back: %s", exc)
            output = await report_agent.generate_from_db_data(
                task,
                endpoints,
                vulns,
                security_profile,
                orch._report_templates,
            )
    else:
        output = await report_agent.generate_from_db_data(
            task,
            endpoints,
            vulns,
            security_profile,
            orch._report_templates,
        )

    if output is None:
        orch._result.add_error("report", "no usable template or render failed")
        from core.agent_contract import contract_error
        from orchestration.support.artifacts import upsert_agent_artifact
        await upsert_agent_artifact(
            task_id=orch.task_id,
            phase="report",
            agent="report",
            artifact_type="report",
            artifact_key="default",
            status="failed",
            errors=[contract_error(
                "report_render_failed",
                "no usable template or render failed",
                recoverable=True,
                retry_suggestion="check report_template_id/default template body",
                source="report_agent",
            )],
            next_action="manual_review",
        )
    else:
        try:
            await orch._persist_report(output)
        except Exception as exc:  # noqa: BLE001
            log.warning("report persistence failed (non-blocking): %s", exc)
    orch._report = output
    orch._progress("report_done", {"has_report": output is not None})
    return output
