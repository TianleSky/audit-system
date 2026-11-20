"""报告生成 Agent。

对应文档 §6.5 + §13.5。读数据库汇总,按自定义模板渲染,多格式导出。

流程:
  1. 选模板(tasks.report_template_id → enabled=true → 失败回退 is_default=true)
  2. 查 endpoints + vulnerabilities + security_profile
  3. 组装 report_context
  4. Jinja2 渲染
  5. 写入 reports 表 + 可选导出文件

模板热更新:WebUI 保存后立即生效,下次生成报告即用新模板,无需重启。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

from core.agent_base import BaseAgent, RunRecorder
from core.config import AgentConfig, RoleLimits, get_config
from core.context import ContextManager
from core.llm import LLMClient
from core.report_renderer import (
    build_report_context,
    render_template,
)

log = logging.getLogger("audit.report_agent")


@dataclass
class ReportOutput:
    """报告生成结果。"""

    content: str
    format: str
    template_id: int | None = None
    template_key: str = ""


def select_template(
    templates: list[dict],
    task_template_id: int | None = None,
) -> dict | None:
    """选模板逻辑(文档 §5 D8)。

    tasks.report_template_id → 查 enabled=true → 失败回退 is_default=true → 仍失败返回 None。
    """
    if not templates:
        return None
    # 1. 任务绑定的模板
    if task_template_id:
        for t in templates:
            if t.get("id") == task_template_id and t.get("enabled", True):
                return t
    # 2. 回退默认模板
    for t in templates:
        if t.get("is_default") and t.get("enabled", True):
            return t
    # 3. 任意启用的
    for t in templates:
        if t.get("enabled", True):
            return t
    return None


class ReportAgent(BaseAgent):
    """报告生成 Agent。

    读数据库汇总,按模板渲染,写 reports 表。
    子 Agent 独立工作场景:用户已有结果,只要出报告。
    """

    def __init__(
        self,
        llm: LLMClient,
        task_id: str,
        config: AgentConfig | None = None,
        limits: RoleLimits | None = None,
        cancel_callback=None,
        run_recorder: RunRecorder | None = None,
    ) -> None:
        ctx = ContextManager()
        ctx.add_system(
            "你是白盒代码审计流水线的报告生成 Agent。\n"
            "职责:读取已有审计数据(接口主表/漏洞结果表/鉴权结论/review_log/争议单/项目概览),"
            "组装报告上下文,并按模板渲染最终报告。\n"
            "纪律:当前阶段只生成报告;不重新判定漏洞真假、不覆盖复审的证据裁决,"
            "也不生成业务风险打分或结构化推修项。"
        )
        super().__init__(
            role="report",
            llm=llm,
            context=ctx,
            tools=None,
            tool_executor=None,
            config=config,
            limits=limits or _default_limits(config),
            cancel_callback=cancel_callback,
            task_id=task_id,
            run_recorder=run_recorder,
        )
        self.task_id = task_id

    async def generate(
        self,
        task: dict,
        endpoints: list[dict],
        vulnerabilities: list[dict],
        security_profile: dict | None = None,
        template: dict | None = None,
    ) -> ReportOutput | None:
        """生成报告。

        Args:
            task: tasks 表数据(含 report_template_id)
            endpoints: endpoints 表数据
            vulnerabilities: vulnerabilities 表数据
            security_profile: security_profile 表数据
            template: 选定的模板(含 body/format),None 时由调用方选好传入
        Returns:
            ReportOutput 或 None(模板缺失时)
        """
        if not template or not template.get("body"):
            log.error("报告模板缺失,无法生成报告")
            return None

        # 组装 report_context
        context = build_report_context(
            task=task,
            endpoints=endpoints,
            vulnerabilities=vulnerabilities,
            security_profile=security_profile,
        )

        # 渲染
        try:
            content = render_template(template["body"], context)
        except Exception as exc:
            log.error("模板渲染失败: %s", exc)
            return None

        fmt = template.get("format", "markdown")
        return ReportOutput(
            content=content,
            format=fmt,
            template_id=template.get("id"),
            template_key=template.get("template_key", ""),
        )

    async def generate_from_db_data(
        self,
        task: dict,
        endpoints: list[dict],
        vulnerabilities: list[dict],
        security_profile: dict | None,
        templates: list[dict],
    ) -> ReportOutput | None:
        """从数据库数据生成报告(含模板选择)。"""
        template = select_template(templates, task.get("report_template_id"))
        if not template:
            log.error("无可用报告模板")
            return None
        return await self.generate(task, endpoints, vulnerabilities, security_profile, template)

    async def generate_from_db(self, task_id: str, templates: list[dict]) -> "ReportOutput | None":
        """DB 驱动报告生成入口(带 agent_runs 记账)。"""
        return await self._recorded(self._generate_from_db_impl(task_id, templates))

    async def _generate_from_db_impl(self, task_id: str, templates: list[dict]) -> "ReportOutput | None":
        """Read all audit data from DB by task_id and generate the final report.

        Reads: tasks (with vuln_summary + chain_attack_analysis from audit_plan JSONB),
        endpoints, vulnerabilities, security_profile.
        """
        import json as _json
        from db.session import session_scope
        from sqlalchemy import text

        def _decode_json(value):
            if isinstance(value, str):
                try:
                    return _json.loads(value)
                except (_json.JSONDecodeError, TypeError):
                    return value
            return value
        
        async with session_scope() as session:
            # Load task
            task_row = (await session.execute(text(
                "SELECT id, repo_path, audit_mode, project_type, is_public, has_auth, "
                "gateway_auth, audit_plan, report_template_id FROM tasks WHERE id = :tid"
            ), {"tid": task_id})).first()
            if not task_row:
                log.error("Task %s not found", task_id)
                return None
            audit_plan = task_row[7]
            if isinstance(audit_plan, str):
                try:
                    audit_plan = _json.loads(audit_plan)
                except (_json.JSONDecodeError, TypeError):
                    audit_plan = {}
            task = {
                "id": task_row[0],
                "repo_path": task_row[1],
                "audit_mode": task_row[2],
                "project_type": task_row[3],
                "is_public": task_row[4],
                "has_auth": task_row[5],
                "gateway_auth": str(task_row[6]) if task_row[6] is not None else "unknown",
                "audit_plan": audit_plan or {},
                "report_template_id": task_row[8],
                "vuln_summary": (audit_plan or {}).get("vuln_summary", ""),
                "chain_attack_analysis": (audit_plan or {}).get("chain_attack_analysis", ""),
                "summary": (audit_plan or {}).get("summary", {}),
            }

            # Load endpoints
            ep_rows = (await session.execute(text(
                "SELECT id, http_method, path, controller, function_name, "
                "file_path, start_line, end_line, "
                "auth_status, auth_type, auth_methods, auth_evidence, "
                "inputs, outputs, description, "
                "auth_effective, auth_bypass_risk, auth_review_status, "
                "max_final_risk_level, has_confirmed_vulnerability, "
                "has_sensitive_data_leak, has_access_control_risk, "
                "has_quality_issue, final_review_status, final_review_summary "
                "FROM endpoints WHERE task_id = :tid ORDER BY id"
            ), {"tid": task_id})).fetchall()
            endpoints = []
            for r in ep_rows:
                ep = {
                    "id": r[0], "http_method": r[1], "path": r[2],
                    "controller": r[3], "function_name": r[4],
                    "file_path": r[5] or "",
                    "start_line": r[6],
                    "end_line": r[7],
                    "auth_status": r[8], "auth_type": r[9],
                    "auth_methods": r[10] if r[10] else [],
                    "auth_evidence": r[11],
                    "inputs": r[12] if r[12] else [],
                    "outputs": r[13],
                    "description": r[14] or "",
                    "auth_effective": r[15],
                    "auth_bypass_risk": r[16] or False,
                    "auth_review_status": r[17],
                    "max_final_risk_level": r[18],
                    "has_confirmed_vulnerability": r[19] or False,
                    "has_sensitive_data_leak": r[20] or False,
                    "has_access_control_risk": r[21] or False,
                    "has_quality_issue": r[22] or False,
                    "final_review_status": r[23],
                    "final_review_summary": r[24] or "",
                }
                for k in ("auth_methods", "auth_evidence", "inputs", "outputs"):
                    ep[k] = _decode_json(ep[k])
                endpoints.append(ep)

            # Load vulnerabilities
            vuln_rows = (await session.execute(text(
                "SELECT id, endpoint_id, vuln_type, severity, vuln_name, "
                "business_description, description, proof, exploit_conditions, poc, "
                "fix_suggestion, evidence, status, "
                "reflection_status, reflection_feedback, "
                "final_severity, original_severity, evidence_grade, maturity, "
                "sensitive_data_impact, business_impact, "
                "risk_adjustment_reason, risk_adjustment_evidence, "
                "quality_issue_flag, quality_issue_reason, reflection_verdict, "
                "tp_confidence, fp_confidence, false_positive_reason, confidence_breakdown "
                "FROM vulnerabilities WHERE task_id = :tid ORDER BY severity"
            ), {"tid": task_id})).fetchall()
            vulns = []
            for r in vuln_rows:
                proof = _decode_json(r[7])
                ev = _decode_json(r[11])
                # Merge endpoint info into vuln dict
                ep = next((e for e in endpoints if e["id"] == r[1]), {})
                rf = _decode_json(r[14])
                risk_evidence = _decode_json(r[22])
                confidence_breakdown = _decode_json(r[29])
                vulns.append({
                    "id": r[0], "endpoint_id": r[1],
                    "method": ep.get("http_method", ""),
                    "path": ep.get("path", ""),
                    "vuln_type": r[2], "severity": r[3],
                    "vuln_name": r[4] or r[2],
                    "business_description": r[5] or "",
                    "description": r[6] or "",
                    "proof": proof or [],
                    "exploit_conditions": r[8] or "",
                    "poc": r[9] or "",
                    "fix_suggestion": r[10] or "",
                    "evidence": ev or [], "status": r[12],
                    "reflection_status": r[13],
                    "reflection_feedback": rf,
                    "final_severity": r[15],
                    "original_severity": r[16],
                    "evidence_grade": r[17],
                    "maturity": r[18] or "stable",
                    "sensitive_data_impact": r[19] or False,
                    "business_impact": r[20] or "",
                    "risk_adjustment_reason": r[21] or "",
                    "risk_adjustment_evidence": risk_evidence or [],
                    "quality_issue_flag": r[23] or False,
                    "quality_issue_reason": r[24] or "",
                    "reflection_verdict": r[25],
                    "tp_confidence": r[26] or 0,
                    "fp_confidence": r[27] or 0,
                    "false_positive_reason": r[28] or "",
                    "confidence_breakdown": confidence_breakdown or {},
                })

            # Load security_profile
            sp_row = (await session.execute(text(
                "SELECT auth_framework, auth_mechanism, tech_stack, "
                "has_global_input_filter, has_global_output_filter, "
                "input_filter_conclusion, output_filter_conclusion, summary "
                "FROM security_profile WHERE task_id = :tid"
            ), {"tid": task_id})).first()
            sp = None
            if sp_row:
                sp = {
                    "auth_framework": sp_row[0] or "",
                    "auth_mechanism": sp_row[1] or "",
                    "tech_stack": sp_row[2] if sp_row[2] else [],
                    "has_global_input_filter": sp_row[3],
                    "has_global_output_filter": sp_row[4],
                    "input_filter_conclusion": sp_row[5],
                    "output_filter_conclusion": sp_row[6],
                    "summary": sp_row[7] or "",
                }
                for k in ("tech_stack", "input_filter_conclusion", "output_filter_conclusion"):
                    v = sp[k]
                    if isinstance(v, str):
                        try:
                            sp[k] = _json.loads(v)
                        except (_json.JSONDecodeError, TypeError):
                            pass

        audit_task_stats = {"counts": {}, "failed": []}
        try:
            async with session_scope() as session:
                rows = (await session.execute(text(
                    "SELECT status, COUNT(*) FROM endpoint_audit_task WHERE task_id=:t GROUP BY status"
                ), {"t": task_id})).fetchall()
                audit_task_stats["counts"] = {r[0]: int(r[1]) for r in rows}
                frows = (await session.execute(text(
                    "SELECT endpoint_id, error FROM endpoint_audit_task "
                    "WHERE task_id=:t AND status IN ('failed','pending','running','retrying') "
                    "ORDER BY endpoint_id"
                ), {"t": task_id})).fetchall()
                ep_path = {e["id"]: e.get("path", "") for e in endpoints}
                audit_task_stats["failed"] = [
                    {"endpoint_id": fr[0], "path": ep_path.get(fr[0], ""), "error": fr[1] or ""}
                    for fr in frows
                ]
        except Exception as exc:
            log.warning("加载 endpoint_audit_task 统计失败(非阻断): %s", exc)
        task["audit_task_stats"] = audit_task_stats

        # report_finding / business risk scoring is intentionally deferred.
        # The report stage currently only renders existing audit data.
        task["report_findings"] = []

        try:
            async with session_scope() as session:
                ov_row = (await session.execute(text(
                    "SELECT project_type_desc, business_domain, summary "
                    "FROM project_overview WHERE task_id = :t"
                ), {"t": task_id})).first()
                task["overview"] = (
                    {"project_type_desc": ov_row[0], "business_domain": ov_row[1], "summary": ov_row[2]}
                    if ov_row else {}
                )

                drows = (await session.execute(text(
                    "SELECT dispute_id, target_type, endpoint_id, conflict_type, "
                    "required_action, status, final_resolution "
                    "FROM dispute_case WHERE task_id = :t "
                    "AND status IN ('open','resolving','manual_review') "
                    "ORDER BY created_at"
                ), {"t": task_id})).fetchall()
                task["disputes"] = [
                    {
                        "dispute_id": dr[0], "target_type": dr[1], "endpoint_id": dr[2],
                        "conflict_type": dr[3], "required_action": dr[4], "status": dr[5],
                        "final_resolution": dr[6],
                    }
                    for dr in drows
                ]
        except Exception as exc:
            log.warning("加载概览/争议失败(非阻断): %s", exc)
            task.setdefault("overview", {})
            task.setdefault("disputes", [])

        log.info("Report data loaded from DB: %d endpoints, %d vulns, sp=%s",
                 len(endpoints), len(vulns), bool(sp))
        return await self.generate_from_db_data(task, endpoints, vulns, sp, templates)

    def export_to_file(self, output: ReportOutput, dir_path: str = "data/tasks") -> str:
        """导出报告到文件。返回文件路径。"""
        ext = {"markdown": "md", "html": "html", "json": "json"}.get(output.format, "md")
        d = Path(dir_path) / self.task_id
        d.mkdir(parents=True, exist_ok=True)
        fname = f"report.{ext}"
        fpath = d / fname
        fpath.write_text(output.content, encoding="utf-8")
        log.info("报告导出: %s", fpath)
        return str(fpath)


def report_insert_sql() -> str:
    """reports 表插入 SQL。"""
    return """
    INSERT INTO reports (task_id, template_id, format, content)
    VALUES (:task_id, :template_id, :format, :content)
    """


def report_cleanup_sql() -> str:
    """重跑前清理旧报告(文档 §5:report_running 失败重跑先 DELETE)。"""
    return "DELETE FROM reports WHERE task_id = :task_id AND template_id = :template_id"


def _default_limits(config: AgentConfig | None = None) -> RoleLimits:
    from core.config import compute_role_limits
    return compute_role_limits("report", config or get_config())
