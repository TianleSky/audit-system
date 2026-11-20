"""主 Agent — 阶段调度层(编排由 LangGraph 接管)。

Orchestrator 不亲自审计代码;**控制流**统一经 orchestration/graph.py LangGraph 图
(start.py → graph_task_executor),本类提供各阶段的 dispatch_* 方法供图节点调用。

职责:
  1. 意图解析(resolve_intent / _intent_from_task)
  2. 代码准备(prepare_repo)
  3. 阶段方法:dispatch_asset_mapping / dispatch_arch_audit / dispatch_reflection_* / dispatch_audit / dispatch_summary / dispatch_report
  4. 结果聚合(AuditRunResult)

关键设计:
- 子 Agent 失败不终止整体任务:phase_errors 记录后继续(图节点层)
- 任务级 max_iterations/timeout 通过 RoleLimits 传入各子 Agent
- 断点恢复:LangGraph PostgreSQL checkpointer(thread_id=task_id)
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any, Callable

from agents.arch_audit_agent import ArchAuditAgent
from agents.asset_mapping_agent import AssetMappingAgent
from agents.endpoint_auditor import Finding
from agents.recon_common import EndpointData
from agents.reflection_agent import (
    ReflectionAgent,
    ReflectionResult,
    ReflectionTarget,
)
from agents.report_agent import ReportAgent, ReportOutput
from core.agent_base import AgentResult, BaseAgent
from core.config import AgentConfig, RoleLimits, compute_role_limits, get_config
from core.context import ContextManager
from core.errors import AgentCancelledError
from core.handoff import TaskHandoff
from core.intent import AuditIntent, normalize_vuln_types, resolve_intent
from core.llm import LLMClient
from core.llm_monitor import set_call_context, reset_call_context
from core.repo_manager import (
    RepoInfo,
    build_file_tree,
    clone_repo,
    file_tree_summary,
    has_gitnexus_index,
    validate_local_path,
)
from core.runtime_limits import BudgetExceededError
from core.report_renderer import SEED_TEMPLATES
from orchestration.stages.recon import (
    dispatch_arch_audit_stage,
    dispatch_asset_mapping_stage,
    dispatch_gitnexus_index_stage,
)
from orchestration.stages.audit import (
    dispatch_audit_stage,
    reproof_endpoints_stage,
)
from orchestration.stages.reflection import (
    dispatch_reflection_auth_stage,
    dispatch_reflection_vuln_stage,
    reproof_auth_stage,
)
from orchestration.stages.reporting import (
    dispatch_report_stage,
    dispatch_summary_stage,
)
from orchestration.support.converters import (
    endpoints_to_dicts,
    filter_endpoints_for_interface_mode,
    findings_to_vuln_dicts,
    security_profile_to_dict,
)
from orchestration.support.endpoint_state import (
    absorb_agent_endpoints,
    endpoints_for_arch_audit,
)
from orchestration.support.gitnexus_export import export_gitnexus_endpoints
from orchestration.support.reflection_targets import (
    access_control_risk,
    build_auth_reflection_targets,
    build_auth_reproof_targets,
    build_vuln_reflection_targets,
)
from orchestration.support.persistence import (
    build_agent_run_recorder,
    ensure_task_row,
    finish_agent_run,
    persist_report,
    persist_summary,
    start_agent_run,
)
from orchestration.support.review_enrichment import enrich_endpoints_with_review

log = logging.getLogger("audit.main")

# 进度回调:(phase, payload) -> None。供 SSE 层(M11)订阅
ProgressCallback = Callable[[str, dict], None]

# 子 Agent 工厂类型(测试可注入 mock)
AssetFactory = Callable[..., AssetMappingAgent]
ArchFactory = Callable[..., ArchAuditAgent]
AuditRunner = Callable[..., Any]  # async (**audit_params) -> (AgentResult, audit_plan, findings)
ReflectionFactory = Callable[..., ReflectionAgent]
ReportFactory = Callable[..., ReportAgent]


@dataclass
class AuditRunResult:
    """主 Agent 一次完整编排的结果聚合。"""

    success: bool = False
    intent: AuditIntent | None = None
    repo_info: RepoInfo | None = None
    # endpoints 合并后的字典列表(供 ReportAgent 等使用)
    endpoints: list[dict] = field(default_factory=list)
    security_profile: dict | None = None
    audit_plan: dict | None = None
    # (endpoint_id, Finding)
    findings: list[tuple[int, Finding]] = field(default_factory=list)
    reflection_auth: list[ReflectionResult] = field(default_factory=list)
    reflection_vuln: list[ReflectionResult] = field(default_factory=list)
    report: ReportOutput | None = None
    # 漏洞总结 + 组合链攻击分析(主 Agent 汇总阶段产出)
    vuln_summary: str = ""
    chain_attack_analysis: str = ""
    # 各阶段错误(不阻断则继续)
    phase_errors: dict[str, str] = field(default_factory=dict)
    last_phase: str = ""
    error: str = ""

    def add_error(self, phase: str, err: str) -> None:
        self.phase_errors[phase] = err


class Orchestrator(BaseAgent):
    """编排者(Orchestrator)。
    使用方式:
        agent = Orchestrator(llm=..., task_id="t1")
        result: AuditRunResult = await agent.run_full_audit(user_input)  # → LangGraph
    或通过 run() 获得 AgentResult(带整体超时兜底):
        result: AgentResult = await agent.run(user_input)
    """

    def __init__(
        self,
        llm: LLMClient,
        task_id: str,
        config: AgentConfig | None = None,
        limits: RoleLimits | None = None,
        cancel_callback=None,
        tool_executor=None,
        tools: dict | None = None,
        asset_factory: AssetFactory | None = None,
        arch_factory: ArchFactory | None = None,
        audit_runner: AuditRunner | None = None,
        reflection_factory: ReflectionFactory | None = None,
        report_factory: ReportFactory | None = None,
        progress_callback: ProgressCallback | None = None,
        enable_reflection: bool | None = None,
        report_templates: list[dict] | None = None,
    ) -> None:
        cfg = config or get_config()
        ctx = ContextManager()
        ctx.add_system(
            "你是白盒代码审计系统的主 Agent(编排者)。\n"
            "你的职责:意图解析、任务拆分、子 Agent 编排、结果汇总。\n"
            "你不亲自审计代码,而是按需下发资产测绘 / 漏洞审计 / 反思 / 报告生成子 Agent。\n"
            "子 Agent 失败不终止整体任务,记录错误后继续或断点续跑。"
        )
        super().__init__(
            role="main",
            llm=llm,
            context=ctx,
            tools=None,
            tool_executor=tool_executor,
            config=cfg,
            limits=limits or compute_role_limits("main", cfg),
            cancel_callback=cancel_callback,
        )
        self.task_id = task_id
        self._tools = tools
        self._asset_factory = asset_factory
        self._arch_factory = arch_factory
        self._audit_runner = audit_runner
        self._reflection_factory = reflection_factory
        self._report_factory = report_factory
        self._progress_callback = progress_callback
        self._reflection_enabled = (
            enable_reflection if enable_reflection is not None else cfg.enable_reflection
        )
        self._report_templates = report_templates or list(SEED_TEMPLATES.values())

        # 编排过程中的中间状态
        self._result = AuditRunResult()
        self._intent: AuditIntent | None = None
        self._repo_info: RepoInfo | None = None
        self._endpoints: list[dict] = []
        self._security_profile: dict | None = None
        self._audit_plan: dict | None = None
        self._findings: list[tuple[int, Finding]] = []
        self._reflection_auth: list[ReflectionResult] = []
        self._reflection_vuln: list[ReflectionResult] = []
        self._open_disputes: list[dict] = []
        self._report: ReportOutput | None = None
        self._vuln_summary: str = ""
        self._chain_attack_analysis: str = ""
        self._summary_struct: dict = {}
        self._file_tree_summary = ""
        # TaskHandoff per phase: {"recon": TaskHandoff, "audit": TaskHandoff, ...}
        # Replaces implicit in-memory data passing with an explicit contract.
        self._handoffs: dict[str, TaskHandoff] = {}
        # Keep references to sub-agents for trace collection
        self._sub_agents: dict[str, Any] = {}
        # 索引导出或资产测绘已执行时置 True,防止 _hydrate_endpoints 覆盖本轮结果
        self._endpoints_dispatched: bool = False
        # 单接口源码 provider(Phase 3 在 prepare_repo 后初始化)
        self.source_provider = None  # EndpointSourceProvider | None

    # ──── 阶段 1:意图解析 ────

    async def resolve_user_intent(self, user_input: str) -> AuditIntent:
        """意图解析:规则预解析 + LLM 修正。llm 为 None 时仅规则(测试用)。"""
        intent = await resolve_intent(user_input, self.llm)
        self._intent = intent
        self._progress("intent_parsed", {"intent": intent.to_dict()})
        return intent

    def _intent_from_task(self, task: dict) -> AuditIntent:
        """从数据库 task 行直接构建 AuditIntent,不经过 LLM 意图解析。

        Web 前端提交的结构化字段(仓库类型/ToB-ToC/公网/鉴权)是用户明确选择的,
        应当直接使用,不需要 LLM 猜测。
        """
        repo_type = task.get("repo_type", "local")
        repo_path = task.get("repo_path", "")
        raw_ifaces = task.get("target_interfaces")
        if isinstance(raw_ifaces, list):
            target_interfaces = [str(x) for x in raw_ifaces if x]
        elif isinstance(raw_ifaces, str):
            try:
                parsed = json.loads(raw_ifaces)
                target_interfaces = [str(x) for x in parsed if x] if isinstance(parsed, list) else []
            except (json.JSONDecodeError, TypeError):
                target_interfaces = []
        else:
            target_interfaces = []
        vuln_types = normalize_vuln_types(task.get("vuln_types"))
        gw = task.get("gateway_auth", "unknown")
        gateway_auth = gw if gw in ("authenticated", "unauthenticated", "unknown") else "unknown"
        intent = AuditIntent(
            repo_source=repo_type if repo_type in ("local", "git") else "local",
            repo_path=repo_path,
            audit_mode=task.get("audit_mode", "full_project") if task.get("audit_mode") in ("full_project", "interface") else "full_project",
            target_interfaces=target_interfaces,
            vuln_types=vuln_types,
            project_type=task.get("project_type", "toc") if task.get("project_type") in ("tob", "toc") else "toc",
            is_public=bool(task.get("is_public", True)),
            gateway_auth=gateway_auth,
            max_iterations=task.get("max_iterations", 2000),
            timeout_seconds=task.get("timeout_seconds", 7200),
            hard_deadline_seconds=task.get("hard_deadline_seconds", 28800),
            max_endpoints=task.get("max_endpoints", 5000),
            max_llm_calls=task.get("max_llm_calls", 100000),
            max_tool_calls=task.get("max_tool_calls", 500000),
            max_tool_calls_per_endpoint=task.get("max_tool_calls_per_endpoint", 2000),
            max_cost_cents=task.get("max_cost_cents", 500000),
        )
        if "need_report" in task:
            intent.need_report = bool(task["need_report"])
        raw_phases = task.get("phases")
        if isinstance(raw_phases, list) and raw_phases:
            intent.phases = [str(p) for p in raw_phases if p]
        self._intent = intent
        self._progress("intent_parsed", {"intent": intent.to_dict(), "source": "task_fields"})
        return intent

    # ──── 阶段 2:代码准备 ────

    async def _ensure_task_row(self, intent: AuditIntent) -> None:
        """Ensure a tasks row exists for self.task_id (idempotent).

        The web layer (web/app.py create_task) inserts the row before the
        scheduler picks it up. CLI/test entry points (run_trace, run_direct)
        bypass the web layer, so we insert here to satisfy FK constraints
        for endpoints/vulnerabilities/reports/security_profile.
        """
        try:
            await ensure_task_row(self.task_id, intent)
        except Exception as exc:
            log.warning("task row ensure failed (non-blocking): %s", exc)

    async def prepare_repo(self, intent: AuditIntent) -> RepoInfo:
        """代码准备:Git URL 鈫?clone;本地路径 鈫?校验。构建文件树概览。
        不在此触发 gitnexus analyze(由资产测绘 Agent 负责)。
        """
        if intent.repo_source == "git" and intent.repo_path:
            path = await clone_repo(intent.repo_path, intent.repo_branch)
            repo_info = RepoInfo(
                repo_path=str(path),
                repo_type="git",
                repo_name=path.name,
                git_url=intent.repo_path,
                branch=intent.repo_branch,
                is_indexed=has_gitnexus_index(path),
            )
        else:
            resolved = validate_local_path(intent.repo_path)
            repo_info = RepoInfo(
                repo_path=str(resolved),
                repo_type="local",
                repo_name=resolved.name,
                is_indexed=has_gitnexus_index(resolved),
            )

        # 文件树概览(供 LLM 概览,不入库)
        try:
            tree = build_file_tree(repo_info.repo_path)
            self._file_tree_summary = file_tree_summary(tree)
        except Exception as exc:
            log.warning("文件树构建失败: %s", exc)
            self._file_tree_summary = ""

        self._repo_info = repo_info

        # 生产接线:仓库就绪后按解析后的真实路径构建工具集 + 回退执行器,
        # 供下游子 Agent(recon/audit/endpoint_auditor/reflection)读源码 / grep。
        # git 仓库在此才 clone 完成,故必须用 repo_info.repo_path 而非原始输入。
        from core.tools import build_tools, make_tool_executor
        if self._tools is None:
            self._tools = build_tools(repo_info.repo_path)
            log.info("已构建工具集(repo=%s): %s", repo_info.repo_path, list(self._tools.keys()))
        if self.tool_executor is None:
            self.tool_executor = make_tool_executor(self._tools)

        # 单接口源码 provider 接线(方案 §9):仓库就绪后初始化 EndpointSourceProvider,
        # 供 dispatch_audit 阶段逐接口提取 GitNexus 调用链源码。
        from core.endpoint_source import EndpointSourceProvider
        self.source_provider = EndpointSourceProvider(repo_info.repo_path, self.config)

        # 跨服务边界验证接线(任务启动期一次性):扫描 Feign 下游 → group sync 契约链接
        # → 注入 CrossServiceEnricher。全链路失败不阻断任务(降级为无增强模式)。
        if self.config.cross_service_enabled:
            try:
                from core.cross_service import (
                    CrossServiceBootstrap,
                    CrossServiceEnricher,
                )
                bootstrap = CrossServiceBootstrap(self.config)
                group_result = await asyncio.to_thread(
                    bootstrap.run, repo_info.repo_path, self.task_id,
                )
                self.source_provider.cross_enricher = CrossServiceEnricher(
                    group_result, repo_info.repo_path, self.config,
                )
                # 类型闸门:任务限定漏洞类型时传给指纹;未限定(None)=全目录含授权类
                vt = list(intent.vuln_types or [])
                self.source_provider.task_vuln_types = vt or None
                self._progress(
                    "cross_service_bootstrap",
                    {
                        "links": len(group_result.links),
                        "feign_clients": len(group_result.feign_clients),
                        "analyzed": len(group_result.analyzed),
                        "errors": group_result.errors[:10],
                    },
                )
            except Exception as exc:  # noqa: BLE001
                log.warning("跨服务 Bootstrap 异常(降级为无增强,非阻断): %s", exc)

        self._progress(
            "repo_prepared",
            {"repo_path": repo_info.repo_path, "repo_name": repo_info.repo_name,
             "is_indexed": repo_info.is_indexed},
        )
        return repo_info

    # ── 阶段 3a: GitNexus 索引(方案 §五)──

    async def dispatch_gitnexus_index(
        self, intent: AuditIntent, repo_info: RepoInfo
    ) -> "IndexBuildResult":
        """Build GitNexus index and export endpoints when available."""
        return await dispatch_gitnexus_index_stage(self, intent, repo_info)

    # ---- Stage 3b: asset mapping fallback ----
    async def dispatch_asset_mapping(
        self, intent: AuditIntent, repo_info: RepoInfo, *, mode: str = "full_scan"
    ) -> list[dict]:
        """Run asset mapping and absorb discovered endpoints."""
        return await dispatch_asset_mapping_stage(self, intent, repo_info, mode=mode)

    # ---- Stage 3c: architecture audit ----
    async def dispatch_arch_audit(
        self, intent: AuditIntent, repo_info: RepoInfo, *, restricted: bool = False
    ) -> dict | None:
        """Run architecture audit and absorb auth/filter conclusions."""
        return await dispatch_arch_audit_stage(
            self, intent, repo_info, restricted=restricted
        )

    # ---- Asset/architecture agent factories and state absorption ----
    def _task_attrs(self, intent: AuditIntent) -> dict:
        return {
            "is_public": intent.is_public,
            "project_type": intent.project_type,
            "target_interfaces": list(intent.target_interfaces),
        }

    def _make_asset_agent(
        self,
        intent: AuditIntent,
        repo_info: RepoInfo,
        *,
        existing_endpoints: list[EndpointData] | None = None,
    ) -> AssetMappingAgent:
        factory = self._asset_factory or self._default_asset_factory
        return factory(
            llm=self.llm,
            task_id=self.task_id,
            repo_path=repo_info.repo_path,
            repo_name=repo_info.repo_name,
            tool_executor=self.tool_executor,
            tools=self._tools,
            config=self.config,
            limits=self._task_limits("asset_mapping", intent),
            cancel_callback=self.cancel_callback,
            task_attrs=self._task_attrs(intent),
            existing_endpoints=existing_endpoints,
            run_recorder=self._run_recorder,
        )

    def _make_arch_agent(self, intent: AuditIntent, repo_info: RepoInfo) -> ArchAuditAgent:
        factory = self._arch_factory or self._default_arch_factory
        return factory(
            llm=self.llm,
            task_id=self.task_id,
            repo_path=repo_info.repo_path,
            repo_name=repo_info.repo_name,
            tool_executor=self.tool_executor,
            tools=self._tools,
            config=self.config,
            limits=self._task_limits("arch_audit", intent),
            cancel_callback=self.cancel_callback,
            task_attrs=self._task_attrs(intent),
            run_recorder=self._run_recorder,
        )

    async def _export_gitnexus_endpoints(
        self, repo_info: RepoInfo, intent: AuditIntent
    ) -> bool:
        """索引成功时由调度层直接导出 GitNexus 接口并入库。"""
        try:
            result = await export_gitnexus_endpoints(self.task_id, repo_info, intent)
            if result is None:
                return False
            self._endpoints = result.endpoints
            log.info(
                "GitNexus export returned %d endpoints(task=%s)",
                result.discovered_count,
                self.task_id,
            )
            return True
        except Exception as exc:  # noqa: BLE001
            log.warning("GitNexus 接口导出失败: %s", exc)
            return False

    async def _ensure_endpoints_for_arch_audit(self) -> list[EndpointData]:
        """架构审计前确保拿到完整接口列表(内存优先;续跑时由 _hydrate 已填充)。"""
        return endpoints_for_arch_audit(self._endpoints)

    def _absorb_asset_endpoints(
        self, asset: AssetMappingAgent, intent: AuditIntent
    ) -> None:
        """把 AssetMappingAgent 的 endpoints + DB id 映射合并进 Orchestrator 状态。"""
        self._endpoints = absorb_agent_endpoints(
            asset.endpoints,
            getattr(asset, "endpoint_id_map", {}) or {},
            intent,
        )

    def _absorb_asset_endpoints_from_arch(
        self, arch: ArchAuditAgent, intent: AuditIntent
    ) -> None:
        """架构审计回写 auth_* 后刷新 Orchestrator endpoints。"""
        self._endpoints = absorb_agent_endpoints(
            arch.endpoints,
            getattr(arch, "endpoint_id_map", {}) or {},
            intent,
        )

    # ──── 阶段 4:反思(auth + filter) ────

    async def dispatch_reflection_auth(
        self, endpoints: list[dict], security_profile: dict | None
    ) -> list[ReflectionResult]:
        """Run auth/filter reflection."""
        return await dispatch_reflection_auth_stage(self, endpoints, security_profile)

    # ---- Stage 5: vulnerability audit ----
    async def dispatch_audit(
        self,
        endpoints: list[dict],
        intent: AuditIntent,
    ) -> list[tuple[int, Finding]]:
        """Run vulnerability audit."""
        return await dispatch_audit_stage(self, endpoints, intent)

    # ---- Stage 6: vulnerability reflection ----
    async def dispatch_reflection_vuln(
        self,
        findings: list[tuple[int, Finding]],
        endpoints: list[dict],
        audit_plan: dict | None,
    ) -> list[ReflectionResult]:
        """Run vulnerability reflection."""
        return await dispatch_reflection_vuln_stage(
            self, findings, endpoints, audit_plan
        )

    async def reproof_endpoints(
        self, endpoint_ids: list[int], reason: str, dispute_round: int,
    ) -> list[ReflectionResult]:
        """Re-run endpoint audit for disputed endpoints."""
        return await reproof_endpoints_stage(self, endpoint_ids, reason, dispute_round)

    async def reproof_auth(
        self, endpoint_ids: list[int], dispute_round: int,
    ) -> list[ReflectionResult]:
        """Re-run auth reflection for disputed endpoints."""
        return await reproof_auth_stage(self, endpoint_ids, dispute_round)

    async def dispatch_summary(
        self,
        intent: AuditIntent,
        endpoints: list[dict],
        findings: list[tuple[int, Finding]],
        security_profile: dict | None,
    ) -> tuple[str, str]:
        """Run vulnerability summary and chain analysis."""
        return await dispatch_summary_stage(
            self, intent, endpoints, findings, security_profile
        )

    async def _persist_summary(self) -> None:
        """Store vuln_summary + chain_attack_analysis + 结构化 summary 到 tasks.audit_plan JSONB。"""
        await persist_summary(
            self.task_id,
            self._vuln_summary,
            self._chain_attack_analysis,
            self._summary_struct,
        )
        log.info("Summary persisted: task=%s", self.task_id)

    # ---- Stage: Report ----

    # ──── 阶段 7:报告生成 ────

    async def dispatch_report(
        self,
        intent: AuditIntent,
        endpoints: list[dict],
        findings: list[tuple[int, Finding]],
        security_profile: dict | None,
    ) -> ReportOutput | None:
        """Generate the final report."""
        return await dispatch_report_stage(
            self, intent, endpoints, findings, security_profile
        )

    async def _persist_report(self, output: ReportOutput) -> None:
        """把报告写入 reports 表。"""
        await persist_report(self.task_id, output)
        log.info("报告持久化: task=%s format=%s", self.task_id, output.format)

    # ── 编排入口(LangGraph 唯一路径)──

    async def _start_agent_run(self, role: str) -> int | None:
        """Insert an agent_runs row and return its id."""
        try:
            return await start_agent_run(self.task_id, role)
        except Exception as exc:
            log.warning("Failed to start agent_run for %s: %s", role, exc)
            return None

    async def _finish_agent_run(self, run_id: int | None, status: str, error: str = "") -> None:
        """Update an agent_runs row to terminal status."""
        if run_id is None:
            return
        try:
            await finish_agent_run(run_id, status, error)
        except Exception as exc:
            log.warning("Failed to finish agent_run %s: %s", run_id, exc)

    def _reset_run_state(self) -> None:
        """新一轮 LangGraph 运行前清空实例上的阶段中间态。"""
        self._result = AuditRunResult()
        self._handoffs = {}
        self._endpoints = []
        self._security_profile = None
        self._audit_plan = None
        self._findings = []
        self._reflection_auth = []
        self._reflection_vuln = []
        self._open_disputes = []
        self._report = None
        self._vuln_summary = ""
        self._chain_attack_analysis = ""
        self._summary_struct = {}
        self._endpoints_dispatched = False

    def _task_dict_from_intent(self, intent: AuditIntent) -> dict:
        """把 AuditIntent 转为 LangGraph initial_state 所需的 task 行。"""
        return {
            "id": self.task_id,
            **intent.to_task_params(),
            "target_interfaces": list(intent.target_interfaces),
            "gateway_auth": intent.gateway_auth,
            "need_report": intent.need_report,
            "phases": list(intent.phases),
        }

    def _audit_result_from_graph(self, graph_result, intent: AuditIntent) -> AuditRunResult:
        """GraphAuditResult + Orchestrator 实例状态 → AuditRunResult。"""
        last_phase = graph_result.current_phase or ""
        if not last_phase and graph_result.completed_phases:
            last_phase = graph_result.completed_phases[-1]
        # 与旧 imperative 语义对齐:report 阶段完成时 last_phase=report
        if graph_result.success and "report" in (graph_result.completed_phases or []):
            last_phase = "report"
        elif graph_result.cancelled and last_phase in ("preparing", "intent"):
            last_phase = "preparing"
        error = graph_result.error
        if graph_result.cancelled and not error:
            error = "cancelled"
        return AuditRunResult(
            success=graph_result.success,
            intent=intent,
            repo_info=self._repo_info,
            endpoints=list(self._endpoints),
            security_profile=self._security_profile,
            audit_plan=self._audit_plan,
            findings=list(self._findings),
            reflection_auth=list(self._reflection_auth),
            reflection_vuln=list(self._reflection_vuln),
            report=self._report,
            vuln_summary=self._vuln_summary,
            chain_attack_analysis=self._chain_attack_analysis,
            phase_errors=dict(graph_result.phase_errors or {}),
            last_phase=last_phase,
            error=error if not graph_result.success else "",
        )

    async def _run_via_graph(self, task: dict, intent: AuditIntent) -> AuditRunResult:
        """经 LangGraph 图执行一次审计(内部统一入口)。"""
        from orchestration.executor import graph_task_executor

        self._reset_run_state()
        self._intent = intent
        self._apply_task_limits(intent)
        graph_result = await graph_task_executor(
            task=task,
            llm=self.llm,
            cancel_callback=self.cancel_callback,
            progress_callback=self._progress_callback,
            orchestrator=self,
        )
        return self._audit_result_from_graph(graph_result, intent)

    async def run_by_phases(self, user_input: str | dict, phases: list[str] | None = None) -> AuditRunResult:
        """按 phases 子集运行审计流水线(经 LangGraph 条件边跳过未选阶段)。

        Supported phase names:
          "recon", "reflection_auth", "audit", "reflection_vuln", "summary", "report"
        """
        token = set_call_context(task_id=self.task_id)
        try:
            if isinstance(user_input, dict):
                task = dict(user_input)
                if "id" not in task:
                    task["id"] = self.task_id
                intent = self._intent_from_task(task)
            else:
                intent = await self.resolve_user_intent(user_input)
                await self._ensure_task_row(intent)
                task = self._task_dict_from_intent(intent)
            if phases:
                intent.phases = list(phases)
                task["phases"] = list(phases)
            return await self._run_via_graph(task, intent)
        finally:
            reset_call_context(token)

    async def run_full_audit(self, user_input: str | dict) -> AuditRunResult:
        """Run the full audit pipeline via LangGraph (all intent.phases)."""
        token = set_call_context(task_id=self.task_id)
        try:
            if isinstance(user_input, dict):
                task = dict(user_input)
                if "id" not in task:
                    task["id"] = self.task_id
                intent = self._intent_from_task(task)
            else:
                intent = await self.resolve_user_intent(user_input)
                await self._ensure_task_row(intent)
                task = self._task_dict_from_intent(intent)
            return await self._run_via_graph(task, intent)
        finally:
            reset_call_context(token)

    async def run(self, user_input: str) -> AgentResult:
        """带整体超时兜底的入口,返回 AgentResult(LangGraph 编排)。"""
        try:
            run_result = await asyncio.wait_for(
                self.run_full_audit(user_input),
                timeout=self.timeout,
            )
        except asyncio.TimeoutError:
            log.error("主 Agent 超时(%ss)", self.timeout)
            return AgentResult(
                success=False,
                error=f"主 Agent 超时({self.timeout}s)",
                termination_reason="timeout",
            )
        except AgentCancelledError:
            return AgentResult(
                success=False, error="cancelled", termination_reason="cancelled"
            )
        return AgentResult(
            success=run_result.success,
            final_answer=run_result.error
            or f"审计完成: {len(run_result.findings)} 个发现, {len(run_result.endpoints)} 个接口",
            termination_reason="orchestration_complete"
            if run_result.success
            else "orchestration_error",
        )

    # -------------------------------------------------------------------------
    # LEGACY imperative 编排 (_run_phases) 已移除。
    # 原先 if "recon" in phases 顺序控制已由 orchestration/graph.py LangGraph 图替代;
    # 各阶段业务逻辑仍在本类 dispatch_* 中,由 orchestration/nodes.py 图节点调用。
    # -------------------------------------------------------------------------

    # ──── 辅助:数据转换 ────

    def _endpoints_to_dicts(self, endpoints: list[EndpointData]) -> list[dict]:
        """EndpointData → dict(供 ReportAgent 等)。分配合成 id(入库时重映射)。"""
        return endpoints_to_dicts(endpoints)

    def _security_profile_to_dict(self, sp) -> dict | None:
        return security_profile_to_dict(sp)

    def _filter_endpoints_for_interface_mode(
        self, endpoints: list[dict], intent: AuditIntent
    ) -> list[dict]:
        """接口审计模式:只保留 target_interfaces 命中的接口。"""
        return filter_endpoints_for_interface_mode(endpoints, intent)

    def _build_auth_reflection_targets(
        self, endpoints: list[dict], security_profile: dict | None
    ) -> list[ReflectionTarget]:
        """构建 auth + filter 反思目标。
        auth:只反思全局鉴权结论(鉴权机制识别/生效判定/URL覆盖),不逐接口。
        filter:security_profile 整体(若存在)。
        """
        return build_auth_reflection_targets(endpoints, security_profile)

    def _build_auth_reproof_targets(
        self, endpoints: list[dict],
    ) -> list[ReflectionTarget]:
        """争议复验专用:对指定接口逐个构建 auth 反思目标(保留逐接口能力)。"""
        return build_auth_reproof_targets(endpoints)

    def _build_vuln_reflection_targets(
        self, findings: list[tuple[int, Finding]], endpoints: list[dict],
        *, is_public: bool = True,
    ) -> list[ReflectionTarget]:
        return build_vuln_reflection_targets(findings, endpoints, is_public=is_public)

    def _access_control_risk(self, ep: dict, is_public: bool) -> bool:
        return access_control_risk(ep, is_public)

    async def _enrich_endpoints_with_review(self) -> None:
        """从 DB 回填 endpoints 的复审字段(auth_effective/auth_bypass_risk),供访问控制风险终审。

        阶段1 复审(reflection_auth)把鉴权有效性写入 DB;阶段2 终审前回填到内存,
        使"鉴权无效/可绕过"接口能被纳入访问控制风险终审。失败非阻断。
        """
        try:
            await enrich_endpoints_with_review(self.task_id, self._endpoints)
        except Exception as exc:  # noqa: BLE001
            log.warning("回填复审字段失败(非阻断): %s", exc)

    def _findings_to_vuln_dicts(
        self, findings: list[tuple[int, Finding]], endpoints: list[dict]
    ) -> list[dict]:
        return findings_to_vuln_dicts(findings, endpoints)

    # ──── 辅助：任务级 RoleLimits + 子 Agent 构造 ────

    @property
    def _run_recorder(self):
        """agent_runs 记账器(懒构造,注入各子 Agent)。"""
        cached = self.__dict__.get("_run_recorder_cached")
        if cached is None:
            cached = build_agent_run_recorder(self.task_id)
            self._run_recorder_cached = cached
        return cached

    def _task_limits(self, role: str, intent: AuditIntent | None = None) -> RoleLimits:
        """按任务 max_iterations/timeout_seconds 缩放各 Agent 轮数与超时。"""
        src = intent or self._intent
        task_max_iter = getattr(src, "max_iterations", None) if src else None
        task_timeout = getattr(src, "timeout_seconds", None) if src else None
        return compute_role_limits(
            role, self.config, task_max_iter, task_timeout,
        )

    def _apply_task_limits(self, intent: AuditIntent) -> None:
        """把任务级预算同步到 Orchestrator 主 Agent limits。"""
        self.limits = self._task_limits("main", intent)

    def _make_reflection_agent(self, intent: AuditIntent | None = None) -> ReflectionAgent:
        """构造反思 Agent(每阶段新建,避免上下文污染)。"""
        factory = self._reflection_factory or self._default_reflection_factory
        return factory(
            llm=self.llm,
            tool_executor=self.tool_executor,
            tools=self._tools,
            config=self.config,
            limits=self._task_limits("reflection", intent),
            cancel_callback=self.cancel_callback,
            task_id=self.task_id,
            run_recorder=self._run_recorder,
        )

    def _default_asset_factory(self, **kwargs) -> AssetMappingAgent:
        return AssetMappingAgent(**kwargs)

    def _default_arch_factory(self, **kwargs) -> ArchAuditAgent:
        return ArchAuditAgent(**kwargs)

    def _default_reflection_factory(self, **kwargs) -> ReflectionAgent:
        return ReflectionAgent(**kwargs)

    def _default_report_factory(self, **kwargs) -> ReportAgent:
        return ReportAgent(**kwargs)

    def _progress(self, phase: str, payload: dict) -> None:
        if self._progress_callback:
            try:
                self._progress_callback(phase, payload)
            except Exception as exc:
                log.warning("进度回调异常: %s", exc)
