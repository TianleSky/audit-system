"""LangGraph 图节点(接线到现有 Orchestrator 阶段方法)。

迁移策略(低风险):
- **控制流**交给 LangGraph:阶段顺序、条件跳过、checkpoint/断点恢复。
- **实际工作**复用现有 `Orchestrator.dispatch_*` 方法(它们已实现子 Agent 调度、DB 持久化、
  progress 事件),不重写审计逻辑。
- 重量级中间状态(endpoints/security_profile/findings 等)继续存在 Orchestrator 实例上
  (`self._endpoints` 等);图的 AuditState 只保存可序列化的阶段游标与计数,用于恢复。

每个节点:取消检查 → 调用对应阶段 → 记录 completed_phases / phase_errors。
子 Agent 失败不抛出(与原 _run_phases 一致),只记 phase_errors,继续后续阶段。
"""

from __future__ import annotations

import asyncio
import logging

from core.runtime_limits import BudgetExceededError
from orchestration.outcome import is_blocking_phase_error
from orchestration.runtime import get_runtime
from orchestration.state import AuditState

log = logging.getLogger("audit.orchestration")


def _cancelled_update(phase: str) -> dict:
    return {"current_phase": phase, "cancelled": True, "error": "cancelled"}


def _reraise_if_terminal(exc: BaseException) -> None:
    """任务级终止异常必须冒泡(不做阶段隔离):

    - 取消(CancelledError)
    - 任务级预算熔断(BudgetExceededError 且非 per_endpoint):LLM 调用数/成本/墙钟超限,
      整个任务必须停,交由 executor→scheduler 标 stuck。per_endpoint 级的仍按阶段隔离。
    """
    if isinstance(exc, asyncio.CancelledError):
        raise exc
    if isinstance(exc, BudgetExceededError) and not exc.per_endpoint:
        raise exc



def _raise_if_budget_exceeded(rt) -> None:
    """If the runtime limits indicate budget exhaustion, raise BudgetExceededError
    instead of letting the node return _cancelled_update (which would mislabel
    the task as user-cancelled)."""
    limits = getattr(rt, "runtime_limits", None)
    if limits is not None and limits.terminated_reason:
        raise BudgetExceededError(
            limits.terminated_reason,
            getattr(limits, "last_terminate_detail", ""),
        )

def _ensure_tools(main) -> None:
    """断点恢复:node_prepare 被跳过时,Orchestrator 未构建工具集。

    此处按已知仓库路径补建 tools + tool_executor,保证 audit/reflection 节点
    的子 Agent 在续跑场景下也能读源码 / grep(与 prepare_repo 里的接线一致)。
    """
    # 测试用 FakeMain 可能没有工具接线相关属性,缺失即跳过。
    if not hasattr(main, "_tools"):
        return
    if main._tools is not None:
        return
    repo_path = ""
    if getattr(main, "_repo_info", None):
        repo_path = main._repo_info.repo_path
    elif getattr(main, "_intent", None):
        repo_path = getattr(main._intent, "repo_path", "")
    if not repo_path:
        return
    try:
        from core.tools import build_tools, make_tool_executor
        main._tools = build_tools(repo_path)
        if main.tool_executor is None:
            main.tool_executor = make_tool_executor(main._tools)
        log.info("[resume] 补建工具集(repo=%s): %s", repo_path, list(main._tools.keys()))
    except Exception as exc:  # noqa: BLE001 — 补建失败降级,不阻断
        log.warning("[resume] 补建工具集失败(非阻断): %s", exc)


async def _hydrate_endpoints(main) -> None:
    """断点恢复:若内存 endpoints/security_profile 为空,从 DB(真相源)重新加载。

    崩溃重启后 Orchestrator 是全新实例,recon 节点已完成不会重跑;后续节点需要的上游数据
    必须从 DB 补齐,否则会用空列表继续。
    """
    _ensure_tools(main)
    if getattr(main, "_endpoints_dispatched", False):
        return
    if main._endpoints and main._security_profile is not None:
        return
    from db.repository import load_endpoints, load_security_profile

    try:
        if not main._endpoints:
            eps = await load_endpoints(main.task_id)
            if eps:
                main._endpoints = eps
        if main._security_profile is None:
            sp = await load_security_profile(main.task_id)
            if sp is not None:
                main._security_profile = sp
        if main._endpoints:
            log.info("[resume] 从 DB 恢复 %d 个接口 task=%s", len(main._endpoints), main.task_id)
    except Exception as exc:  # noqa: BLE001 — 恢复失败降级为空,不阻断
        log.warning("[resume] 从 DB 恢复上游数据失败(非阻断): %s", exc)


async def node_intent(state: AuditState) -> dict:
    """意图解析(阶段 0a)。从 DB task 行构建 AuditIntent,存到 Orchestrator 实例。"""
    rt = get_runtime(state["task_id"])
    orch = rt.orchestrator
    task = state.get("task", {})
    intent = orch._intent_from_task(task)
    orch._intent = intent
    # 把 phases / need_report / enable_reflection 提到 state,驱动条件边
    return {
        "current_phase": "intent",
        "completed_phases": ["intent"],
        "phases": list(intent.phases),
        "need_report": bool(getattr(intent, "need_report", True)),
        "enable_reflection": bool(orch._reflection_enabled),
    }


async def node_prepare(state: AuditState) -> dict:
    """代码准备(阶段 1):clone/校验仓库 + 文件树。"""
    rt = get_runtime(state["task_id"])
    if rt.is_cancelled():
        _raise_if_budget_exceeded(rt)
        return _cancelled_update("preparing")
    orch = rt.orchestrator
    await orch._ensure_task_row(orch._intent)
    repo_info = await orch.prepare_repo(orch._intent)
    orch._repo_info = repo_info
    return {"current_phase": "preparing", "completed_phases": ["preparing"]}


async def node_gitnexus_index(state: AuditState) -> dict:
    """GitNexus 索引构建(方案 §五)。

    索引成功 → index_status=success(接口由调度层 GitNexus 导出入库),后续走 asset_mapping completion;
    索引失败 → index_status=failed + require_asset_fallback=True;
              指定接口扫描模式再置 audit_mode_restricted=True(受限审计模式)。
    """
    rt = get_runtime(state["task_id"])
    if rt.is_cancelled():
        _raise_if_budget_exceeded(rt)
        return _cancelled_update("gitnexus_index")
    orch = rt.orchestrator
    intent = orch._intent
    repo_info = orch._repo_info
    audit_mode = getattr(intent, "audit_mode", "full_project")
    try:
        result = await orch.dispatch_gitnexus_index(intent, repo_info)
    except Exception as exc:  # noqa: BLE001
        _reraise_if_terminal(exc)
        log.exception("gitnexus_index 阶段异常")
        return {
            "current_phase": "gitnexus_index",
            "index_status": "failed",
            "index_error": f"{type(exc).__name__}: {exc}",
            "require_asset_fallback": True,
            "audit_mode_restricted": audit_mode == "interface",
            "phase_errors": {"gitnexus_index": f"{type(exc).__name__}: {exc}"},
        }
    update: dict = {
        "current_phase": "gitnexus_index",
        "completed_phases": ["gitnexus_index"],
        "index_error": getattr(result, "error", "") or "",
    }
    if getattr(result, "success", False):
        update["index_status"] = "success"
        update["require_asset_fallback"] = False
        update["audit_mode_restricted"] = False
        update["endpoints_count"] = len(getattr(orch, "_endpoints", []) or [])
    else:
        update["index_status"] = "failed"
        update["require_asset_fallback"] = True
        update["audit_mode_restricted"] = audit_mode == "interface"
    return update


async def node_asset_mapping(state: AuditState) -> dict:
    """资产测绘:索引成功 completion 漏项校验;索引失败 full_scan/restricted 兜底发现。"""
    rt = get_runtime(state["task_id"])
    if rt.is_cancelled():
        _raise_if_budget_exceeded(rt)
        return _cancelled_update("asset_mapping")
    orch = rt.orchestrator
    if state.get("index_status") == "success":
        mode = "completion"
    elif state.get("audit_mode_restricted"):
        mode = "restricted"
    else:
        mode = "full_scan"
    try:
        endpoints = await orch.dispatch_asset_mapping(
            orch._intent, orch._repo_info, mode=mode,
        )
        update: dict = {
            "current_phase": "asset_mapping",
            "completed_phases": ["asset_mapping"],
            "endpoints_count": len(endpoints or []),
        }
        from core.config import get_config
        return update
    except Exception as exc:  # noqa: BLE001
        _reraise_if_terminal(exc)
        log.exception("asset_mapping 阶段异常")
        return {"current_phase": "asset_mapping",
                "phase_errors": {"asset_mapping": f"{type(exc).__name__}: {exc}"}}


async def node_project_overview(state: AuditState) -> dict:
    rt = get_runtime(state["task_id"])
    if rt.is_cancelled():
        _raise_if_budget_exceeded(rt)
        return _cancelled_update("project_overview")
    from core.config import get_config
    if rt.llm is None or not get_config().enable_project_overview or state.get("overview_done"):
        return {"current_phase": "project_overview", "completed_phases": ["project_overview"]}
    orch = rt.orchestrator
    await _hydrate_endpoints(orch)
    try:
        from agents.main_agent import MainAgent, persist_project_overview
        agent = MainAgent(
            llm=rt.llm,
            task_id=state["task_id"],
            config=rt.config or get_config(),
            limits=orch._task_limits("main"),
        )
        result = await agent.run_project_overview(
            intent=getattr(orch, "_intent", None), repo_info=getattr(orch, "_repo_info", None),
            endpoints=orch._endpoints or [], security_profile=getattr(orch, "_security_profile", None),
            file_tree_summary=getattr(orch, "_file_tree_summary", "") or "",
            gitnexus_available=(state.get("index_status") == "success"),
        )
        await persist_project_overview(state["task_id"], result)
        return {"current_phase": "project_overview", "completed_phases": ["project_overview"], "overview_done": True}
    except Exception as exc:  # noqa: BLE001
        _reraise_if_terminal(exc)
        log.exception("project_overview 阶段异常")
        return {"current_phase": "project_overview",
                "phase_errors": {"project_overview": f"{type(exc).__name__}: {exc}"}}


async def node_arch_audit(state: AuditState) -> dict:
    """架构审计(方案 §七/§八):全局鉴权 + 全局过滤,落库 + 安全画像。"""
    rt = get_runtime(state["task_id"])
    if rt.is_cancelled():
        _raise_if_budget_exceeded(rt)
        return _cancelled_update("arch_audit")
    orch = rt.orchestrator
    await _hydrate_endpoints(orch)
    restricted = bool(state.get("audit_mode_restricted"))
    try:
        await orch.dispatch_arch_audit(
            orch._intent, orch._repo_info, restricted=restricted,
        )
        update: dict = {
            "current_phase": "arch_audit",
            "completed_phases": ["arch_audit"],
        }
        from core.config import get_config
        return update
    except Exception as exc:  # noqa: BLE001
        _reraise_if_terminal(exc)
        log.exception("arch_audit 阶段异常")
        return {"current_phase": "arch_audit",
                "phase_errors": {"arch_audit": f"{type(exc).__name__}: {exc}"}}


async def node_reflection_auth(state: AuditState) -> dict:
    """架构后复审(阶段 3):对鉴权/过滤结论二次验证。"""
    rt = get_runtime(state["task_id"])
    if rt.is_cancelled():
        _raise_if_budget_exceeded(rt)
        return _cancelled_update("recon")
    orch = rt.orchestrator
    try:
        await _hydrate_endpoints(orch)
        await orch.dispatch_reflection_auth(orch._endpoints, orch._security_profile)
        return {"current_phase": "reflection_auth", "completed_phases": ["reflection_auth"]}
    except Exception as exc:  # noqa: BLE001
        _reraise_if_terminal(exc)
        log.exception("reflection_auth 阶段异常")
        return {"current_phase": "reflection_auth",
                "phase_errors": {"reflection_auth": f"{type(exc).__name__}: {exc}"}}


async def node_audit(state: AuditState) -> dict:
    """漏洞审计(阶段 4):逐接口 sub-agent,写 vulnerabilities。"""
    rt = get_runtime(state["task_id"])
    if rt.is_cancelled():
        _raise_if_budget_exceeded(rt)
        return _cancelled_update("audit")
    orch = rt.orchestrator
    try:
        await _hydrate_endpoints(orch)
        findings = await orch.dispatch_audit(orch._endpoints, orch._intent)
        result_state = getattr(orch, "_result", None)
        audit_error = (getattr(result_state, "phase_errors", None) or {}).get("audit", "")
        if is_blocking_phase_error(audit_error):
            return {
                "current_phase": "audit",
                "phase_errors": {"audit": audit_error},
                "findings_count": len(findings or []),
            }
        # P7 矛盾仲裁:漏洞描述声称未授权 vs endpoint auth_status=auth → 确定性复核修正。
        # 非阻断:异常仅告警,不影响主流程。
        try:
            from orchestration.support.auth_arbiter import arbitrate_auth_contradictions

            repo_path = getattr(getattr(orch, "_repo_info", None), "repo_path", "") or ""
            await arbitrate_auth_contradictions(state["task_id"], repo_path)
        except Exception as arb_exc:  # noqa: BLE001
            log.warning("auth 仲裁失败(非阻断): %s", arb_exc)
        return {
            "current_phase": "audit",
            "completed_phases": ["audit"],
            "findings_count": len(findings or []),
        }
    except Exception as exc:  # noqa: BLE001
        _reraise_if_terminal(exc)
        log.exception("audit 阶段异常")
        return {"current_phase": "audit", "phase_errors": {"audit": f"{type(exc).__name__}: {exc}"}}


async def node_reflection_vuln(state: AuditState) -> dict:
    """漏洞后终审(阶段 5):逐条 finding 二次验证。"""
    rt = get_runtime(state["task_id"])
    if rt.is_cancelled():
        _raise_if_budget_exceeded(rt)
        return _cancelled_update("audit")
    orch = rt.orchestrator
    try:
        results = await orch.dispatch_reflection_vuln(orch._findings, orch._endpoints, orch._audit_plan)
        # 阶段2:两阶段复审落库 —— 黑板门控 + review_log(append-only)+ 证据完整度
        review_stats = {}
        try:
            from orchestration.review import persist_vuln_reviews
            review_stats = await persist_vuln_reviews(orch.task_id, results or orch._reflection_vuln)
            try:
                from orchestration.support.converters import sync_findings_severity_from_db
                await sync_findings_severity_from_db(orch.task_id, orch._findings)
            except Exception as sync_exc:  # noqa: BLE001
                log.warning("同步终审等级到内存 findings 失败(非阻断): %s", sync_exc)
        except Exception as exc:  # noqa: BLE001 — 落库失败不阻断主流程
            log.warning("漏洞复审落库失败(非阻断): %s", exc)
        return {
            "current_phase": "reflection_vuln",
            "completed_phases": ["reflection_vuln"],
            "review_log": [{"stage": "final_review", "stats": review_stats}] if review_stats else [],
        }
    except Exception as exc:  # noqa: BLE001
        _reraise_if_terminal(exc)
        log.exception("reflection_vuln 阶段异常")
        return {"current_phase": "reflection_vuln",
                "phase_errors": {"reflection_vuln": f"{type(exc).__name__}: {exc}"}}


async def node_dispute_resolve(state: AuditState) -> dict:
    from core.config import get_config
    from orchestration.dispute import create_dispute_cases, resolve_or_escalate

    rt = get_runtime(state["task_id"])
    if rt.is_cancelled():
        _raise_if_budget_exceeded(rt)
        return _cancelled_update("dispute_resolve")
    orch = rt.orchestrator
    cfg = get_config()
    if not cfg.enable_dispute_flow:
        return {"current_phase": "dispute_resolve", "completed_phases": ["dispute_resolve"]}
    round_ = state.get("dispute_round", 0)
    if round_ == 0:
        cases = await create_dispute_cases(state["task_id"], orch._reflection_vuln)
        orch._open_disputes = cases
    working = orch._open_disputes
    plan = await resolve_or_escalate(state["task_id"], working, round_, cfg.max_dispute_rounds)
    orch._open_disputes = plan["open"]
    return {
        "current_phase": "dispute_resolve",
        "completed_phases": ["dispute_resolve"],
        "open_disputes": plan["open"],
        "dispute_round": round_ + 1,
        "review_log": [{
            "stage": "dispute",
            "round": round_,
            "open": len(plan["open"]),
            "manual": len(plan["manual"]),
        }],
    }


async def node_reproof_audit(state: AuditState) -> dict:
    from orchestration.dispute import close_dispute

    rt = get_runtime(state["task_id"])
    if rt.is_cancelled():
        _raise_if_budget_exceeded(rt)
        return _cancelled_update("reproof_audit")
    orch = rt.orchestrator
    await _hydrate_endpoints(orch)
    disputes = [
        d for d in orch._open_disputes
        if d.get("required_action") == "missing_call_chain" and d.get("endpoint_id")
    ]
    ids = [d["endpoint_id"] for d in disputes]
    round_ = state.get("dispute_round", 0)
    results = await orch.reproof_endpoints(ids, reason="补全调用链证据", dispute_round=round_) if ids else []
    res_by_ep = {getattr(r, "endpoint_id", None): r for r in results}
    still_open = []
    for d in orch._open_disputes:
        if d.get("required_action") != "missing_call_chain" or not d.get("endpoint_id"):
            still_open.append(d)
            continue
        r = res_by_ep.get(d["endpoint_id"])
        resolved = (
            r is not None
            and not getattr(r, "requires_dispute_case", False)
            and getattr(r, "conclusion", "") in ("agree", "disagree_false_positive")
        )
        if resolved:
            await close_dispute(state["task_id"], d["dispute_id"], f"reproof_audit 复验:{getattr(r, 'conclusion', '')}")
        else:
            still_open.append(d)
    orch._open_disputes = still_open
    return {
        "current_phase": "reproof_audit",
        "completed_phases": ["reproof_audit"],
        "open_disputes": still_open,
    }


async def node_reproof_auth(state: AuditState) -> dict:
    from orchestration.dispute import close_dispute

    rt = get_runtime(state["task_id"])
    if rt.is_cancelled():
        _raise_if_budget_exceeded(rt)
        return _cancelled_update("reproof_auth")
    orch = rt.orchestrator
    await _hydrate_endpoints(orch)
    disputes = [
        d for d in orch._open_disputes
        if d.get("required_action") == "missing_auth_evidence" and d.get("endpoint_id")
    ]
    ids = [d["endpoint_id"] for d in disputes]
    round_ = state.get("dispute_round", 0)
    results = await orch.reproof_auth(ids, dispute_round=round_) if ids else []
    res_by_ep = {getattr(r, "endpoint_id", None): r for r in results}
    still_open = []
    for d in orch._open_disputes:
        if d.get("required_action") != "missing_auth_evidence" or not d.get("endpoint_id"):
            still_open.append(d)
            continue
        r = res_by_ep.get(d["endpoint_id"])
        resolved = r is not None and getattr(r, "conclusion", "") in ("agree",)
        if resolved:
            await close_dispute(state["task_id"], d["dispute_id"], "reproof_auth 复验:agree")
        else:
            still_open.append(d)
    orch._open_disputes = still_open
    return {
        "current_phase": "reproof_auth",
        "completed_phases": ["reproof_auth"],
        "open_disputes": still_open,
    }


async def node_report(state: AuditState) -> dict:
    """报告生成(阶段 7),写 reports。"""
    rt = get_runtime(state["task_id"])
    if rt.is_cancelled():
        _raise_if_budget_exceeded(rt)
        return _cancelled_update("report")
    orch = rt.orchestrator
    try:
        output = await orch.dispatch_report(orch._intent, orch._endpoints, orch._findings, orch._security_profile)
        orch._report = output
        return {"current_phase": "report", "completed_phases": ["report"]}
    except Exception as exc:  # noqa: BLE001
        _reraise_if_terminal(exc)
        log.exception("report 阶段异常")
        return {"current_phase": "report", "phase_errors": {"report": f"{type(exc).__name__}: {exc}"}}
