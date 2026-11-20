"""LangGraph 构图 + 条件边 + PostgreSQL checkpointer + 执行入口。

拓扑(对齐方案文档 §一/§五):
    START → intent → prepare → gitnexus_index → [条件分支]
          → asset_mapping(索引失败兜底,可跳过)
          → arch_audit → reflection_auth → audit
          → reflection_vuln → report → END

条件分支(索引结果 × 审计模式):
    - 索引成功              → asset_mapping completion 漏项校验 → arch_audit
    - 索引失败 + 全项目     → asset_mapping 兜底 → arch_audit
    - 索引失败 + 指定接口   → asset_mapping 受限模式 → arch_audit(全局标不可判定)

条件跳过(用户 phases 子集 / enable_reflection / need_report):
    见 orchestration/phases.py

断点恢复: thread_id=task_id, PostgreSQL checkpointer。
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from langgraph.graph import END, START, StateGraph

from orchestration.outcome import is_blocking_phase_error
from orchestration.phases import has_phase
from orchestration.state import AuditState

log = logging.getLogger("audit.orchestration")

# ── 图节点名(四大固定角色 + 调度准备)──
N_INTENT = "intent"
N_PREPARE = "prepare"
N_INDEX = "gitnexus_index"
N_ASSET = "asset_mapping"
N_OVERVIEW = "project_overview"
N_ARCH = "arch_audit"
N_REFL_AUTH = "reflection_auth"
N_AUDIT = "audit"
N_REFL_VULN = "reflection_vuln"
N_DISPUTE = "dispute_resolve"
N_REPROOF_AUDIT = "reproof_audit"
N_REPROOF_AUTH = "reproof_auth"
N_REPORT = "report"


def _route_after_prepare(state: AuditState) -> str:
    if state.get("cancelled"):
        return END
    # Resume from checkpoint: skip completed nodes
    if has_phase(state.get("phases"), N_INDEX):
        return N_INDEX
    if has_phase(state.get("phases"), N_ASSET) and state.get("require_asset_fallback"):
        return N_ASSET
    if has_phase(state.get("phases"), N_ARCH):
        return N_ARCH
    return _route_after_arch(state)


def _route_after_index(state: AuditState) -> str:
    """索引节点后的三分支(方案 §五)。"""
    if state.get("cancelled"):
        return END
    index_ok = state.get("index_status") == "success"
    if (state.get("task") or {}).get("audit_mode") == "interface":
        if has_phase(state.get("phases"), N_ARCH):
            return N_ARCH
        return _route_after_arch(state)
    if has_phase(state.get("phases"), N_ASSET):
        return N_ASSET
    if index_ok and has_phase(state.get("phases"), N_ARCH):
        return N_ARCH
    if state.get("require_asset_fallback") and has_phase(state.get("phases"), N_ASSET):
        return N_ASSET
    if has_phase(state.get("phases"), N_ARCH):
        return N_ARCH
    return END


def _route_after_asset(state: AuditState) -> str:
    if state.get("cancelled"):
        return END
    if has_phase(state.get("phases"), N_OVERVIEW):
        return N_OVERVIEW
    if has_phase(state.get("phases"), N_ARCH):
        return N_ARCH
    return _route_after_arch(state)


def _route_after_overview(state: AuditState) -> str:
    if state.get("cancelled"):
        return END
    if has_phase(state.get("phases"), N_ARCH):
        return N_ARCH
    return _route_after_arch(state)


def _route_after_arch(state: AuditState) -> str:
    if state.get("cancelled"):
        return END
    if state.get("enable_reflection") and has_phase(state.get("phases"), N_REFL_AUTH):
        return N_REFL_AUTH
    if has_phase(state.get("phases"), N_AUDIT):
        return N_AUDIT
    if has_phase(state.get("phases"), N_REPORT) and state.get("need_report"):
        return N_REPORT
    return END


def _route_after_refl_auth(state: AuditState) -> str:
    if state.get("cancelled"):
        return END
    if has_phase(state.get("phases"), N_AUDIT):
        return N_AUDIT
    if has_phase(state.get("phases"), N_REPORT) and state.get("need_report"):
        return N_REPORT
    return END


def _route_after_audit(state: AuditState) -> str:
    if state.get("cancelled"):
        return END
    audit_error = (state.get("phase_errors") or {}).get(N_AUDIT, "")
    if is_blocking_phase_error(audit_error):
        return END
    if state.get("enable_reflection") and has_phase(state.get("phases"), N_REFL_VULN):
        return N_REFL_VULN
    if has_phase(state.get("phases"), N_REPORT) and state.get("need_report"):
        return N_REPORT
    return END


def _route_after_refl_vuln(state: AuditState) -> str:
    from core.config import get_config

    if state.get("cancelled"):
        return END
    if get_config().enable_dispute_flow and has_phase(state.get("phases"), N_DISPUTE):
        return N_DISPUTE
    if has_phase(state.get("phases"), N_REPORT) and state.get("need_report"):
        return N_REPORT
    return END


def _route_after_dispute(state: AuditState) -> str:
    from core.config import get_config

    if state.get("cancelled"):
        return END
    cfg = get_config()
    if state.get("dispute_round", 0) >= cfg.max_dispute_rounds:
        if has_phase(state.get("phases"), N_REPORT) and state.get("need_report"):
            return N_REPORT
        return END
    actions = {d.get("required_action") for d in state.get("open_disputes", [])}
    if "missing_call_chain" in actions:
        return N_REPROOF_AUDIT
    if "missing_auth_evidence" in actions:
        return N_REPROOF_AUTH
    if has_phase(state.get("phases"), N_REPORT) and state.get("need_report"):
        return N_REPORT
    return END


def build_audit_graph(checkpointer: Any | None = None):
    """构建审计状态机。checkpointer 传入则启用断点恢复。"""
    from orchestration.nodes import (
        node_arch_audit,
        node_asset_mapping,
        node_audit,
        node_dispute_resolve,
        node_gitnexus_index,
        node_intent,
        node_prepare,
        node_project_overview,
        node_reflection_auth,
        node_reflection_vuln,
        node_report,
        node_reproof_audit,
        node_reproof_auth,
    )

    g: StateGraph = StateGraph(AuditState)
    g.add_node(N_INTENT, node_intent)
    g.add_node(N_PREPARE, node_prepare)
    g.add_node(N_INDEX, node_gitnexus_index)
    g.add_node(N_ASSET, node_asset_mapping)
    g.add_node(N_OVERVIEW, node_project_overview)
    g.add_node(N_ARCH, node_arch_audit)
    g.add_node(N_REFL_AUTH, node_reflection_auth)
    g.add_node(N_AUDIT, node_audit)
    g.add_node(N_REFL_VULN, node_reflection_vuln)
    g.add_node(N_DISPUTE, node_dispute_resolve)
    g.add_node(N_REPROOF_AUDIT, node_reproof_audit)
    g.add_node(N_REPROOF_AUTH, node_reproof_auth)
    g.add_node(N_REPORT, node_report)

    g.add_edge(START, N_INTENT)
    g.add_edge(N_INTENT, N_PREPARE)

    route_targets = [
        N_INDEX, N_ASSET, N_OVERVIEW, N_ARCH, N_REFL_AUTH, N_AUDIT, N_REFL_VULN,
        N_DISPUTE, N_REPROOF_AUDIT, N_REPROOF_AUTH, N_REPORT, END,
    ]
    g.add_conditional_edges(N_PREPARE, _route_after_prepare, route_targets)
    g.add_conditional_edges(N_INDEX, _route_after_index, route_targets)
    g.add_conditional_edges(N_ASSET, _route_after_asset, route_targets)
    g.add_conditional_edges(N_OVERVIEW, _route_after_overview, route_targets)
    g.add_conditional_edges(N_ARCH, _route_after_arch, route_targets)
    g.add_conditional_edges(N_REFL_AUTH, _route_after_refl_auth, route_targets)
    g.add_conditional_edges(N_AUDIT, _route_after_audit, route_targets)
    g.add_conditional_edges(N_REFL_VULN, _route_after_refl_vuln, route_targets)
    g.add_conditional_edges(
        N_DISPUTE, _route_after_dispute, [N_REPROOF_AUDIT, N_REPROOF_AUTH, N_REPORT, END],
    )
    g.add_edge(N_REPROOF_AUDIT, N_DISPUTE)
    g.add_edge(N_REPROOF_AUTH, N_DISPUTE)
    g.add_edge(N_REPORT, END)

    return g.compile(checkpointer=checkpointer)


def _checkpointer_conn_string() -> str:
    from core.config import get_config

    url = get_config().database_url
    for prefix in ("postgresql+asyncpg://", "postgresql+psycopg://"):
        if url.startswith(prefix):
            url = url.replace(prefix, "postgresql://", 1)
    return url


@asynccontextmanager
async def open_checkpointer():
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

    conn_string = _checkpointer_conn_string()
    async with AsyncPostgresSaver.from_conn_string(conn_string) as saver:
        await saver.setup()
        yield saver


@asynccontextmanager
async def open_checkpointer_or_none():
    import os

    if os.environ.get("AGENT_CHECKPOINT", "1") == "0":
        log.info("[graph] checkpointer 已通过 AGENT_CHECKPOINT=0 关闭")
        yield None
        return
    try:
        async with open_checkpointer() as saver:
            yield saver
    except Exception as exc:  # noqa: BLE001
        log.warning("[graph] checkpointer 初始化失败,降级为无断点续跑: %s: %s",
                      type(exc).__name__, exc)
        yield None


def initial_state(task: dict) -> AuditState:
    return {
        "task_id": task["id"],
        "task": task,
        "phases": [],
        "need_report": True,
        "enable_reflection": True,
        "index_status": "unknown",
        "require_asset_fallback": False,
        "audit_mode_restricted": False,
        "completed_phases": [],
        "phase_errors": {},
        "blackboard": [],
        "review_log": [],
        "errors": [],
        "llm_calls_used": 0,
        "cost_cents_used": 0,
        "overview_done": False,
        "dispute_round": 0,
        "open_disputes": [],
    }


async def run_audit(graph, state: AuditState, task_id: str) -> AuditState:
    from core.config import get_config

    config = {
        "configurable": {"thread_id": task_id},
        "recursion_limit": 25 + get_config().max_dispute_rounds * 6,
    }
    log.info("[graph] run task=%s", task_id)
    return await graph.ainvoke(state, config=config)


async def resume_audit(graph, task_id: str) -> AuditState:
    from core.config import get_config

    config = {
        "configurable": {"thread_id": task_id},
        "recursion_limit": 25 + get_config().max_dispute_rounds * 6,
    }
    log.info("[graph] resume task=%s", task_id)
    return await graph.ainvoke(None, config=config)
