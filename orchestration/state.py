"""LangGraph shared state 定义(对齐真实审计流水线)。

设计要点:
- 只放**可序列化**的轻量字段(scalar / list / dict),以便 PostgreSQL checkpointer
  能持久化并在进程重启后恢复。
- 重量级、不可序列化的对象(Orchestrator 实例、LLMClient、RuntimeLimits)不进 state,
  存在 orchestration/runtime.py 的按任务注册表里;恢复时按 task_id 重建,输入从 DB
  (真相源)重新加载。
- 黑板事实与复审留痕以 dict 形式存放(阶段2 两阶段复审使用),同样保证可序列化。
"""

from __future__ import annotations

from typing import Annotated, Any, TypedDict


# ── reducers(并发/多节点写入合并策略)──


def append_unique(existing: list[str] | None, incoming: list[str] | None) -> list[str]:
    """字符串列表:追加去重保持顺序(completed_phases 用)。"""
    seen = list(existing or [])
    for item in (incoming or []):
        if item not in seen:
            seen.append(item)
    return seen


def append_list(existing: list | None, incoming: list | None) -> list:
    """通用列表:纯追加(errors 允许重复)。"""
    return list(existing or []) + list(incoming or [])


def merge_dict(existing: dict | None, incoming: dict | None) -> dict:
    """字典:后写覆盖(phase_errors / progress 用)。"""
    merged = dict(existing or {})
    merged.update(incoming or {})
    return merged


def merge_facts(existing: list[dict] | None, incoming: list[dict] | None) -> list[dict]:
    """黑板事实(dict)按 fact_id 去重合并,后写覆盖同 id。"""
    by_id: dict[str, dict] = {}
    for fact in (existing or []):
        by_id[fact.get("fact_id", id(fact))] = fact
    for fact in (incoming or []):
        by_id[fact.get("fact_id", id(fact))] = fact
    return list(by_id.values())


def append_reviews(existing: list[dict] | None, incoming: list[dict] | None) -> list[dict]:
    """复审留痕(dict):append-only。"""
    return list(existing or []) + list(incoming or [])


class AuditState(TypedDict, total=False):
    """审计图共享状态。字段全部可序列化,保证 checkpoint/resume。"""

    # ── 任务标识与输入(静态)──
    task_id: str
    task: dict[str, Any]                 # DB task 行(repo_path/audit_mode/预算等)
    phases: list[str]                    # intent.phases,决定跑哪些节点
    need_report: bool
    enable_reflection: bool

    # ── GitNexus 索引分支(方案 §五)──
    index_status: str                      # unknown | success | failed
    index_error: str
    require_asset_fallback: bool           # 索引失败时为 True
    audit_mode_restricted: bool            # 索引失败 + 指定接口扫描

    # ── 阶段游标(断点恢复核心)──
    current_phase: str
    completed_phases: Annotated[list[str], append_unique]
    phase_errors: Annotated[dict[str, str], merge_dict]

    # ── 轻量结果摘要(用于报告/可观测,详情以 DB 为准)──
    endpoints_count: int
    findings_count: int
    overview_done: bool

    # ── 阶段间暂停(资产测绘后人工审阅)──

    # ── 终止/错误 ──
    cancelled: bool
    error: str
    errors: Annotated[list[str], append_list]

    # ── 阶段2:两阶段复审(dict 形式,保证可序列化)──
    blackboard: Annotated[list[dict], merge_facts]
    review_log: Annotated[list[dict], append_reviews]

    # ── 预算计数(concurrency 护栏读写)──
    llm_calls_used: int
    cost_cents_used: int

    # ── 争议补证(M3a 契约,图回边 M3b 接入)──
    dispute_round: int
    open_disputes: list[dict]
