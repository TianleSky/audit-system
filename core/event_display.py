"""SSE 事件展示映射：逻辑阶段 / Agent 与 DB 枚举字段对齐。

DB `agent_events.agent_name` 使用 agent_name_enum；
DB `phase` 仅 recon / audit / report。
细粒度阶段写入 metadata.stage，前端据此展示中文标签。
"""

from __future__ import annotations

from typing import Any

# 逻辑阶段 -> (db_agent_name, db_phase, 前端 stage 键)
STAGE_DB: dict[str, tuple[str, str | None, str]] = {
    "intent": ("main", None, "intent"),
    "preparing": ("main", None, "preparing"),
    "asset_mapping": ("asset_mapping", "recon", "asset_mapping"),
    "recon": ("recon", "recon", "recon"),
    "project_overview": ("main", "recon", "project_overview"),
    "arch_audit": ("arch_audit", "recon", "arch_audit"),
    "reflection_auth": ("reflection", "recon", "reflection_auth"),
    "audit": ("audit", "audit", "audit"),
    "endpoint_auditor": ("endpoint_auditor", "audit", "audit"),
    "reflection_vuln": ("reflection", "audit", "reflection_vuln"),
    "summary": ("summary", "audit", "summary"),
    "report": ("report", "report", "report"),
}

# Orchestrator progress hook -> (sse_type, message, stage)
HOOK_EVENTS: dict[str, tuple[str, str, str]] = {
    "intent_parsed": ("phase_complete", "任务配置已加载", "intent"),
    "repo_prepared": ("phase_complete", "代码仓库准备完成", "preparing"),
    "recon_done": ("phase_complete", "资产测绘完成", "asset_mapping"),
    "arch_audit_done": ("phase_complete", "架构审计完成", "arch_audit"),
    "reflection_auth_done": ("phase_complete", "鉴权反思完成", "reflection_auth"),
    "reflection_auth_disagreement": ("warning", "鉴权反思存在分歧", "reflection_auth"),
    "reflection_vuln_done": ("phase_complete", "漏洞反思完成", "reflection_vuln"),
    "reflection_vuln_disagreement": ("warning", "漏洞反思存在分歧", "reflection_vuln"),
    "audit_done": ("phase_complete", "漏洞审计完成", "audit"),
    "summary_done": ("phase_complete", "漏洞总结完成", "summary"),
    "report_done": ("phase_complete", "报告生成完成", "report"),
}

# 阶段完成后，确定会进入的下一阶段 (agent 通过 stage 解析)
HOOK_NEXT_START: dict[str, tuple[str, str]] = {
    # hook -> (message, next_stage)
    "repo_prepared": ("开始资产测绘", "asset_mapping"),
    "recon_done": ("开始架构审计", "arch_audit"),
    "reflection_auth_done": ("开始漏洞审计", "audit"),
    "summary_done": ("开始生成报告", "report"),
}

# Agent 角色 -> 默认 stage（LLM 事件无显式 stage 时）
ROLE_DEFAULT_STAGE: dict[str, str] = {
    "main": "intent",
    "recon": "recon",
    "asset_mapping": "asset_mapping",
    "arch_audit": "arch_audit",
    "audit": "audit",
    "endpoint_auditor": "audit",
    "reflection": "reflection_vuln",
    "summary": "summary",
    "report": "report",
}


def stage_db(stage: str) -> tuple[str, str | None, str]:
    return STAGE_DB.get(stage, ("main", None, stage))


def enrich_metadata(stage: str, payload: dict | None) -> dict[str, Any]:
    md = dict(payload or {})
    md["stage"] = stage
    return md


def emit_fields_for_stage(stage: str) -> tuple[str, str | None]:
    agent, db_phase, _ = stage_db(stage)
    return agent, db_phase
