"""审计会话 Markdown 记录 — 调度动作 + Agent 输入/输出。

资产测绘(或其它 checkpoint)完成后写入 data/audit-sessions/,
便于逐阶段打磨 WebGoat 等靶场流程。
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import text

log = logging.getLogger("audit.session_writer")

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
SESSIONS_DIR = _PROJECT_ROOT / "data" / "audit-sessions"

# 图节点 → 人类可读标签
NODE_LABELS: dict[str, str] = {
    "intent": "意图解析",
    "prepare": "代码准备",
    "gitnexus_index": "GitNexus 索引",
    "asset_mapping": "资产测绘",
    "project_overview": "项目概览",
    "arch_audit": "架构审计",
    "reflection_auth": "架构复审",
    "audit": "漏洞审计",
    "reflection_vuln": "漏洞复审",
    "dispute_resolve": "争议补证",
    "report": "报告生成",
}

SCHEDULER_EVENT_DESC: dict[str, str] = {
    "task_start": "调度器: 领取任务,开始执行",
    "task_complete": "调度器: 任务完成",
    "task_paused": "调度器: 阶段暂停,等待人工续跑",
    "task_stuck": "调度器: 任务卡住(stuck)",
    "task_error": "调度器: 任务异常",
    "task_cancel": "调度器: 任务取消",
    "phase_start": "调度器: 阶段开始",
    "phase_complete": "调度器: 阶段完成",
    "recon_done": "调度器: 资产测绘数据就绪",
    "recon_paused": "调度器: 资产测绘完成,流程暂停",
    "arch_audit_paused": "调度器: 架构审计完成,流程暂停",
    "arch_audit_done": "调度器: 架构审计完成",
    "audit_done": "调度器: 漏洞审计完成",
    "report_done": "调度器: 报告生成完成",
}


def _trunc(text: str, limit: int) -> str:
    text = text or ""
    return text[:limit] + ("..." if len(text) > limit else "")


def _checkpoint_timeline(
    timeline: list[dict], checkpoint: str = "asset_mapping",
) -> tuple[list[dict], int | None]:
    """按 checkpoint 截取事件窗口。"""
    if checkpoint == "arch_audit":
        start_after = 0
        for e in timeline:
            if e.get("event_type") in ("task_paused", "recon_paused"):
                start_after = int(e.get("sequence") or 0)
                break
        end_at: int | None = None
        for e in timeline:
            seq = int(e.get("sequence") or 0)
            if seq <= start_after:
                continue
            msg = str(e.get("message") or "")
            md = e.get("metadata") or {}
            if "arch_audit_done" in msg or md.get("phase") == "arch_audit_done":
                end_at = seq
        clipped = [e for e in timeline if int(e.get("sequence") or 0) > start_after]
        if end_at is not None:
            clipped = [e for e in clipped if int(e.get("sequence") or 0) <= end_at]
        return clipped, end_at

    pause_seq = None
    for e in timeline:
        if e.get("event_type") in ("task_paused", "recon_paused"):
            pause_seq = e.get("sequence")
            break
    if pause_seq is None:
        return timeline, None
    clipped = [e for e in timeline if (e.get("sequence") or 0) <= pause_seq]
    return clipped, pause_seq


CHECKPOINT_NODES: dict[str, list[str]] = {
    "asset_mapping": ["intent", "prepare", "gitnexus_index", "asset_mapping"],
    "arch_audit": [
        "intent", "prepare", "gitnexus_index", "asset_mapping",
        "project_overview", "arch_audit",
    ],
}


def _read_llm_jsonl(task_id: str, limit: int = 50) -> list[dict]:
    path = _PROJECT_ROOT / "data" / "logs" / "llm_usage.jsonl"
    if not path.exists():
        return []
    out: list[dict] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("task_id") == task_id:
                out.append(rec)
    except OSError as exc:
        log.warning("读取 llm_usage.jsonl 失败: %s", exc)
    return out[-limit:]


async def _fetch_flow_data(task_id: str, limit: int = 500, *, checkpoint: str = "asset_mapping") -> dict[str, Any] | None:
    """从 DB 聚合任务、事件、agent_runs(不依赖 HTTP)。"""
    from db.session import session_scope

    if checkpoint == "arch_audit":
        limit = max(limit, 5000)

    async with session_scope() as session:
        task_row = (await session.execute(text(
            "SELECT id, repo_path, repo_type, audit_mode, status, current_phase, "
            "last_successful_phase, created_at, audit_plan "
            "FROM tasks WHERE id = :id"
        ), {"id": task_id})).first()
        if task_row is None:
            return None
        task = dict(task_row._mapping)

        runs = (await session.execute(text(
            "SELECT id, agent_role, rounds, token_usage, status, error_msg, started_at, finished_at "
            "FROM agent_runs WHERE task_id = :id ORDER BY started_at"
        ), {"id": task_id})).all()
        events = (await session.execute(text(
            "SELECT sequence, event_type, agent_name, phase, message, metadata, "
            "tool_name, tool_input, tool_output, created_at "
            "FROM agent_events WHERE task_id = :id ORDER BY sequence LIMIT :limit"
        ), {"id": task_id, "limit": limit})).all()
        ep_count = (await session.execute(text(
            "SELECT COUNT(*) FROM endpoints WHERE task_id = :id"
        ), {"id": task_id})).scalar() or 0
        ep_rows = (await session.execute(text(
            "SELECT http_method, path, controller, function_name, file_path, auth_status, auth_type "
            "FROM endpoints WHERE task_id = :id ORDER BY path, http_method LIMIT 200"
        ), {"id": task_id})).all()
        sp_row = (await session.execute(text(
            "SELECT auth_framework, auth_mechanism, tech_stack, has_global_input_filter, "
            "has_global_output_filter, input_filter_conclusion, output_filter_conclusion, summary "
            "FROM security_profile WHERE task_id = :id"
        ), {"id": task_id})).first()
        auth_stats = (await session.execute(text(
            "SELECT auth_status, COUNT(*) FROM endpoints WHERE task_id = :id GROUP BY auth_status"
        ), {"id": task_id})).all()

    timeline = [dict(r._mapping) for r in events]
    for evt in timeline:
        md = evt.get("metadata")
        if isinstance(md, str):
            try:
                evt["metadata"] = json.loads(md)
            except json.JSONDecodeError:
                evt["metadata"] = {}

    return {
        "task": task,
        "agent_runs": [dict(r._mapping) for r in runs],
        "timeline": timeline,
        "endpoints_count": int(ep_count),
        "endpoints": [dict(r._mapping) for r in ep_rows],
        "security_profile": dict(sp_row._mapping) if sp_row else None,
        "auth_stats": {str(r[0]): int(r[1]) for r in auth_stats},
        "llm_logs": _read_llm_jsonl(task_id),
    }


def _render_asset_mapping_section(
    flow: dict[str, Any], timeline: list[dict], pause_seq: int | None,
) -> list[str]:
    lines: list[str] = []
    lines.append("## 4. 资产测绘 Agent (AssetMappingAgent)")
    lines.append("")
    lines.append(
        "资产测绘阶段以 **AssetMappingAgent** 为主:调度层在索引成功时直接 GitNexus 导出;"
        "否则由 Agent 调用 `route_map` + LLM 辅助扫描做确定性/半确定性接口发现,再入库 `endpoints`。"
    )
    lines.append("")
    recon_step_types = {
        "feature_start", "info", "thinking_end", "tool_call", "tool_result", "tool_error",
    }
    recon_events = [
        e for e in timeline
        if e.get("agent_name") in ("recon", "asset_mapping")
        and e.get("event_type") in recon_step_types
        and (pause_seq is None or (e.get("sequence") or 0) <= pause_seq)
    ]
    if not any((e.get("metadata") or {}).get("stage") == "asset_mapping" for e in recon_events):
        recon_events = [
            e for e in recon_events
            if e.get("event_type") in recon_step_types - {"info"}
            or (e.get("metadata") or {}).get("discovery_method")
        ]
    if recon_events:
        lines.append("### 4.1 资产测绘步骤事件")
        lines.append("")
        for evt in recon_events:
            _append_recon_step_event(lines, evt)
    else:
        lines.append("_暂无资产测绘步骤事件_")
        lines.append("")

    endpoints = flow.get("endpoints") or []
    ep_total = int(flow.get("endpoints_count") or 0)
    lines.append("### 4.2 发现的接口 (endpoints 表)")
    lines.append("")
    if endpoints:
        lines.append(f"共 **{ep_total}** 个,下表展示前 {min(50, len(endpoints))} 个:")
        lines.append("")
        lines.append("| Method | Path | Controller | 文件 |")
        lines.append("|--------|------|------------|------|")
        for ep in endpoints[:50]:
            lines.append(
                f"| `{ep.get('http_method', '')}` | `{_trunc(ep.get('path', ''), 60)}` "
                f"| {_trunc(ep.get('controller') or '-', 40)} "
                f"| `{_trunc(ep.get('file_path') or '-', 50)}` |"
            )
    else:
        lines.append("_暂无 endpoints 入库记录_")
    lines.append("")
    return lines


def _append_recon_step_event(lines: list[str], evt: dict) -> None:
    et = evt.get("event_type") or ""
    msg = evt.get("message") or ""
    md = evt.get("metadata") or {}
    step = md.get("step") or md.get("discovery_method") or md.get("mode") or ""
    extra = f" · {step}" if step else ""
    lines.append(
        f"- **seq {evt.get('sequence')}** `{et}` — {msg}{extra} "
        f"({str(evt.get('created_at', ''))[:19]})"
    )
    for key in ("sample_endpoints", "auth_scan", "tool_output"):
        if md.get(key):
            lines.append("")
            lines.append("```json")
            val = md[key]
            if not isinstance(val, str):
                val = json.dumps(val, ensure_ascii=False)
            lines.append(_trunc(str(val), 2000 if key == "auth_scan" else 800))
            lines.append("```")
    lines.append("")


def _infer_arch_phase_from_llm(evt: dict) -> str:
    """从 llm_request 首条 user 内容推断 phase2a/2b/3。"""
    md = evt.get("metadata") or {}
    for msg in md.get("messages") or []:
        content = str(msg.get("content") or "")
        if "阶段2a" in content or "全局鉴权" in content:
            return "phase2a"
        if "阶段2b" in content or "接口级鉴权" in content:
            return "phase2b"
        if "阶段3" in content or "全局输入" in content or "过滤画像" in content:
            return "phase3"
    return "unknown"


def _render_arch_audit_section(flow: dict[str, Any], timeline: list[dict]) -> list[str]:
    lines: list[str] = []
    lines.append("## 4. 架构审计 Agent (ArchAuditAgent)")
    lines.append("")
    lines.append(
        "架构审计由 **ArchAuditAgent** 执行 **LLM ReAct** 三阶段:"
        " phase2a 全局鉴权扫描 → phase2b 逐接口鉴权判定 → phase3 全局输入/输出过滤画像。"
        " 输入/输出以 `llm_request` / `thinking_end` / `tool_call` 写入 `agent_events`。"
    )
    lines.append("")

    step_events = [
        e for e in timeline
        if e.get("agent_name") in ("recon", "arch_audit")
        and (e.get("metadata") or {}).get("stage") == "arch_audit"
        and e.get("event_type") in ("feature_start", "thinking_end", "info")
    ]
    if step_events:
        lines.append("### 4.1 架构审计步骤事件")
        lines.append("")
        for evt in step_events:
            _append_recon_step_event(lines, evt)

    llm_reqs = [e for e in timeline if e.get("event_type") == "llm_request" and e.get("agent_name") == "recon"]
    phase_counts: Counter[str] = Counter()
    for evt in llm_reqs:
        phase_counts[_infer_arch_phase_from_llm(evt)] += 1
    lines.append("### 4.2 LLM 调用概览 (recon)")
    lines.append("")
    if llm_reqs:
        lines.append(f"共 **{len(llm_reqs)}** 次 `llm_request`:")
        lines.append("")
        for ph, cnt in phase_counts.most_common():
            label = {"phase2a": "2a 全局鉴权", "phase2b": "2b 接口鉴权", "phase3": "3 过滤画像"}.get(ph, ph)
            lines.append(f"- {label}: **{cnt}** 次")
    else:
        lines.append("_暂无 recon 的 llm_request(可能尚未跑完或事件未入库)_")
    lines.append("")

    sp = flow.get("security_profile")
    lines.append("### 4.3 安全画像 (security_profile)")
    lines.append("")
    if sp:
        lines.append("| 字段 | 值 |")
        lines.append("|------|-----|")
        for label, key in [
            ("鉴权框架", "auth_framework"),
            ("鉴权机制", "auth_mechanism"),
            ("全局输入过滤", "has_global_input_filter"),
            ("全局输出过滤", "has_global_output_filter"),
        ]:
            lines.append(f"| {label} | `{sp.get(key, '')}` |")
        if sp.get("summary"):
            lines.append("")
            lines.append("**摘要**")
            lines.append("")
            lines.append("```")
            lines.append(_trunc(str(sp.get("summary")), 2000))
            lines.append("```")
    else:
        lines.append("_暂无 security_profile(架构审计可能未完成)_")
    lines.append("")

    auth_stats = flow.get("auth_stats") or {}
    lines.append("### 4.4 接口鉴权统计 (endpoints.auth_status)")
    lines.append("")
    if auth_stats:
        lines.append("| auth_status | 数量 |")
        lines.append("|-------------|------|")
        for status, count in sorted(auth_stats.items()):
            lines.append(f"| `{status}` | {count} |")
    else:
        lines.append("_暂无鉴权统计_")
    lines.append("")

    endpoints = flow.get("endpoints") or []
    lines.append("### 4.5 接口鉴权抽样 (前 30 个)")
    lines.append("")
    if endpoints:
        lines.append("| Method | Path | auth_status | auth_type |")
        lines.append("|--------|------|-------------|-----------|")
        for ep in endpoints[:30]:
            lines.append(
                f"| `{ep.get('http_method', '')}` | `{_trunc(ep.get('path', ''), 50)}` "
                f"| `{ep.get('auth_status') or 'unauth'}` | `{ep.get('auth_type') or '-'}` |"
            )
    lines.append("")
    return lines


def render_audit_session_markdown(
    task_id: str,
    flow: dict[str, Any],
    *,
    checkpoint: str = "asset_mapping",
    repo_path: str = "",
) -> str:
    """渲染调度 + Agent I/O 的 Markdown 正文。"""
    task = flow.get("task") or {}
    timeline = flow.get("timeline") or []
    timeline, pause_seq = _checkpoint_timeline(timeline, checkpoint)
    lines: list[str] = []

    lines.append(f"# 审计会话记录 — {checkpoint} 阶段")
    lines.append("")
    lines.append(f"> 任务 `{task_id}` · 靶场 `{repo_path or task.get('repo_path', '')}`")
    lines.append(f"> 生成时间 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} · checkpoint=`{checkpoint}`")
    lines.append("")
    lines.append("## 1. 任务概览")
    lines.append("")
    lines.append("| 字段 | 值 |")
    lines.append("|------|-----|")
    for label, key in [
        ("仓库路径", "repo_path"),
        ("状态", "status"),
        ("当前阶段", "current_phase"),
        ("上次成功阶段", "last_successful_phase"),
        ("审计模式", "audit_mode"),
        ("接口数", None),
    ]:
        val = flow.get("endpoints_count") if key is None else task.get(key, "")
        lines.append(f"| {label} | `{val}` |")
    lines.append("")

    lines.append("## 2. 调度器做了什么")
    lines.append("")
    lines.append("TaskScheduler / LangGraph 在本 checkpoint 之前产生的事件:")
    lines.append("")
    sched_events = [
        e for e in timeline
        if (e.get("event_type") or "").startswith(("task_", "phase_", "recon_"))
        or e.get("event_type") in SCHEDULER_EVENT_DESC
    ]
    if sched_events:
        for evt in sched_events:
            et = evt.get("event_type") or ""
            desc = SCHEDULER_EVENT_DESC.get(et, evt.get("message") or "")
            lines.append(
                f"- **seq {evt.get('sequence')}** `{et}` — {desc} "
                f"(agent={evt.get('agent_name') or '-'}, phase={evt.get('phase') or '-'}, "
                f"{str(evt.get('created_at', ''))[:19]})"
            )
    else:
        lines.append("_暂无调度事件(可能尚未写入 agent_events)_")
    lines.append("")

    lines.append("## 3. 流水线节点(至 checkpoint 止)")
    lines.append("")
    lines.append("```")
    lines.append(
        "START → intent → prepare → gitnexus_index → asset_mapping"
        " → [暂停] → project_overview → arch_audit → … → report → END"
    )
    lines.append("```")
    lines.append("")
    checkpoint_order = CHECKPOINT_NODES.get(checkpoint, CHECKPOINT_NODES["asset_mapping"])
    cp_idx = checkpoint_order.index(checkpoint) if checkpoint in checkpoint_order else len(checkpoint_order)
    lines.append("| 节点 | 标签 | 状态(推断) |")
    lines.append("|------|------|------------|")
    completed_nodes = set()
    for evt in timeline:
        ph = evt.get("phase") or ""
        if ph in NODE_LABELS:
            completed_nodes.add(ph)
    for node in checkpoint_order:
        label = NODE_LABELS.get(node, node)
        idx = checkpoint_order.index(node)
        if idx < cp_idx:
            st = "done"
        elif node == checkpoint:
            st = "done (暂停点)"
        else:
            st = "pending"
        lines.append(f"| `{node}` | {label} | {st} |")
    lines.append("")

    if checkpoint == "arch_audit":
        lines.extend(_render_arch_audit_section(flow, timeline))
    else:
        lines.extend(_render_asset_mapping_section(flow, timeline, pause_seq))

    lines.append("## 5. Agent 运行记录")
    lines.append("")
    runs = flow.get("agent_runs") or []
    if runs:
        lines.append("| 角色 | 状态 | 轮数 | Token | 开始 | 结束 |")
        lines.append("|------|------|------|-------|------|------|")
        for r in runs:
            lines.append(
                f"| {r.get('agent_role')} | {r.get('status')} | {r.get('rounds', 0)} "
                f"| {r.get('token_usage', 0)} | {str(r.get('started_at', ''))[:19]} "
                f"| {str(r.get('finished_at') or '-')[:19]} |"
            )
    else:
        lines.append("_暂无 agent_runs 记录_")
    lines.append("")

    lines.append("## 6. Agent 输入 (llm_request)")
    lines.append("")
    lines.append("发给 LLM 的 messages(截断至 2000 字/条):")
    lines.append("")
    llm_reqs = [e for e in timeline if e.get("event_type") == "llm_request"]
    llm_limit = 8 if checkpoint == "arch_audit" else 40
    if checkpoint == "arch_audit":
        llm_reqs = [e for e in llm_reqs if e.get("agent_name") == "recon"]
    for i, evt in enumerate(llm_reqs[:llm_limit], 1):
        md = evt.get("metadata") or {}
        phase = evt.get("phase") or "-"
        agent = evt.get("agent_name") or "-"
        lines.append(f"### 6.{i} agent=`{agent}` phase=`{phase}` seq={evt.get('sequence')}")
        lines.append("")
        for msg in md.get("messages") or []:
            role = msg.get("role", "?")
            content = (msg.get("content") or "").strip()
            if content:
                lines.append(f"**[{role}]**")
                lines.append("")
                lines.append("```")
                lines.append(_trunc(content, 2000))
                lines.append("```")
                lines.append("")
            for tc in msg.get("tool_calls") or []:
                lines.append(f"**[tool_call] {tc.get('name')}**")
                lines.append("")
                lines.append("```json")
                lines.append(_trunc(tc.get("arguments") or "", 800))
                lines.append("```")
                lines.append("")
    if len(llm_reqs) > llm_limit:
        lines.append(f"_… 另有 {len(llm_reqs) - llm_limit} 条 llm_request 未展开(完整记录在 agent_events)_")
    if not llm_reqs:
        if checkpoint == "arch_audit":
            lines.append("_暂无 recon 的 llm_request(架构审计可能尚未完成)_")
        else:
            lines.append("_本 checkpoint 无 llm_request(资产测绘为确定性发现,架构/漏洞阶段才有 LLM 输入)_")
    lines.append("")

    lines.append("## 7. Agent 输出 (thinking_end / tool_result 摘要)")
    lines.append("")
    outputs = [
        e for e in timeline
        if e.get("event_type") in ("thinking_end", "tool_result", "info", "feature_start")
        and e.get("agent_name") in ("recon", "asset_mapping", "arch_audit")
    ] + [
        e for e in timeline
        if e.get("event_type") in ("thinking_end", "tool_result")
        and e.get("agent_name") not in ("recon", "asset_mapping", "arch_audit")
    ]
    for evt in outputs[:30]:
        et = evt.get("event_type")
        agent = evt.get("agent_name") or "-"
        msg = evt.get("message") or ""
        md = evt.get("metadata") or {}
        out = evt.get("tool_output") or md.get("tool_output") or md.get("content") or msg
        if isinstance(out, dict):
            out = json.dumps(out, ensure_ascii=False)
        lines.append(f"- **seq {evt.get('sequence')}** `{et}` · agent={agent}")
        if out:
            lines.append("")
            lines.append("```")
            lines.append(_trunc(str(out), 1500))
            lines.append("```")
        lines.append("")

    lines.append("## 8. 工具调用摘要")
    lines.append("")
    for evt in [e for e in timeline if e.get("event_type") in ("tool_call", "tool_result", "tool_error")][:40]:
        tool = evt.get("tool_name") or (evt.get("metadata") or {}).get("tool_name") or "-"
        tin = evt.get("tool_input") or (evt.get("metadata") or {}).get("tool_input")
        if tin and not isinstance(tin, str):
            tin = json.dumps(tin, ensure_ascii=False)
        lines.append(f"- seq={evt.get('sequence')} `{tool}` input=`{_trunc(str(tin or ''), 200)}`")
    lines.append("")

    types = Counter(e.get("event_type", "") for e in timeline)
    lines.append("## 9. 事件统计")
    lines.append("")
    lines.append("| 事件类型 | 数量 |")
    lines.append("|----------|------|")
    for etype, count in types.most_common():
        lines.append(f"| `{etype}` | {count} |")
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## 数据来源")
    lines.append("")
    lines.append("- `agent_events` — 调度事件 + LLM 输入 + 工具 I/O")
    lines.append("- `agent_runs` — Agent 运行摘要")
    lines.append("- `endpoints` — 资产测绘入库接口")
    lines.append("- `data/logs/llm_usage.jsonl` — LLM 调用摘要(如有)")

    return "\n".join(lines)


async def write_audit_session_md(
    task_id: str,
    *,
    checkpoint: str = "asset_mapping",
    repo_path: str = "",
) -> Path | None:
    """写入 data/audit-sessions/{task_id}-after-{checkpoint}.md"""
    flow = await _fetch_flow_data(task_id, checkpoint=checkpoint)
    if flow is None:
        log.warning("write_audit_session_md: 任务不存在 %s", task_id)
        return None
    if not repo_path:
        repo_path = str((flow.get("task") or {}).get("repo_path") or "")
    body = render_audit_session_markdown(
        task_id, flow, checkpoint=checkpoint, repo_path=repo_path,
    )
    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = SESSIONS_DIR / f"{task_id}-after-{checkpoint}.md"
    out_path.write_text(body, encoding="utf-8")
    log.info("审计会话 MD 已写入: %s", out_path)
    return out_path


async def save_pause_checkpoint(task_id: str, state: dict[str, Any]) -> None:
    """把图状态 checkpoint 合并进 tasks.audit_plan._checkpoint,供 resume 续跑。"""
    from db.session import session_scope

    checkpoint = {
        "completed_phases": list(state.get("completed_phases") or []),
        "index_status": state.get("index_status", "unknown"),
        "require_asset_fallback": bool(state.get("require_asset_fallback")),
        "audit_mode_restricted": bool(state.get("audit_mode_restricted")),
        "endpoints_count": int(state.get("endpoints_count") or 0),
        "pause_after_phase": state.get("pause_after_phase") or "asset_mapping",
        "overview_done": bool(state.get("overview_done")),
        "phases": list(state.get("phases") or []),
        "need_report": state.get("need_report", True),
        "enable_reflection": state.get("enable_reflection", True),
        "index_error": state.get("index_error") or "",
    }
    async with session_scope() as session:
        row = (await session.execute(text(
            "SELECT audit_plan FROM tasks WHERE id = :id"
        ), {"id": task_id})).first()
        plan: dict = {}
        if row and row[0]:
            raw = row[0]
            if isinstance(raw, dict):
                plan = dict(raw)
            elif isinstance(raw, str):
                try:
                    plan = json.loads(raw)
                except json.JSONDecodeError:
                    plan = {}
        plan["_checkpoint"] = checkpoint
        pause_phase = checkpoint.get("pause_after_phase") or "asset_mapping"
        await session.execute(text(
            "UPDATE tasks SET audit_plan = CAST(:plan AS jsonb), "
            "last_successful_phase = :phase, current_phase = :phase "
            "WHERE id = :id"
        ), {
            "id": task_id,
            "plan": json.dumps(plan, ensure_ascii=False),
            "phase": pause_phase,
        })
