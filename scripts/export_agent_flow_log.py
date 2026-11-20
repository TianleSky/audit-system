"""Export agent-flow data to a markdown log file."""
from __future__ import annotations

import json
import sys
import urllib.request
from collections import Counter
from datetime import datetime
from pathlib import Path

BASE = "http://127.0.0.1:7788/api"
DEFAULT_TASK = "task_1783086870_2627b358"
OUT_DIR = Path(__file__).resolve().parents[1] / "data" / "logs"


def get(path: str) -> dict:
    with urllib.request.urlopen(BASE + path, timeout=60) as resp:
        return json.loads(resp.read().decode())


def trunc(text: str, limit: int) -> str:
    text = text or ""
    return text[:limit] + ("..." if len(text) > limit else "")


def main(task_id: str = DEFAULT_TASK) -> Path:
    task = get(f"/tasks/{task_id}")
    flow = get(f"/tasks/{task_id}/agent-flow?limit=500")

    lines: list[str] = []
    lines.append("# Agent 流转日志")
    lines.append("")
    lines.append(f"> 任务 `{task_id}` · 生成时间 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")

    lines.append("## 任务概览")
    lines.append("")
    lines.append("| 字段 | 值 |")
    lines.append("|------|-----|")
    for label, key in [
        ("仓库路径", "repo_path"),
        ("状态", "status"),
        ("当前阶段", "current_phase"),
        ("上次成功阶段", "last_successful_phase"),
        ("审计模式", "audit_mode"),
        ("创建时间", "created_at"),
    ]:
        val = task.get(key, "")
        if key == "created_at":
            val = str(val)[:19]
        lines.append(f"| {label} | `{val}` |")
    lines.append("")

    lines.append("## 流水线阶段")
    lines.append("")
    lines.append("```")
    lines.append(
        "START → intent → prepare → recon → reflection_auth → audit"
        " → reflection_vuln → summary → report → END"
    )
    lines.append("```")
    lines.append("")
    lines.append("| 节点 | 标签 | 负责 Agent | 阶段 | 状态 |")
    lines.append("|------|------|-----------|------|------|")
    for step in flow.get("pipeline", []):
        agents = ", ".join(step.get("agents", []))
        lines.append(
            f"| {step.get('node')} | {step.get('label')} | {agents} "
            f"| {step.get('phase', '')} | {step.get('status')} |"
        )
    lines.append("")

    lines.append("## 数据库入库统计")
    lines.append("")
    db = flow.get("db_records", {})
    labels = {
        "endpoints": "接口 (endpoints)",
        "findings": "漏洞 (vulnerabilities)",
        "review_log": "审核留痕 (review_log)",
        "blackboard_facts": "黑板事实 (blackboard_facts)",
        "agent_events": "Agent 事件 (agent_events)",
    }
    lines.append("| 表/类型 | 记录数 |")
    lines.append("|---------|--------|")
    for key, label in labels.items():
        lines.append(f"| {label} | {db.get(key, 0)} |")
    lines.append("")

    lines.append("## Agent 运行记录")
    lines.append("")
    runs = flow.get("agent_runs", [])
    if runs:
        lines.append("| ID | 角色 | 状态 | 轮数 | Token | 开始 | 结束 |")
        lines.append("|----|------|------|------|-------|------|------|")
        for r in runs:
            finished = r.get("finished_at") or "-"
            lines.append(
                f"| {r.get('id')} | {r.get('agent_role')} | {r.get('status')} "
                f"| {r.get('rounds', 0)} | {r.get('token_usage', 0)} "
                f"| {str(r.get('started_at', ''))[:19]} | {str(finished)[:19]} |"
            )
    else:
        lines.append("_暂无_")
    lines.append("")

    timeline = flow.get("timeline", [])
    types = Counter(e.get("event_type", "") for e in timeline)
    desc = {
        "task_start": "任务启动",
        "task_complete": "任务完成",
        "task_stuck": "任务卡住",
        "phase_start": "阶段开始",
        "phase_complete": "阶段完成",
        "llm_request": "LLM 输入（发给模型的 messages）",
        "thinking_start": "思考开始",
        "thinking_end": "思考结束/输出",
        "tool_call": "工具调用",
        "tool_result": "工具返回",
        "finding_new": "发现漏洞",
    }
    lines.append("## 事件类型统计")
    lines.append("")
    lines.append("| 事件类型 | 数量 | 说明 |")
    lines.append("|----------|------|------|")
    for etype, count in types.most_common():
        lines.append(f"| `{etype}` | {count} | {desc.get(etype, '')} |")
    lines.append("")

    lines.append("## LLM 输入记录 (llm_request)")
    lines.append("")
    lines.append("每轮 Agent 调用 LLM 前记录的 prompt messages（单条截断至 1500 字）。")
    lines.append("")
    llm_reqs = [e for e in timeline if e.get("event_type") == "llm_request"]
    for i, evt in enumerate(llm_reqs[:30], 1):
        md = evt.get("metadata") or {}
        phase = evt.get("phase") or "-"
        lines.append(
            f"### [{i}] seq={evt.get('sequence')} · agent={evt.get('agent_name')} · phase={phase}"
        )
        lines.append("")
        lines.append(f"- 时间: {str(evt.get('created_at', ''))[:19]}")
        lines.append(f"- 轮次: {md.get('iteration', '-')} · 可用工具数: {md.get('tools_count', 0)}")
        lines.append("")
        for msg in md.get("messages") or []:
            role = msg.get("role", "?")
            content = (msg.get("content") or "").strip()
            if content:
                lines.append(f"**[{role}]**")
                lines.append("")
                lines.append("```")
                lines.append(trunc(content, 1500))
                lines.append("```")
                lines.append("")
            for tc in msg.get("tool_calls") or []:
                lines.append(f"**[tool_call] {tc.get('name')}**")
                lines.append("")
                lines.append("```json")
                lines.append(trunc(tc.get("arguments") or "", 800))
                lines.append("```")
                lines.append("")
    if len(llm_reqs) > 30:
        lines.append(
            f"_… 另有 {len(llm_reqs) - 30} 条 llm_request 未展开，"
            f"完整数据见 API `/api/tasks/{task_id}/agent-flow`_"
        )
    lines.append("")

    lines.append("## 工具调用摘要（前 20 条）")
    lines.append("")
    tool_events = [e for e in timeline if e.get("event_type") in ("tool_call", "tool_result")]
    for evt in tool_events[:20]:
        md = evt.get("metadata") or {}
        tool = evt.get("tool_name") or md.get("tool_name") or "-"
        lines.append(
            f"- **seq {evt.get('sequence')}** `{evt.get('event_type')}` · "
            f"`{tool}` · agent={evt.get('agent_name')}"
        )
        for label, key in (("输入", "tool_input"), ("输出", "tool_output")):
            val = evt.get(key) or md.get(key.replace("tool_", "tool_"))
            if key == "tool_input":
                val = evt.get("tool_input") or md.get("tool_input")
            else:
                val = evt.get("tool_output") or md.get("tool_output")
            if val:
                s = val if isinstance(val, str) else json.dumps(val, ensure_ascii=False)
                lines.append(f"  - {label}: `{trunc(s, 200)}`")
    lines.append("")

    lines.append("## 阶段事件时间线")
    lines.append("")
    for evt in timeline:
        et = evt.get("event_type") or ""
        if not et.startswith(("task_", "phase_")):
            continue
        lines.append(
            f"- **seq {evt.get('sequence')}** `{et}` · {evt.get('message') or ''} "
            f"· agent={evt.get('agent_name')} · phase={evt.get('phase') or '-'} "
            f"· {str(evt.get('created_at', ''))[:19]}"
        )
    lines.append("")

    lines.append("## LLM 调用摘要 (jsonl)")
    lines.append("")
    lines.append("来自 `data/logs/llm_usage.jsonl`，每条仅保留 300 字摘要。")
    lines.append("")
    for rec in (flow.get("llm_logs") or [])[-15:]:
        role = rec.get("agent_role") or rec.get("caller") or "?"
        lines.append(f"### {rec.get('timestamp', '')} · {role} · {rec.get('model', '')}")
        lines.append(
            f"- Token: in={rec.get('input_tokens', 0)} out={rec.get('output_tokens', 0)} "
            f"· {rec.get('elapsed_ms', 0)}ms"
        )
        if rec.get("req_summary"):
            lines.append(f"- 请求: {rec['req_summary']}")
        if rec.get("resp_summary"):
            lines.append(f"- 响应: {rec['resp_summary']}")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## 数据来源")
    lines.append("")
    lines.append(f"- API: `GET /api/tasks/{task_id}/agent-flow`")
    lines.append("- 事件表: `agent_events`")
    lines.append("- 运行表: `agent_runs`")
    lines.append("- LLM 摘要: `data/logs/llm_usage.jsonl`")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_path = OUT_DIR / f"agent-flow-{task_id}.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(out_path)
    print(f"lines={len(lines)} llm_requests={len(llm_reqs)} events={len(timeline)}")
    return out_path


if __name__ == "__main__":
    tid = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_TASK
    main(tid)
