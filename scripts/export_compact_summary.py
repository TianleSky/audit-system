"""Export compact arch_audit summary + copy full MDs to data/reports/."""
from __future__ import annotations

import json
import shutil
import sys
import urllib.request
from collections import Counter
from datetime import datetime
from pathlib import Path

BASE = "http://127.0.0.1:7788/api"
ROOT = Path(__file__).resolve().parents[1]
REPORTS_DIR = ROOT / "data" / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def get(path: str) -> dict:
    with urllib.request.urlopen(BASE + path, timeout=30) as r:
        return json.loads(r.read().decode())


def main(task_id: str) -> None:
    task = get(f"/tasks/{task_id}")
    flow = get(f"/tasks/{task_id}/agent-flow?limit=500")
    db = flow.get("db_records", {})
    runs = flow.get("agent_runs", [])
    timeline = flow.get("timeline", [])

    sched = [
        e for e in timeline
        if (e.get("event_type") or "").startswith(("task_", "phase_", "recon_", "arch_"))
    ]
    llm = [e for e in timeline if e.get("event_type") == "llm_request"]
    tools = [e for e in timeline if e.get("event_type") in ("tool_call", "tool_result")]

    lines: list[str] = []
    lines.append("# WebGoat 架构审计记录（精简版）")
    lines.append("")
    lines.append(f"> 任务 `{task_id}` · 生成 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("> 靶场: D:\\Tools\\AI\\Aisast\\WebGoat-2025.3")
    lines.append("")
    lines.append("## 1. 任务状态")
    lines.append("")
    lines.append("| 字段 | 值 |")
    lines.append("|------|-----|")
    for key, label in [
        ("status", "状态"),
        ("current_phase", "当前阶段"),
        ("last_successful_phase", "上次成功阶段"),
        ("audit_mode", "审计模式"),
    ]:
        lines.append(f"| {label} | `{task.get(key, '')}` |")
    lines.append("")
    lines.append("## 2. 数据库入库")
    lines.append("")
    lines.append("| 表 | 记录数 |")
    lines.append("|----|--------|")
    for key, label in [
        ("endpoints", "接口 endpoints"),
        ("agent_events", "Agent 事件"),
        ("findings", "漏洞"),
        ("review_log", "复审留痕"),
    ]:
        lines.append(f"| {label} | {db.get(key, 0)} |")
    lines.append("")
    lines.append("## 3. 调度事件")
    lines.append("")
    for e in sched[:30]:
        msg = (e.get("message") or "")[:120]
        lines.append(f"- seq {e.get('sequence')} `{e.get('event_type')}` — {msg}")
    if len(sched) > 30:
        lines.append(f"- … 共 {len(sched)} 条调度事件")
    lines.append("")
    lines.append("## 4. Agent 运行")
    lines.append("")
    for r in runs:
        lines.append(
            f"- {r.get('agent_role')}: {r.get('status')}, "
            f"轮数={r.get('rounds', 0)}, token={r.get('token_usage', 0)}"
        )
    lines.append("")
    lines.append("## 5. LLM 输入摘要（前 5 条）")
    lines.append("")
    for i, e in enumerate(llm[:5], 1):
        md = e.get("metadata") or {}
        content = ""
        for m in md.get("messages") or []:
            if m.get("role") == "user" and m.get("content"):
                content = str(m["content"])[:500]
                break
        lines.append(f"### 5.{i} seq={e.get('sequence')} agent={e.get('agent_name')}")
        lines.append("")
        lines.append("```")
        lines.append(content or "(无 user 内容)")
        lines.append("```")
        lines.append("")
    lines.append(f"共 {len(llm)} 条 LLM 请求，完整版见完整文档。")
    lines.append("")
    lines.append("## 6. 工具调用统计")
    lines.append("")
    tc = Counter(
        (e.get("tool_name") or (e.get("metadata") or {}).get("tool_name") or "?")
        for e in tools if e.get("event_type") == "tool_call"
    )
    for name, cnt in tc.most_common(15):
        lines.append(f"- `{name}`: {cnt} 次")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 完整文档")
    lines.append("")
    lines.append("- 精简版: `webgoat-arch-audit-summary.md`")
    lines.append("- 会话详录: `webgoat-arch-audit-session.md`")
    lines.append("- 流转日志: `webgoat-arch-audit-flow.md`")

    (REPORTS_DIR / "webgoat-arch-audit-summary.md").write_text("\n".join(lines), encoding="utf-8")

    src_session = ROOT / "data" / "audit-sessions" / f"{task_id}-after-arch_audit.md"
    src_flow = ROOT / "data" / "logs" / f"agent-flow-{task_id}.md"
    if src_session.exists():
        shutil.copy2(src_session, REPORTS_DIR / "webgoat-arch-audit-session.md")
    if src_flow.exists():
        shutil.copy2(src_flow, REPORTS_DIR / "webgoat-arch-audit-flow.md")

    for name in ("webgoat-arch-audit-summary.md", "webgoat-arch-audit-session.md", "webgoat-arch-audit-flow.md"):
        p = REPORTS_DIR / name
        if p.exists():
            print(f"{p} ({p.stat().st_size} bytes)")


if __name__ == "__main__":
    tid = sys.argv[1] if len(sys.argv) > 1 else "task_1783861348_407fb3d2"
    main(tid)
