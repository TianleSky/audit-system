"""从运行中任务导出单接口真实 LLM 提示词组合。"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

TASK = "task_1783606763_eb805878"
REPO = r"D:\Tools\AI\Aisast\WebGoat-2025.3"
EID = 2161  # POST /register.mvc


async def main() -> None:
    from sqlalchemy import text

    from agents.audit_context import build_business_data_json, build_endpoint_context
    from agents.endpoint_auditor import build_endpoint_prompt
    from agents.reflection_agent import build_reflection_prompt
    from core.config import get_config
    from core.gitnexus_preextractor import gitnexus_preextract
    from core.skill_loader import format_pending_skills_hint, inject_initial_skills, match_skills
    from db.catalog import get_catalog
    from db.session import session_scope

    async with session_scope() as s:
        ep_row = (
            await s.execute(
                text(
                    """
                    SELECT id, http_method, path, controller, function_name, file_path,
                           start_line, end_line, auth_status, auth_type, auth_methods, auth_evidence,
                           description, inputs, outputs
                    FROM endpoints WHERE task_id=:t AND id=:eid
                    """
                ),
                {"t": TASK, "eid": EID},
            )
        ).first()
        sp_row = (
            await s.execute(text("SELECT * FROM security_profile WHERE task_id=:t"), {"t": TASK})
        ).first()
        findings = (
            await s.execute(
                text(
                    """
                    SELECT vuln_type, severity, evidence, status, reflection_status
                    FROM vulnerabilities WHERE task_id=:t AND endpoint_id=:eid
                    """
                ),
                {"t": TASK, "eid": EID},
            )
        ).all()
        llm_reqs = (
            await s.execute(
                text(
                    """
                    SELECT sequence, event_type, agent_name, phase, message, metadata
                    FROM agent_events
                    WHERE task_id=:t AND event_type IN ('llm_request','llm_response','tool_call','tool_result')
                      AND (metadata::text ILIKE :eid OR metadata::text ILIKE :path OR message ILIKE :path)
                    ORDER BY sequence
                    """
                ),
                {"t": TASK, "eid": f"%{EID}%", "path": "%register.mvc%"},
            )
        ).all()
        # 粗规划：找 audit agent 的 llm_response 含 selected_types
        plan_rows = (
            await s.execute(
                text(
                    """
                    SELECT metadata FROM agent_events
                    WHERE task_id=:t AND agent_name='audit' AND event_type='llm_response'
                    ORDER BY sequence LIMIT 5
                    """
                ),
                {"t": TASK},
            )
        ).all()

    ep = dict(ep_row._mapping) if ep_row else {}
    sp: dict = {}
    if sp_row:
        for k, v in dict(sp_row._mapping).items():
            if k in ("id", "task_id", "created_at", "updated_at") or v is None:
                continue
            sp[k] = v

    gctx = await gitnexus_preextract(
        {
            "path": ep.get("path", ""),
            "http_method": ep.get("http_method", ""),
            "function_name": ep.get("function_name", ""),
            "controller": ep.get("controller", ""),
            "file_path": ep.get("file_path", ""),
            "start_line": ep.get("start_line"),
        },
        REPO,
    )

    audit_plan: dict = {"selected_types": [], "rationale": ""}
    for row in plan_rows:
        meta = row[0]
        if isinstance(meta, str):
            try:
                meta = json.loads(meta)
            except json.JSONDecodeError:
                continue
        if not isinstance(meta, dict):
            continue
        content = meta.get("content") or ""
        if "selected_types" in content:
            import re

            m = re.search(r"\{.*\}", content, re.DOTALL)
            if m:
                try:
                    audit_plan = json.loads(m.group(0))
                    break
                except json.JSONDecodeError:
                    pass

    if not audit_plan.get("selected_types"):
        audit_plan = {
            "selected_types": [
                "sqli", "xss", "idor", "csrf", "file_upload", "path_traversal",
                "deserialization", "info_leak", "weak_password", "auth_bypass", "rce",
            ],
            "rationale": "(未能从 events 解析,使用占位;以任务 audit 节点实际输出为准)",
        }

    task_attrs = {
        "project_type": "toc",
        "is_public": True,
        "gateway_auth": "unknown",
        "has_auth": False,
    }

    from db.catalog import catalog_entry_to_task_dict, get_catalog

    catalog_entries = list(get_catalog().entries.values())
    if audit_plan.get("selected_types"):
        selected = set(audit_plan["selected_types"])
        vuln_catalog = [
            catalog_entry_to_task_dict(e)
            for e in catalog_entries
            if e.id in selected
        ]
    else:
        vuln_catalog = [catalog_entry_to_task_dict(e) for e in catalog_entries]
    if not vuln_catalog:
        vuln_catalog = [catalog_entry_to_task_dict(e) for e in catalog_entries]

    business_data = build_business_data_json(ep, vuln_catalog, task_attrs)
    ctx = build_endpoint_context(ep, gctx, business_data)

    matched = match_skills(audit_plan.get("selected_types", []), "java", sp.get("tech_stack") or [])
    injected, pending = inject_initial_skills(matched)
    pending_hint = format_pending_skills_hint(pending)
    skills_active = bool(injected or pending)
    selected_types = audit_plan.get("selected_types", [])
    user_prompt = build_endpoint_prompt(ctx, selected_types, task_attrs)

    # EndpointAuditor system messages (full text from code)
    _discipline = (
        "你是白盒代码审计流水线的 Endpoint Sub-Agent,负责对**单个接口**做深度漏洞审计。\n"
        "你在一个 ReAct 循环中工作:每一步先用 Thought 分析当前证据缺口,再调用工具取证,"
        "再根据真实观测推进判断,直到证据足以下结论时给出 Final Answer。\n\n"
        "两条源码通道:通道1 是初始消息里预提取的 handler + callee 源码;"
        "通道2 是工具(read_file/search_code/list_files),用于补读调用链上更深的源码。\n"
        "预提取不足以闭合 source→sink 调用链时,必须走通道2补读,禁止凭空推断路径或行号。\n\n"
        "核心纪律:\n"
        "1. 一切结论以真实读到的源码为准;call_chain/file_path/line 必须来自工具读取结果,严禁编造。\n"
        "2. 反漏报优先:source 可达 sink 且无可靠 sanitizer 即应上报,证据不足时如实标低 evidence_grade,不轻易判 not_vuln。\n"
    )
    if skills_active:
        _discipline += (
            "3. 严格按已启用的 Skill 决策树与「最低必测自检」执行:自检未逐条通过不得标 not_vuln。\n"
            "4. 最终以固定字段的 findings JSON 作为 Final Answer。"
        )
    else:
        _discipline += "3. 最终以固定字段的 findings JSON 作为 Final Answer。"
    system_messages = [_discipline]
    for inj in injected:
        skill_text = inj.content
        if inj.authority_hint:
            skill_text = f"{inj.authority_hint}\n\n{skill_text}"
        system_messages.append(f"## 审计方法论: {inj.name}\n\n{skill_text[:3000]}{'...(truncated)' if len(skill_text)>3000 else ''}")

    auth_refl = None
    if ep.get("auth_status") == "auth":
        auth_refl = build_reflection_prompt(
            "auth",
            {
                "method": ep.get("http_method"),
                "path": ep.get("path"),
                "function_name": ep.get("function_name"),
                "auth_status": ep.get("auth_status"),
                "auth_type": ep.get("auth_type"),
                "auth_evidence_summary": str(ep.get("auth_evidence") or "")[:800],
            },
        )

    vuln_refls = []
    for i, f in enumerate(findings, 1):
        fd = dict(f._mapping)
        ev = fd.get("evidence")
        if isinstance(ev, str):
            try:
                ev = json.loads(ev)
            except json.JSONDecodeError:
                ev = ev[:500]
        vuln_refls.append(
            {
                "finding_index": i,
                "vuln_type": fd.get("vuln_type"),
                "severity": fd.get("severity"),
                "reflection_status": fd.get("reflection_status"),
                "prompt": build_reflection_prompt(
                    "vuln",
                    {
                        "method": ep.get("http_method"),
                        "path": ep.get("path"),
                        "vuln_type": fd.get("vuln_type"),
                        "severity": fd.get("severity"),
                        "evidence_summary": json.dumps(ev, ensure_ascii=False)[:1500]
                        if not isinstance(ev, str)
                        else str(ev)[:1500],
                    },
                    audit_plan=audit_plan,
                ),
            }
        )

    runtime_events = []
    for row in llm_reqs:
        d = dict(row._mapping)
        meta = d.get("metadata")
        if isinstance(meta, str):
            try:
                meta = json.loads(meta)
            except json.JSONDecodeError:
                pass
        runtime_events.append(
            {
                "sequence": d.get("sequence"),
                "event_type": d.get("event_type"),
                "agent_name": d.get("agent_name"),
                "phase": d.get("phase"),
                "message": d.get("message"),
                "metadata": meta,
            }
        )

    out_path = ROOT / "data" / "audit-sessions" / "task_1783606763_register.mvc-真实提示词组合.md"
    lines = [
        "# 真实任务单接口 LLM 提示词组合",
        "",
        f"- **任务**: `{TASK}`",
        f"- **接口**: `{ep.get('http_method')} {ep.get('path')}` (endpoint_id={EID})",
        f"- **队列状态**: success（已于本任务真实跑完）",
        f"- **GitNexus 预提取**: handler + {len(gctx.get('callee_sources') or [])} callees",
        f"- **Findings 入库**: {len(findings)} 条",
        f"- **数据截取时间**: 任务运行中 snapshot",
        "",
        "---",
        "",
        "## 阶段 0：GitNexus 预提取（无 LLM，但决定首包大小）",
        "",
        f"- handler 源码长度: **{len(gctx.get('handler_source') or '')}** 字符",
        f"- callees: **{[c.get('name') for c in (gctx.get('callee_sources') or [])]}**",
        "",
        "### handler 源码（真实前 80 行）",
        "",
        "```java",
        *(gctx.get("handler_source") or "").splitlines()[:80],
        "```",
        "",
    ]

    for i, cs in enumerate(gctx.get("callee_sources") or [], 1):
        lines += [
            f"### callee {i}: `{cs.get('name')}` ({cs.get('file_path')})",
            "",
            "```java",
            *(cs.get("source") or "").splitlines()[:40],
            ("...(truncated)" if len((cs.get("source") or "").splitlines()) > 40 else ""),
            "```",
            "",
        ]

    lines += [
        "---",
        "",
        "## 阶段 1：EndpointAuditor — 第 1 轮 LLM 输入（真实组装）",
        "",
        "以下为代码 `build_endpoint_prompt()` + `EndpointAuditor.__init__` 用**本任务 DB 数据**现场拼出的内容。",
        "",
    ]

    for i, sm in enumerate(system_messages, 1):
        lines += [f"### System #{i}", "", "```text", sm, "```", ""]

    lines += [
        "### User（首条，完整真实组装）",
        "",
        f"> 总长度 **{len(user_prompt)}** 字符",
        "",
        "```markdown",
        user_prompt,
        "```",
        "",
        "### Tools（传给模型的 function schemas）",
        "",
        "`read_file` · `search_code` · `list_files`",
        "",
        "---",
        "",
        "## 阶段 2：EndpointAuditor — 运行时后续轮（来自 agent_events 真实记录）",
        "",
        f"共匹配 **{len(runtime_events)}** 条 llm/tool 事件（metadata/message 含 register.mvc 或 endpoint_id=2161）。",
        "",
    ]

    if runtime_events:
        for ev in runtime_events[:30]:
            lines += [
                f"### seq={ev['sequence']} `{ev['event_type']}` agent={ev.get('agent_name')} phase={ev.get('phase')}",
                "",
                f"message: {ev.get('message')}",
                "",
            ]
            meta = ev.get("metadata")
            if meta:
                snippet = json.dumps(meta, ensure_ascii=False, indent=2)
                if len(snippet) > 4000:
                    snippet = snippet[:4000] + "\n...(truncated)"
                lines += ["```json", snippet, "```", ""]
    else:
        lines += ["（events 表未按 endpoint_id 落库，或未匹配到；可在 Web UI 任务页查看 endpoint_auditor 流）", ""]

    lines += [
        "---",
        "",
        "## 阶段 3：架构复审 auth（全局鉴权结论复审,不逐接口）",
        "",
        f"DB 中 `auth_status={ep.get('auth_status')}`，reflection_auth **不会**为本接口单独开 LLM 会话。",
        "",
    ]
    if auth_refl:
        lines += ["```text", auth_refl, "```", ""]

    lines += [
        "---",
        "",
        "## 阶段 4：漏洞复审 vuln（每条 finding 一次，真实 prompt 模板 + 本任务 finding）",
        "",
    ]

    if vuln_refls:
        for vr in vuln_refls:
            lines += [
                f"### Finding #{vr['finding_index']}: {vr['vuln_type']} ({vr['severity']}) reflection={vr['reflection_status']}",
                "",
                "```text",
                vr["prompt"],
                "```",
                "",
            ]
    else:
        lines += ["本接口当前 **0 条 findings 入库**（endpoint_auditor 可能输出空 findings 或尚未写入 vulnerabilities 表）。", ""]

    lines += [
        "---",
        "",
        "## 附录：business_data JSON（真实，未截断版见 user prompt 内；此处仅结构）",
        "",
        "```json",
        json.dumps(
            {
                k: ("...(见 user prompt)" if k == "source_code" else v)
                for k, v in business_data.items()
            },
            ensure_ascii=False,
            indent=2,
            default=str,
        )[:12000],
        "```",
        "",
        "## 附录：security_profile（本任务真实入库）",
        "",
        "```json",
        json.dumps(sp, ensure_ascii=False, indent=2, default=str)[:8000],
        "```",
        "",
        "## 附录：audit_plan（解析自任务 events 或占位）",
        "",
        "```json",
        json.dumps(audit_plan, ensure_ascii=False, indent=2),
        "```",
        "",
    ]

    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {out_path}")
    print(f"user_prompt_len={len(user_prompt)} findings={len(findings)} runtime_events={len(runtime_events)}")


if __name__ == "__main__":
    asyncio.run(main())
