"""skill_mcp — Skill 搜索/按需加载(§6.4)。

sub-agent 在 ReAct 中通过 skill_load / skill_search 工具按需加载完整方法论。
这些工具由 tool_executor 统一包裹(重试/超时/熔断)。
"""

from __future__ import annotations

import logging
from pathlib import Path

from core.skill_loader import (
    MAX_BODY_LEN_NORMAL,
    SKILLS_DIR,
    find_skill_path,
    get_authority_hint,
    get_registry,
    is_skill_enabled,
    reload_registry,
)

log = logging.getLogger("audit.skill_mcp")

MAX_SKILL_CHARS = 20000
MAX_KNOWLEDGE_CHARS = 12000


async def skill_search(query: str) -> str:
    """搜索 Skill 知识库,返回匹配的方法论列表。搜索范围:name/description/tags。"""
    reg = get_registry()
    q = query.lower()
    scored: list[tuple[int, object]] = []
    for s in reg.skills.values():
        if not is_skill_enabled(s.name):
            continue
        score = 0
        if q in s.name.lower():
            score += 10
        if q in s.description.lower():
            score += 5
        if any(q in t.lower() for t in s.tags):
            score += 3
        if score > 0:
            scored.append((score, s))
    if not scored:
        return f"未找到与 '{query}' 相关的方法论。"
    scored.sort(key=lambda x: -x[0])
    lines = [f"找到 {len(scored)} 个方法论:\n"]
    for _, s in scored[:10]:
        auth_tag = " ⚡严格遵循" if s.authority == "expert" else ""
        lines.append(f"- **{s.name}**{auth_tag}")
        lines.append(f"  {s.description[:150]}")
        lines.append(f'  → `skill_load("{s.name}")`')
    return "\n".join(lines)


async def skill_load(skill_name: str) -> str:
    """加载完整 SKILL.md 方法论到上下文。

    支持子文件加载:
      "sqli-java" → SKILL.md 主文件(20KB 上限)
      "sqli-java/mybatis-bypass" → knowledge/mybatis-bypass.md(12KB 上限)
    """
    parts = skill_name.split("/", 1)
    base_name = parts[0]
    sub_file = parts[1] if len(parts) > 1 else None

    skill_path = find_skill_path(base_name)
    if not skill_path:
        return f"未找到 Skill '{base_name}'。用 skill_search 搜索。"

    if sub_file:
        sub_path = skill_path.parent / "knowledge" / f"{sub_file}.md"
        if not sub_path.exists():
            knowledge_dir = skill_path.parent / "knowledge"
            if knowledge_dir.exists():
                available = [f.stem for f in knowledge_dir.glob("*.md")]
                return f"未找到子文件 '{sub_file}'。可用: {available}"
            return f"Skill '{base_name}' 没有 knowledge/ 子目录。"
        content = sub_path.read_text(encoding="utf-8")
        if len(content) > MAX_KNOWLEDGE_CHARS:
            content = content[:MAX_KNOWLEDGE_CHARS] + f"\n\n... (已截断,原文 {len(content)} 字符)"
        return f"# 知识库: {base_name}/{sub_file}\n\n{content}"

    entry = get_registry().skills.get(base_name)
    content = skill_path.read_text(encoding="utf-8")
    authority_hint = get_authority_hint(entry.authority if entry else "")
    if len(content) > MAX_SKILL_CHARS:
        content = content[:MAX_SKILL_CHARS] + f"\n\n... (已截断,原文 {len(content)} 字符)"
    return f"# 已加载方法论: {base_name}\n{authority_hint}\n{content}"