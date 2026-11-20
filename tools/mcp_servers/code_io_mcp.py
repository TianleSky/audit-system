"""code_io_mcp — 代码读取/搜索(补 GitNexus 不覆盖的文件操作)。

§13.3 sub-agent ReAct 补读用:read_file / search_code。
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

from core.repo_manager import SKIP_DIRS

log = logging.getLogger("audit.code_io_mcp")

MAX_READ_CHARS = 30000
MAX_SEARCH_RESULTS = 50


async def read_file(path: str, start_line: int = 0, end_line: int = 0) -> str:
    """读取文件内容。可选行范围。"""
    p = Path(path)
    if not p.exists() or not p.is_file():
        return f"文件不存在: {path}"
    try:
        content = p.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        return f"读取失败: {exc}"
    lines = content.splitlines()
    if start_line > 0 or end_line > 0:
        s = max(0, start_line - 1) if start_line > 0 else 0
        e = end_line if end_line > 0 else len(lines)
        lines = lines[s:e]
        content = "\n".join(lines)
    if len(content) > MAX_READ_CHARS:
        content = content[:MAX_READ_CHARS] + f"\n\n... (已截断,原文 {len(content)} 字符)"
    return content


async def search_code(pattern: str, repo_path: str = "", file_suffix: str = "") -> str:
    """跨文件搜索代码模式。返回匹配的文件:行:内容。"""
    base = Path(repo_path) if repo_path else Path.cwd()
    if not base.exists():
        return f"路径不存在: {repo_path}"
    try:
        regex = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        return f"正则错误: {exc}"

    results: list[str] = []
    count = 0
    for entry in base.rglob("*"):
        if count >= MAX_SEARCH_RESULTS:
            results.append(f"... (结果超过 {MAX_SEARCH_RESULTS},已截断)")
            break
        if not entry.is_file():
            continue
        # 跳过非源码目录
        if any(p in SKIP_DIRS for p in entry.relative_to(base).parts[:-1]):
            continue
        if file_suffix and entry.suffix.lower() != f".{file_suffix.lstrip('.')}":
            continue
        try:
            content = entry.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        for i, line in enumerate(content.splitlines(), 1):
            if regex.search(line):
                rel = entry.relative_to(base)
                results.append(f"{rel}:{i}: {line.strip()[:200]}")
                count += 1
                if count >= MAX_SEARCH_RESULTS:
                    break
    if not results:
        return f"未找到匹配 '{pattern}' 的代码"
    return "\n".join(results)