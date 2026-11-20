# -*- coding: utf-8 -*-
"""共享的 Java 注解提取逻辑。

route_map（正则扫源码）和 GitNexus（代码图谱）两条路径都需要提取
方法级/类级安全注解，产出统一格式:
    [{"name": "PreAuthorize", "args": "hasRole('ADMIN')", "level": "method", "line": 15}]

本模块提供两套入口:
- collect_security_annotations(text, method_ann_pos, class_pos)
  基于全文 + 位置，供 route_map 的 scan_spring_endpoints 使用。
- collect_annotations_from_sources(method_source, class_header, ...)
  基于源码片段，供 GitNexus 的 extract_apis 使用。
"""

from __future__ import annotations

import re

ROUTING_ANNS = frozenset({
    "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping",
})

_ROUTING_ANN_RE = re.compile(
    r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\b"
)

_CLASS_KW_RE = re.compile(
    r"^\s*(?:public\s+|abstract\s+|final\s+)*class\s+\w+", re.M
)

_METHOD_SIG_RE = re.compile(
    r"^\s*(?:(?:public|private|protected)\s+)?(?:static\s+)?(?:[\w<>,\s\[\]?]+)\s+(\w+)\s*\(",
    re.M,
)


def line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def extract_balanced_args(text: str) -> str:
    """text starts with '('; return inner content without outer parens."""
    if not text.startswith("("):
        return ""
    depth = 0
    for i, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[1:i].strip()
    return ""


def annotation_block_before(text: str, pos: int) -> tuple[str, int]:
    """Return (block_text, block_start_pos) for continuous annotations above pos."""
    before = text[:pos]
    lines = before.split("\n")
    block_lines: list[str] = []
    for line in reversed(lines):
        stripped = line.strip()
        if not stripped:
            if block_lines:
                block_lines.insert(0, line)
            continue
        if stripped.startswith("@"):
            block_lines.insert(0, line)
            continue
        if block_lines:
            if (
                stripped.endswith(")")
                or stripped.endswith(",")
                or stripped.startswith('"')
                or stripped.startswith("'")
                or stripped.startswith(")")
            ):
                block_lines.insert(0, line)
                continue
        break
    block_text = "\n".join(block_lines)
    if not block_text:
        return "", pos
    block_start = before.rfind(block_text)
    if block_start < 0:
        block_start = pos - len(block_text)
    return block_text, block_start


def extract_annotations(
    text_before: str, full_text: str, block_start_pos: int, level: str
) -> list[dict]:
    """Extract non-routing annotations from an annotation block."""
    results: list[dict] = []
    try:
        ann_re = re.compile(r"@(\w+)")
        for m in ann_re.finditer(text_before):
            name = m.group(1)
            if name in ROUTING_ANNS:
                continue
            abs_pos = block_start_pos + m.start()
            line = line_number_at(full_text, abs_pos)
            tail = text_before[m.end():]
            next_at = tail.find("@")
            segment = tail if next_at < 0 else tail[:next_at]
            segment = segment.lstrip()
            args = extract_balanced_args(segment) if segment.startswith("(") else ""
            results.append({"name": name, "args": args, "level": level, "line": line})
    except Exception:
        return []
    return results


# ---------------------------------------------------------------------------
# 入口 1: route_map 路径（全文 + 位置）
# ---------------------------------------------------------------------------


def collect_security_annotations(text: str, method_ann_pos: int, class_pos: int) -> list[dict]:
    """从全文中提取方法级 + 类级注解（route_map 使用）。"""
    out: list[dict] = []
    try:
        # 以方法签名为锚点向上收集整个注解块（覆盖路由注解前后的所有注解）
        sig = _METHOD_SIG_RE.search(text, method_ann_pos)
        anchor = sig.start() if sig else method_ann_pos
        block, start = annotation_block_before(text, anchor)
        if block:
            out.extend(extract_annotations(block, text, start, "method"))
        block, start = annotation_block_before(text, class_pos)
        if block:
            out.extend(extract_annotations(block, text, start, "class"))
    except Exception:
        return []
    return out


# ---------------------------------------------------------------------------
# 入口 2: GitNexus 路径（源码片段）
# ---------------------------------------------------------------------------


def collect_annotations_from_sources(
    method_source: str,
    class_header: str,
    *,
    method_file_start_line: int = 1,
) -> list[dict]:
    """从 GitNexus 切出的源码片段中提取方法级 + 类级注解。

    Parameters
    ----------
    method_source : str
        方法源码（含注解），对应 GitNexus 的 startLine..endLine 切片。
    class_header : str
        方法之上的全部文件内容（第 1 行到方法 startLine-1），含类级注解。
    method_file_start_line : int
        method_source 第一行在文件中的真实行号（1-based）。

    Returns
    -------
    list[dict]  格式同 route_map: [{name, args, level, line}]
    """
    out: list[dict] = []

    # 方法级: 以方法签名为锚点向上收集整个注解块
    # （覆盖路由注解前后的所有注解；找不到签名时退回路由注解锚点）
    sig = _METHOD_SIG_RE.search(method_source)
    if sig:
        anchor = sig.start()
    else:
        routing_match = _ROUTING_ANN_RE.search(method_source)
        anchor = routing_match.start() if routing_match else -1
    if anchor >= 0:
        block, start = annotation_block_before(method_source, anchor)
        if block:
            anns = extract_annotations(block, method_source, start, "method")
            for a in anns:
                a["line"] = method_file_start_line + a["line"] - 1
            out.extend(anns)

    # 类级: 在 class_header 中找 class 关键字，取其上方的注解块
    class_match = _CLASS_KW_RE.search(class_header)
    if class_match:
        block, start = annotation_block_before(class_header, class_match.start())
        if block:
            out.extend(extract_annotations(block, class_header, start, "class"))

    return out
