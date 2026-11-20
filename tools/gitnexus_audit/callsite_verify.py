"""鉴权调用点确定性核验(纯文本、零 LLM)。

为 auth_trace 的追溯命中提供源码级校验,修复两类误判:
  P4: Cypher 只按 (function, file_path) 匹配,调用点可能落在同文件
      其他方法内(tokenInfo 案例)→ extract_function_body + find_callsite。
  P1: 2/3 跳间接命中继承 primitive 的 is_mandatory,但中间方法可能
      吞异常返回 null(getIfLogin 案例)→ check_exception_propagation。

实现要点:
  - Java 用括号配平从 startLine 截取函数体;
  - PHP/Python 用函数边界启发式(def/function 到下一同级定义);
  - 截取失败一律返回保守值(None / not_checked),不硬判。
"""

from __future__ import annotations

import re
from pathlib import Path

# 核验结论常量
VERIFIED_PROPAGATES = "verified_propagates"
SWALLOWS_EXCEPTION = "swallows_exception"
NOT_CHECKED = "not_checked"

# 吞异常返回特征:catch 块内直接返回 null/false/空值
_SWALLOW_RETURN = re.compile(
    r"return\s+(null|false|0|\"\"|''|Optional\.empty\(\)|Collections\.emptyList\(\)|"
    r"new\s+ArrayList<>\(\)|new\s+HashMap<>\(\)|-1)\s*;",
)
# catch 后重新抛出
_CATCH_RETHROW = re.compile(r"catch\s*\([^)]*\)\s*\{[^{}]*\bthrow\b")
# try-catch 块定位
_TRY_RE = re.compile(r"\btry\s*\{")
_CATCH_RE = re.compile(r"\bcatch\s*\(")

_JAVA_STRING = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
_JAVA_LINE_COMMENT = re.compile(r"//[^\n]*")
_JAVA_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)


def _strip_noise(text: str) -> str:
    """去注释与字符串字面量,用等长空格替换(保留换行)。

    关键:输出与输入逐字符等长,保证后续基于 cleaned 的索引可直接
    用于原始文本切片;行号亦保持对齐。
    """

    def _blank(m: re.Match) -> str:
        return "".join(ch if ch == "\n" else " " for ch in m.group(0))

    # 顺序关键:先去字符串字面量(字符串内可能含 // /* 或括号),再去注释
    text = _JAVA_STRING.sub(_blank, text)
    text = _JAVA_BLOCK_COMMENT.sub(_blank, text)
    text = _JAVA_LINE_COMMENT.sub(_blank, text)
    return text


def extract_function_body(
    source: str, start_line: int, lang: str = "java"
) -> tuple[str, int] | None:
    """从源码截取 start_line 起始的函数体。

    返回 (body_text, body_first_line),body_first_line 为函数体首行
    (1-based 绝对行号);截取失败返回 None。

    Java: 从 start_line 起找第一个 '{' 做括号配平。
    PHP/Python: 从 start_line 的 def/function 定义到下一个同级定义前。
    """
    lines = source.split("\n")
    if start_line < 1 or start_line > len(lines):
        return None

    lang = (lang or "java").lower()
    if lang in ("php", "python"):
        return _extract_by_definition_boundary(lines, start_line, lang)
    return _extract_by_brace_matching(lines, start_line)


def _extract_by_brace_matching(lines: list[str], start_line: int) -> tuple[str, int] | None:
    """Java 括号配平截取函数体。"""
    seg = "\n".join(lines[start_line - 1:])
    cleaned = _strip_noise(seg)
    open_idx = cleaned.find("{")
    if open_idx < 0:
        return None
    depth = 0
    for i in range(open_idx, len(cleaned)):
        ch = cleaned[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                body = seg[open_idx + 1 : i]
                body_start = start_line + cleaned[: open_idx + 1].count("\n")
                return body, body_start
    return None


def _extract_by_definition_boundary(
    lines: list[str], start_line: int, lang: str
) -> tuple[str, int] | None:
    """PHP/Python 函数边界启发式:从定义行到下一个同级定义。"""
    if lang == "python":
        def_re = re.compile(r"^\s*def\s+\w+|^\s*class\s+\w+")
    else:
        def_re = re.compile(r"^\s*(?:public|private|protected|static|\s)*function\s+\w+")

    first = lines[start_line - 1]
    if not def_re.match(first):
        # start_line 可能指向定义前一行的注解/装饰器,向下找定义行
        found = None
        for idx in range(start_line - 1, min(start_line + 3, len(lines))):
            if def_re.match(lines[idx]):
                found = idx
                break
        if found is None:
            return None
        start_line = found + 1
        first = lines[start_line - 1]

    indent = len(first) - len(first.lstrip())
    end = len(lines)
    for idx in range(start_line, len(lines)):
        line = lines[idx]
        if not line.strip():
            continue
        cur_indent = len(line) - len(line.lstrip())
        if cur_indent <= indent and def_re.match(line):
            end = idx
            break
    body = "\n".join(lines[start_line - 1 : end])
    return body, start_line


def find_callsite(body: str, body_start_line: int, method: str) -> int | None:
    """在函数体内查找对 method 的调用,返回绝对行号(1-based)。

    匹配 `method(` 形式(允许 obj. 前缀);排除方法定义本身(前面带返回类型
    声明的行不视为调用)。未命中返回 None。
    """
    if not body or not method:
        return None
    # 允许 obj.method(...) 形式调用;仅排除更长标识符的尾部误匹配
    call_re = re.compile(r"(?<!\w)" + re.escape(method) + r"\s*\(")
    # 方法定义特征:名称前是类型声明或 function/def 关键字
    # 注意:字符类不含 '=' 与 '('，避免 `Type x = obj.method(` 回溯误匹配
    def_re = re.compile(
        r"^\s*(?:(?:public|private|protected|static|final|synchronized|abstract|native)\s+)*"
        r"[\w$<>\[\],.\s]+\s" + re.escape(method) + r"\s*\(",
    )
    for offset, line in enumerate(body.split("\n")):
        if not call_re.search(line):
            continue
        stripped = line.strip()
        # 排除定义行与含 function/def 关键字的声明
        if re.search(r"\b(function|def)\s+" + re.escape(method), stripped):
            continue
        if def_re.match(line) and not re.search(
            r"[=:(,]\s*[\w$.]*" + re.escape(method) + r"\s*\(", line
        ):
            # 形如 `public X method(...)` 的定义行,但若同行还有调用表达式则保留
            continue
        return body_start_line + offset
    return None


def check_exception_propagation(body: str, auth_method: str) -> str:
    """核验函数体内对鉴权方法的调用是否被 try-catch 吞异常。

    返回:
      verified_propagates — 直接调用且无 try-catch 包裹(或 catch 后 throw)
      swallows_exception  — 调用被 try-catch 包裹且 catch 内返回 null/false 等
      not_checked         — 函数体内未找到调用或无法判定
    """
    if not body or not auth_method:
        return NOT_CHECKED
    # 允许 obj.method(...) 形式调用
    call_re = re.compile(r"(?<!\w)" + re.escape(auth_method) + r"\s*\(")
    cleaned = _strip_noise(body)
    if not call_re.search(cleaned):
        return NOT_CHECKED

    # 定位所有 try 块的 [start, end) 区间,判断调用点是否被包裹
    try_spans = _try_block_spans(cleaned)
    call_positions = [m.start() for m in call_re.finditer(cleaned)]

    wrapped = [pos for pos in call_positions if any(s <= pos < e for s, e in try_spans)]
    if not wrapped:
        return VERIFIED_PROPAGATES  # 无 try-catch 包裹,异常直接向上传播

    # 被包裹:检查对应 catch 块是否 rethrow
    if _CATCH_RETHROW.search(cleaned):
        return VERIFIED_PROPAGATES
    # catch 内吞异常返回
    for start, end in try_spans:
        catch_seg = cleaned[end:]
        # 截取紧随 try 块的 catch 段(到下一个顶层语句,粗略取 500 字符)
        catch_seg = catch_seg[:500]
        if _SWALLOW_RETURN.search(catch_seg):
            return SWALLOWS_EXCEPTION
    # 有 try-catch 但无法确认吞异常或重抛 → 保守不判
    return NOT_CHECKED


def _try_block_spans(cleaned: str) -> list[tuple[int, int]]:
    """返回所有 try {...} 块的字符区间 [start_of_body, end_of_body)。"""
    spans: list[tuple[int, int]] = []
    for m in _TRY_RE.finditer(cleaned):
        brace_idx = cleaned.find("{", m.start())
        if brace_idx < 0:
            continue
        depth = 0
        for i in range(brace_idx, len(cleaned)):
            if cleaned[i] == "{":
                depth += 1
            elif cleaned[i] == "}":
                depth -= 1
                if depth == 0:
                    spans.append((brace_idx + 1, i))
                    break
    return spans


def read_source_file(repo_path: str | Path, file_path: str) -> str | None:
    """按仓库路径解析并读取源码文件。相对/绝对路径均尝试;失败返回 None。"""
    if not file_path:
        return None
    fp = file_path.replace("\\", "/")
    candidates: list[Path] = []
    p = Path(fp)
    if p.is_absolute():
        candidates.append(p)
    repo = Path(repo_path)
    candidates.append(repo / fp)
    # GitNexus 可能给出带前缀的相对路径,尝试去掉前若干段对齐仓库根
    parts = Path(fp).parts
    for cut in range(1, min(4, len(parts))):
        candidates.append(repo / Path(*parts[cut:]))
    for cand in candidates:
        try:
            if cand.is_file():
                return cand.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return None
