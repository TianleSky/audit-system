"""Extract one-line business description for HTTP endpoints."""

from __future__ import annotations

import re

ROUTE_NAME_RE = re.compile(r"""->name\s*\(\s*['"]([^'"]+)['"]\s*\)""")
LINE_COMMENT_RE = re.compile(r"//\s*(.+?)\s*$")
BLOCK_COMMENT_RE = re.compile(r"/\*\*\s*(.+?)\s*\*/", re.DOTALL)
OPERATION_SUMMARY_RE = re.compile(
    r"@(?:Operation|ApiOperation)\s*\([^)]*?(?:summary|value)\s*=\s*['\"]([^'\"]+)['\"]",
    re.DOTALL,
)
REQUEST_MAPPING_DESC_RE = re.compile(
    r"@RequestMapping\s*\([^)]*?(?:value|path)\s*=\s*['\"]([^'\"]+)['\"][^)]*\)",
    re.DOTALL,
)

_ROUTE_NAME_SKIP_PREFIXES = ("hr.", "api.", "App\\", "onboard.", "Onboard.")


def _clean(text: str) -> str:
    text = re.sub(r"\s+", " ", (text or "").strip())
    return text.strip(" *")


def _is_business_label(text: str) -> bool:
    if not text:
        return False
    if re.search(r"[\u4e00-\u9fff]", text):
        return True
    if any(text.startswith(prefix) for prefix in _ROUTE_NAME_SKIP_PREFIXES):
        return False
    if "." in text and text.count(".") >= 2:
        return False
    if len(text) > 48:
        return False
    return bool(re.search(r"[A-Za-z\u4e00-\u9fff]", text))


def _first_javadoc_sentence(text: str) -> str:
    block = BLOCK_COMMENT_RE.search(text or "")
    if not block:
        return ""
    body = block.group(1)
    lines: list[str] = []
    for line in body.splitlines():
        line = line.strip().lstrip("*").strip()
        if not line or line.startswith("@"):
            continue
        lines.append(line)
    if not lines:
        return ""
    sentence = lines[0]
    for sep in ("。", ".", "；", ";"):
        if sep in sentence:
            sentence = sentence.split(sep, 1)[0] + (sep if sep in "。；" else "")
            break
    return _clean(sentence)


def extract_php_route_description(
    route_file_content: str,
    *,
    method_name: str,
    controller: str,
) -> str:
    """Extract business description from Laravel routes file near a handler."""
    if not route_file_content or not method_name:
        return ""

    needles = (
        f"{controller}::class, '{method_name}'",
        f'{controller}::class, "{method_name}"',
        f"'{method_name}'",
        f'"{method_name}"',
    )
    pos = -1
    for needle in needles:
        pos = route_file_content.find(needle)
        if pos >= 0:
            break
    if pos < 0:
        return ""

    line_start = route_file_content.rfind("\n", 0, pos) + 1
    line_end = route_file_content.find("\n", pos)
    if line_end < 0:
        line_end = len(route_file_content)
    line = route_file_content[line_start:line_end]

    stmt_end = route_file_content.find(";", pos)
    if stmt_end < 0:
        stmt_end = line_end
    segment = route_file_content[line_start : stmt_end + 1]

    name_match = ROUTE_NAME_RE.search(segment)
    if name_match:
        candidate = _clean(name_match.group(1))
        if _is_business_label(candidate):
            return candidate

    comment_match = LINE_COMMENT_RE.search(line)
    if comment_match:
        candidate = _clean(comment_match.group(1))
        if candidate:
            return candidate

    prev_start = route_file_content.rfind("\n", 0, max(0, line_start - 1))
    prev_line = route_file_content[prev_start + 1 : line_start].strip()
    if prev_line.startswith("//"):
        return _clean(prev_line[2:])

    return ""


def extract_java_description(*, method_source: str = "", class_header: str = "") -> str:
    """Extract business description from Java annotations or Javadoc."""
    preamble = (class_header or "") + "\n" + (method_source or "")
    op_match = OPERATION_SUMMARY_RE.search(preamble)
    if op_match:
        return _clean(op_match.group(1))

    jd = _first_javadoc_sentence(method_source)
    if jd:
        return jd

    jd = _first_javadoc_sentence(class_header)
    if jd:
        return jd

    return ""


def summarize_api(
    *,
    controller: str,
    function: str,
    path: str = "",
    description: str = "",
) -> str:
    """Fallback one-line summary when no explicit description exists."""
    if description:
        return _clean(description)
    if path:
        return _clean(f"{controller}.{function} — {path}")
    return _clean(f"{controller}.{function}")