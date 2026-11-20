"""File-reading tools for agents.

Refactored from code_tools.py into AgentTool subclasses following
DeepAudit's pattern. Each tool is a self-contained class instance
with name/description/execute().

Tools:
  read_file   - read a file with line numbers, range support, path-safety
  search_code - regex/keyword search across source files with context
  list_files  - list directory contents (project structure overview)
  route_map   - discover Spring HTTP endpoints (recon phase 1, no external CLI)
"""
from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path
from typing import Any

from core.tools.base import AgentTool, ToolResult

# Directories skipped during file tree walks.
SKIP_DIRS = frozenset({
    ".git", ".gitnexus", ".idea", ".vscode", "node_modules",
    "target", "build", "dist", "out", ".gradle", ".mvn",
    "__pycache__", ".pytest_cache", ".venv", "venv",
    ".svn", ".hg", "logs", "tmp", "temp",
})

SOURCE_SUFFIXES = frozenset({
    ".java", ".kt", ".py", ".js", ".ts", ".go", ".rs", ".c",
    ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".scala",
    ".xml", ".yml", ".yaml", ".properties", ".json", ".toml",
    ".gradle", ".sql",
})

_LANG_BY_EXT = {
    ".py": "python", ".js": "javascript", ".ts": "typescript",
    ".java": "java", ".go": "go", ".rs": "rust", ".c": "c",
    ".cpp": "cpp", ".cs": "csharp", ".php": "php", ".rb": "ruby",
}


def _detect_language(file_path: str) -> str:
    ext = os.path.splitext(file_path)[1].lower()
    return _LANG_BY_EXT.get(ext, "text")


DECOMPILED_VIRTUAL_PREFIX = "decompiled/"
CROSS_SERVICE_VIRTUAL_PREFIX = "cross-service/"


def _decompile_cache_root() -> Path:
    """反编译缓存根目录(惰性导入避免循环依赖)。"""
    from core.jar_decompiler import _decompile_cache_dir

    return _decompile_cache_dir()


def _cross_service_roots(project_root: Path) -> list[Path]:
    """跨服务下游源码只读根: 主仓库父目录(repo-sources 同级模式) + 配置额外根。"""
    roots: list[Path] = []
    try:
        from core.config import get_config
        extra = get_config().cross_service_source_roots
    except Exception:  # noqa: BLE001
        extra = ""
    parent = project_root.resolve().parent
    if parent.is_dir():
        roots.append(parent)
    for part in (extra or "").split(","):
        part = part.strip()
        if part:
            rp = Path(part).expanduser().resolve()
            if rp.is_dir() and rp not in roots:
                roots.append(rp)
    return roots


def _safe_resolve(project_root: Path, p: str) -> Path | None:
    """Resolve a path under project_root, refusing traversal outside it.

    额外支持 'decompiled/' 虚拟前缀: 解析到反编译缓存目录
    (data/decompiled/)之下,越出缓存根目录同样拒绝。

    跨服务边界验证: 额外支持 'cross-service/{仓库名}/...' 虚拟前缀,
    解析到下游源码只读根(主仓库父目录/配置根)内同名仓库之下,越出同样拒绝。
    """
    if not p:
        return None
    p = str(p).strip().strip('"').replace("\\", "/")

    # 虚拟前缀: decompiled/{artifact}/... → 反编译缓存目录
    if p == "decompiled" or p.startswith(DECOMPILED_VIRTUAL_PREFIX):
        cache_root = os.path.normpath(str(_decompile_cache_root()))
        rel = "" if p == "decompiled" else p[len(DECOMPILED_VIRTUAL_PREFIX):]
        full = os.path.normpath(os.path.join(cache_root, rel))
        if full != cache_root and not full.startswith(cache_root + os.sep):
            return None
        return Path(full)

    # 虚拟前缀: cross-service/{仓库名}/... → 下游源码只读根内同名仓库
    if p.startswith(CROSS_SERVICE_VIRTUAL_PREFIX):
        rel = p[len(CROSS_SERVICE_VIRTUAL_PREFIX):]
        if not rel:
            return None
        target_name, _, sub = rel.partition("/")
        if not target_name or target_name == "decompiled":
            return None
        for root in _cross_service_roots(project_root):
            candidate = root / target_name
            if not candidate.is_dir():
                continue
            base_norm = os.path.normpath(str(candidate.resolve()))
            full = os.path.normpath(os.path.join(base_norm, sub))
            if full != base_norm and not full.startswith(base_norm + os.sep):
                continue
            return Path(full)
        return None

    full = os.path.normpath(os.path.join(project_root, p))
    root_norm = os.path.normpath(str(project_root))
    if not full.startswith(root_norm):
        return None
    return Path(full)


def _display_path(fp: Path, base: Path) -> str:
    """展示路径: 缓存目录内的文件显示为 decompiled/ 虚拟路径;
    下游源码根内的文件显示为 cross-service/{仓库名}/ 虚拟路径。"""
    try:
        rel = fp.relative_to(_decompile_cache_root()).as_posix()
        return DECOMPILED_VIRTUAL_PREFIX + rel
    except ValueError:
        pass
    try:
        return str(fp.relative_to(base)).replace("\\", "/")
    except ValueError:
        pass
    # 主仓库之外的下游源码根 → cross-service/ 虚拟路径
    base_resolved = base.resolve()
    for root in _cross_service_roots(base):
        try:
            if base_resolved.relative_to(root) == Path("."):
                continue  # 主仓库自身所在的根不作为跨服务展示根
        except ValueError:
            pass
        try:
            rel = fp.relative_to(root).as_posix()
            return CROSS_SERVICE_VIRTUAL_PREFIX + rel
        except ValueError:
            continue
    return str(fp)


# ---- Spring endpoint scanning (shared by RouteMapTool) ----

from core.annotation_extractor import collect_security_annotations as _collect_security_annotations

# §6.1: Mapping 解析统一委托共享 AST 路由库(SpringAstRouteProvider),
# 本模块不再维护任何独立解析正则。

from core.routes.providers.spring_ast import SpringAstRouteProvider


def _line_offset(text: str, line: int) -> int:
    """1-based 行号在文本中的起始字符偏移。"""
    if line <= 1:
        return 0
    pos = -1
    for _ in range(line - 1):
        pos = text.find("\n", pos + 1)
        if pos < 0:
            return len(text)
    return pos + 1


def _class_decl_pos(text: str, simple_name: str) -> int:
    """类/接口声明所在行的行首字符位置(类级安全注解收集锚点)。

    必须返回行首而非 `class` 关键字位置: annotation_block_before 从锚点
    向上逐行收集注解, 若锚点落在声明行中间, text[:pos] 的最后一行是
    半截声明行(如 "public "), 会直接 break 导致类级注解全部丢失。
    """
    m = re.search(r"\b(?:class|interface)\s+" + re.escape(simple_name) + r"\b", text)
    if not m:
        return 0
    return text.rfind("\n", 0, m.start()) + 1


def _merge_annotations(*groups):
    out = []
    seen = set()
    for group in groups:
        for item in group or []:
            key = (item.get("name"), item.get("args"), item.get("level"))
            if key in seen:
                continue
            seen.add(key)
            out.append(item)
    return out


def scan_spring_endpoints(repo_path):
    """Scan a Java/Spring repo for HTTP endpoint mappings.

    §6.1: 路由解析全部来自共享 AST 路由库 SpringAstRouteProvider,
    本函数只负责把 RouteCandidate 投影为既有 dict 契约
    (method/path/controller/function/file_path/start_line/end_line/
    description/security_annotations/mapping_source)。
    """
    base = Path(repo_path)
    provider = SpringAstRouteProvider()
    candidates = provider.scan(base)

    texts: dict[str, str] = {}

    def source_of(path: str) -> str:
        txt = texts.get(path)
        if txt is None:
            try:
                txt = Path(path).read_text(encoding="utf-8", errors="replace")
            except Exception:
                txt = ""
            texts[path] = txt
        return txt

    def rel_of(path: str) -> str:
        try:
            return Path(path).relative_to(base).as_posix()
        except ValueError:
            return str(path)

    endpoints = []
    for c in candidates:
        cls_name = c.controller_fqn.split(".")[-1]
        rel = rel_of(c.file_path)
        route_source = c.extra.get("route_source", "direct")
        handler_text = source_of(c.file_path)
        handler_class_pos = _class_decl_pos(handler_text, cls_name)

        if route_source == "interface":
            # 接口定义路由、实现类 handler: 两侧安全注解都要收集并合并。
            ann_file = c.extra.get("annotation_file") or c.file_path
            owner = c.extra.get("annotation_owner") or cls_name
            iface_text = source_of(ann_file)
            iface_class_pos = _class_decl_pos(iface_text, owner)
            mapping_annotations = _collect_security_annotations(
                iface_text, _line_offset(iface_text, c.annotation_line), iface_class_pos
            )
            handler_annotations = _collect_security_annotations(
                handler_text, _line_offset(handler_text, c.start_line), handler_class_pos
            )
            security_annotations = _merge_annotations(
                mapping_annotations, handler_annotations
            )
            mapping_source = {
                "owner": owner,
                "file_path": ann_file,
                "start_line": c.annotation_line,
                "end_line": int(c.extra.get("annotation_end_line", c.annotation_line)),
            }
            description = (
                cls_name + "." + c.function_name + " - " + c.http_method + " "
                + c.normalized_path + " (mapping inherited from " + owner
                + "; handler " + rel + ")"
            )
            ep = {
                "method": c.http_method,
                "path": c.normalized_path,
                "controller": cls_name,
                "function": c.function_name,
                "file_path": c.file_path,
                "start_line": c.start_line,
                "end_line": c.end_line,
                "description": description,
                "security_annotations": security_annotations,
                "mapping_source": mapping_source,
            }
        else:
            security_annotations = _collect_security_annotations(
                handler_text, _line_offset(handler_text, c.annotation_line), handler_class_pos
            )
            description = (
                cls_name + "." + c.function_name + " - " + c.http_method + " "
                + c.normalized_path + " (" + rel + ")"
            )
            ep = {
                "method": c.http_method,
                "path": c.normalized_path,
                "controller": cls_name,
                "function": c.function_name,
                "file_path": c.file_path,
                "start_line": c.start_line,
                "end_line": c.end_line,
                "description": description,
                "security_annotations": security_annotations,
            }
        endpoints.append(ep)

    return endpoints


# ---- Tool implementations ----


class ReadFileTool(AgentTool):
    """Read a file with line numbers, range support, and path safety."""

    def __init__(self, repo_path: str):
        self.base = Path(repo_path)

    @property
    def name(self) -> str:
        return "read_file"

    @property
    def description(self) -> str:
        return (
            "Read file content with line numbers. "
            'Parameters: {"path": "relative/file.java", "start_line": 1, "end_line": 50}. '
            "Use to read handler source, callee implementations, config files."
        )

    @property
    def parameters_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file path to read"},
                "start_line": {"type": "integer", "description": "Start line (1-based)", "default": 1},
                "end_line": {"type": "integer", "description": "End line (1-based, inclusive)"},
                "max_lines": {"type": "integer", "description": "Max lines to read", "default": 500},
            },
            "required": ["path"],
        }

    async def _execute(self, **kwargs) -> ToolResult:
        p = kwargs.get("path") or kwargs.get("file_path") or kwargs.get("value") or ""
        fp = _safe_resolve(self.base, p)
        if fp is None or not fp.is_file():
            return ToolResult(success=False, error=f"file not found (or outside project): {p}")
        start = kwargs.get("start_line")
        end = kwargs.get("end_line")
        max_lines = int(kwargs.get("max_lines", 500))
        content = await asyncio.to_thread(self._read_sync, fp, start, end, max_lines)
        return ToolResult(success=True, data=content)

    @staticmethod
    def _read_sync(fp, start, end, max_lines):
        lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        total = len(lines)
        s = max(1, int(start)) if start else 1
        e = min(total, int(end)) if end else min(total, s - 1 + max_lines)
        if e < s:
            e = s
        s = max(1, min(s, total))
        numbered = [("%4d| " % i) + lines[i - 1] for i in range(s, e + 1)]
        content = "\n".join(numbered)
        lang = _detect_language(str(fp))
        out = ["file: " + str(fp), "lines: %d-%d / %d" % (s, e, total), "", "```" + lang, content, "```"]
        if e < total:
            out.append("\n... %d more lines not shown" % (total - e))
        return "\n".join(out)


class SearchCodeTool(AgentTool):
    """Search across source files with regex/keyword and context lines."""

    def __init__(self, repo_path: str):
        self.base = Path(repo_path)

    @property
    def name(self) -> str:
        return "search_code"

    @property
    def description(self) -> str:
        return (
            "Search code across the project for a pattern (regex or keyword). "
            'Parameters: {"pattern": "queryRaw", "file_suffix": ".java", "is_regex": false, '
            '"scope": "project|decompiled"}. '
            "scope=decompiled searches decompiled JAR cache instead of the project. "
            "Returns matches with file:line and surrounding context."
        )

    @property
    def parameters_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Regex or keyword to search"},
                "file_suffix": {"type": "string", "description": "Filter by file suffix, e.g. .java", "default": ""},
                "is_regex": {"type": "boolean", "description": "Treat pattern as regex", "default": False},
                "case_sensitive": {"type": "boolean", "description": "Case-sensitive match", "default": False},
                "max_results": {"type": "integer", "description": "Max matches", "default": 50},
                "scope": {
                    "type": "string",
                    "description": "Search scope: 'project' (default) or 'decompiled' (decompiled JAR cache)",
                    "default": "project",
                },
            },
            "required": ["pattern"],
        }

    async def _execute(self, **kwargs) -> ToolResult:
        pat = kwargs.get("pattern") or kwargs.get("keyword") or kwargs.get("query") or kwargs.get("value") or ""
        file_suffix = kwargs.get("file_suffix") or kwargs.get("file_pattern") or ""
        is_regex = bool(kwargs.get("is_regex"))
        case_sensitive = bool(kwargs.get("case_sensitive"))
        max_results = int(kwargs.get("max_results", 50))
        scope = (kwargs.get("scope") or "project").strip().lower()
        base = _decompile_cache_root() if scope == "decompiled" else self.base
        content = await asyncio.to_thread(
            self._search_sync, pat, file_suffix, is_regex, case_sensitive, max_results, base
        )
        return ToolResult(success=True, data=content)

    def _search_sync(self, pat, file_suffix, is_regex, case_sensitive, max_results, base=None):
        if base is None:
            base = self.base
        if not pat:
            return "no search pattern"
        pat = pat.strip().strip('"')
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            rx = re.compile(pat if is_regex else re.escape(pat), flags)
        except re.error as e:
            return f"invalid pattern: {e}"
        hits = []
        for jf in self._walk_source_files(base):
            if file_suffix and not jf.name.endswith(file_suffix.lstrip("*")):
                continue
            try:
                lines = jf.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            for idx, ln in enumerate(lines, 1):
                if rx.search(ln):
                    ctx_start = max(0, idx - 2)
                    ctx_end = min(len(lines), idx + 1)
                    ctx_lines = []
                    for j in range(ctx_start + 1, ctx_end + 1):
                        prefix = "> " if (j == idx) else "  "
                        ctx_lines.append(prefix + ("%4d| " % j) + lines[j - 1])
                    ctx = "\n".join(ctx_lines)
                    rel = _display_path(jf, self.base)
                    hits.append(rel + ":" + str(idx) + ": " + ln.strip()[:200] + "\n" + ctx)
                    if len(hits) >= max_results:
                        break
            if len(hits) >= max_results:
                break
        if not hits:
            return "no matches"
        return "found %d match(es):\n\n" % len(hits) + "\n\n".join(hits)

    def _walk_source_files(self, base=None):
        if base is None:
            base = self.base
        for root, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                fp = Path(root) / fn
                ext = fp.suffix.lower()
                if ext in SOURCE_SUFFIXES or ext == ".java":
                    yield fp


class ListFilesTool(AgentTool):
    """List directory contents for project structure overview."""

    def __init__(self, repo_path: str):
        self.base = Path(repo_path)

    @property
    def name(self) -> str:
        return "list_files"

    @property
    def description(self) -> str:
        return (
            "List files in a directory. "
            'Parameters: {"directory": ".", "recursive": false, "pattern": ".java"}. '
            "Use to understand project structure before reading specific files."
        )

    @property
    def parameters_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "Relative directory path", "default": "."},
                "recursive": {"type": "boolean", "description": "Walk subdirectories", "default": False},
                "pattern": {"type": "string", "description": "Filter by file suffix", "default": ""},
                "max_files": {"type": "integer", "description": "Max files to list", "default": 100},
            },
            "required": [],
        }

    async def _execute(self, **kwargs) -> ToolResult:
        directory = kwargs.get("directory") or kwargs.get("path") or kwargs.get("value") or "."
        recursive = bool(kwargs.get("recursive"))
        pattern = kwargs.get("pattern") or kwargs.get("file_suffix") or ""
        max_files = int(kwargs.get("max_files", 100))
        content = await asyncio.to_thread(self._list_sync, directory, recursive, pattern, max_files)
        return ToolResult(success=True, data=content)

    def _list_sync(self, directory, recursive, pattern, max_files):
        target = _safe_resolve(self.base, directory)
        if target is None or not target.is_dir():
            return f"directory not found (or outside project): {directory}"
        files = []
        dirs = []
        if recursive:
            for root, dirnames, filenames in os.walk(target):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for fn in filenames:
                    if pattern and not fn.endswith(pattern.lstrip("*")):
                        continue
                    full = Path(root) / fn
                    files.append(_display_path(full, self.base))
                    if len(files) >= max_files:
                        break
                if len(files) >= max_files:
                    break
        else:
            for item in sorted(target.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
                if item.name in SKIP_DIRS:
                    continue
                rel = _display_path(item, self.base)
                if item.is_dir():
                    dirs.append(rel + "/")
                else:
                    if pattern and not item.name.endswith(pattern.lstrip("*")):
                        continue
                    files.append(rel)
                    if len(files) >= max_files:
                        break
        out = ["directory: " + str(directory)]
        if dirs:
            out.append("dirs:")
            out.extend("  " + d for d in dirs[:20])
            if len(dirs) > 20:
                out.append("  ... %d more dirs" % (len(dirs) - 20))
        if files:
            out.append("files (%d):" % len(files))
            out.extend("  " + f for f in files)
        else:
            out.append("(no files)")
        return "\n".join(out)


class RouteMapTool(AgentTool):
    """Discover Spring HTTP endpoints (local, no external CLI)."""

    def __init__(self, repo_path: str):
        self.repo_path = repo_path

    @property
    def name(self) -> str:
        return "route_map"

    @property
    def description(self) -> str:
        return (
            "Discover all HTTP API endpoints (Spring @*Mapping annotations). "
            'Parameters: {"repo": "optional repo name"}. '
            "Returns JSON array of endpoints with method/path/controller/function/file_path/lines."
        )

    @property
    def parameters_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Optional repo name (ignored, uses configured repo)"},
            },
            "required": [],
        }

    async def _execute(self, **kwargs) -> ToolResult:
        eps = await asyncio.to_thread(scan_spring_endpoints, self.repo_path)
        if not eps:
            return ToolResult(
                success=True,
                data="no Spring endpoints found (not a Spring project, or no @*Mapping annotations)",
            )
        return ToolResult(success=True, data=eps)


class DecompileJarTool(AgentTool):
    """反编译项目依赖的 JAR 包,查看 Starter/SDK 内部 Java 源码。"""

    def __init__(self, repo_path: str):
        self.base = Path(repo_path)

    @property
    def name(self) -> str:
        return "decompile_jar"

    @property
    def description(self) -> str:
        return (
            "反编译项目依赖的 JAR 包，查看 Starter/SDK 内部 Java 源码。"
            "整包反编译结果有磁盘缓存(data/decompiled/),重复调用零成本; "
            "指定 class_name 时优先直接读缓存,不会重复启动反编译器。"
            "参数: artifact(必填,依赖名如 aisp-iam-starter), "
            "class_name(可选,类名如 SsoFilter,模糊匹配), "
            "group(可选,如 com.lixiang), version(可选)。"
            "**版本纪律**: 调用前应先从 build.gradle/pom.xml 读到该依赖的声明版本并作为 version 传入;"
            "不传 version 时系统会自动按项目声明版本补全,但缓存中无该版本时会退回最高 semver 并告警。"
            "不指定 class_name 返回反编译文件列表,文件可用 read_file/search_code "
            "通过 decompiled/{artifact}/... 虚拟路径直接读取。"
            "用途: 查看鉴权/安全 Starter 内部的 Filter、Interceptor、AutoConfiguration。"
        )

    @property
    def parameters_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "artifact": {
                    "type": "string",
                    "description": "依赖名,如 aisp-iam-starter",
                },
                "class_name": {
                    "type": "string",
                    "description": "类名(模糊匹配),如 SsoFilter。不指定则返回文件列表",
                },
                "group": {
                    "type": "string",
                    "description": "groupId,如 com.lixiang(缩小搜索范围)",
                },
                "version": {
                    "type": "string",
                    "description": "版本号,如 1.0.0",
                },
            },
            "required": ["artifact"],
        }

    async def _execute(self, **kwargs) -> ToolResult:
        from core.jar_decompiler import (
            DecompileResult,
            decompile_class,
            decompile_jar,
            find_jar,
            read_cached_class,
            resolve_declared_versions,
        )

        artifact = (kwargs.get("artifact") or kwargs.get("value") or "").strip()
        if not artifact:
            return ToolResult(success=False, error="artifact is required")

        class_name = (kwargs.get("class_name") or "").strip()
        group = (kwargs.get("group") or "").strip()
        version = (kwargs.get("version") or "").strip()

        # 声明版本回填(P6):未传 version 时从 build.gradle/pom 解析补全
        declared_versions = await asyncio.to_thread(resolve_declared_versions, str(self.base))
        declared_version = str(declared_versions.get(artifact) or "")
        jar_path = await asyncio.to_thread(
            find_jar, artifact, group, version, declared_versions
        )
        if jar_path is None:
            hint = (
                f" Project declares version '{declared_version}' but it was not found in cache."
                if declared_version
                else ""
            )
            return ToolResult(
                success=False,
                error=(
                    f"JAR not found for artifact '{artifact}' "
                    f"(group={group or '*'}, version={version or declared_version or '*'}). "
                    f"Searched: ~/.gradle/caches, ~/.m2/repository.{hint}"
                ),
            )

        # 选中 JAR 版本与声明版本不一致 → 在输出头部告警
        version_note = ""
        if declared_version and f"{artifact}-{declared_version}.jar" != jar_path.name:
            version_note = (
                f"⚠️ 版本告警: 项目声明 {artifact} 版本为 {declared_version},"
                f"实际反编译的是 {jar_path.name},"
                "两者源码可能不一致,结论需注明版本差异。\n"
            )

        if class_name:
            # 1) 优先读整包反编译缓存,不启动任何子进程
            cached = await asyncio.to_thread(read_cached_class, artifact, class_name)
            if cached is not None:
                header = (
                    f"// Served from decompile cache (decompiled/{artifact})\n"
                    f"// Class filter: {class_name}\n\n"
                )
                return ToolResult(success=True, data=version_note + header + cached)

            # 2) 未命中 → 先整包反编译(自带缓存),再从缓存读目标类
            result: DecompileResult = await decompile_jar(jar_path, artifact)
            if not result.error:
                cached = await asyncio.to_thread(read_cached_class, artifact, class_name)
                if cached is not None:
                    header = (
                        f"// Served from decompile cache (decompiled/{artifact})\n"
                        f"// Class filter: {class_name}\n\n"
                    )
                    return ToolResult(success=True, data=version_note + header + cached)
                listing = "\n".join(
                    f"  decompiled/{artifact}/{f}" for f in result.files[:20]
                )
                return ToolResult(
                    success=False,
                    error=(
                        f"class '{class_name}' not found in decompiled output of "
                        f"'{artifact}' ({result.file_count} java files). Sample files:\n"
                        f"{listing}\n"
                        "Use read_file with a decompiled/... path above, or retry with "
                        "a different class_name."
                    ),
                )

            # 3) 整包反编译失败(超时/CFR 报错/禁用) → 兜底走 --jarfilter
            source = await decompile_class(jar_path, class_name)
            if source.startswith("Error:"):
                return ToolResult(
                    success=False,
                    error=(
                        f"{source} (full-jar decompile also failed: {result.error})"
                    ),
                )
            header = (
                f"// Decompiled from: {jar_path.name} (fallback, no cache)\n"
                f"// Class filter: {class_name}\n\n"
            )
            return ToolResult(success=True, data=version_note + header + source)

        result = await decompile_jar(jar_path, artifact)
        if result.error:
            return ToolResult(success=False, error=result.error)

        summary_lines = [
            f"artifact: {result.artifact}",
            f"jar: {result.jar_path}",
            f"output_dir: {result.output_dir}",
            f"java_files: {result.file_count}",
            f"cached: {result.cached}",
            "",
            "files (readable via read_file/search_code):",
        ]
        summary_lines.extend(
            f"  decompiled/{result.artifact}/{f}" for f in result.files
        )
        if result.file_count > len(result.files):
            summary_lines.append(f"  ... and {result.file_count - len(result.files)} more")
        summary_lines.append(
            "\nTip: 用 read_file 直接读取上述 decompiled/ 开头的路径, "
            '如 {"path": "decompiled/' + artifact + '/<package>/<Class>.java"}; '
            "也可用 class_name 参数获取单个类源码(优先读缓存)。"
        )
        return ToolResult(success=True, data=version_note + "\n".join(summary_lines))
