"""代码输入管理 — 本地路径校验 / Git clone / 文件树 / 索引检查。

对应文档 §1(输入:本地路径或 Git URL 自动 clone)、§11.6、§13.1(前置:gitnexus analyze 建索引)。
用原生 subprocess 调 git,不依赖 gitpython。
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from core.config import get_config

log = logging.getLogger("audit.repo")

REPOS_DIR = Path("data/repos")

# Git URL 模式
_GIT_URL_RE = re.compile(
    r"^(https?://|git@|ssh://git@|git://)", re.I
)
# 简易路径穿越检测
_TRAVERSAL_RE = re.compile(r"\.\./|\.\.\\")

# 文件树扫描时跳过的目录(非源码 / 体积大 / 工具产物)
SKIP_DIRS = frozenset({
    ".git", ".gitnexus", ".idea", ".vscode", "node_modules",
    "target", "build", "dist", "out", ".gradle", ".mvn",
    "__pycache__", ".pytest_cache", ".venv", "venv",
    ".svn", ".hg", "logs", "tmp", "temp",
})

# 文件树扫描时跳过的文件后缀(二进制 / 大文件)
SKIP_SUFFIXES = frozenset({
    ".class", ".jar", ".war", ".ear", ".zip", ".gz", ".tar",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".so", ".dll", ".exe", ".bin", ".dat",
    ".mp3", ".mp4", ".avi", ".mov",
})

# 源码文件后缀(供资产测绘识别技术栈用)
SOURCE_SUFFIXES = frozenset({
    ".java", ".kt", ".py", ".js", ".ts", ".go", ".rs", ".c",
    ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".scala",
    ".xml", ".yml", ".yaml", ".properties", ".json", ".toml",
    ".gradle", ".sql",
})

MAX_FILE_TREE_ENTRIES = 5000


@dataclass
class FileTreeNode:
    path: str  # 相对仓库根
    name: str
    is_dir: bool
    size: int = 0
    children: list["FileTreeNode"] = field(default_factory=list)


@dataclass
class RepoInfo:
    """代码仓库信息。"""

    repo_path: str  # 本地绝对路径
    repo_type: str  # local | git
    repo_name: str = ""
    git_url: str = ""
    branch: str = ""
    is_indexed: bool = False  # 是否有 .gitnexus 索引


def is_git_url(s: str) -> bool:
    """判断是否是 Git URL(支持 https/ssh/git 协议)。"""
    s = s.strip()
    if not s:
        return False
    if _GIT_URL_RE.match(s):
        return True
    # scp 风格:user@host:path.git
    if "@" in s and ":" in s and not s.startswith("/") and not _has_traversal(s):
        return True
    return False


def _has_traversal(s: str) -> bool:
    return bool(_TRAVERSAL_RE.search(s))


def validate_local_path(path: str) -> Path:
    """校验本地路径:存在、是目录、非穿越。返回 resolve 后的 Path。"""
    if not path or not path.strip():
        raise ValueError("路径为空")
    p = Path(path).expanduser()
    if _TRAVERSAL_RE.search(str(p)):
        raise ValueError(f"路径包含穿越序列: {path}")
    if not p.exists():
        raise FileNotFoundError(f"路径不存在: {path}")
    if not p.is_dir():
        raise NotADirectoryError(f"不是目录: {path}")
    return p.resolve()


async def clone_repo(
    git_url: str,
    branch: str = "",
    target_dir: Path | None = None,
) -> Path:
    """异步 clone Git 仓库到本地。返回本地路径。

    branch 为空时 clone 默认分支。
    target_dir 不指定时落在 data/repos/<目录名>。
    """
    if not is_git_url(git_url):
        raise ValueError(f"不是合法的 Git URL: {git_url}")

    REPOS_DIR.mkdir(parents=True, exist_ok=True)
    if target_dir is None:
        # 从 URL 推导目录名
        name = git_url.rstrip("/").split("/")[-1]
        if name.endswith(".git"):
            name = name[:-4]
        name = re.sub(r"[^\w\-.]", "_", name)
        target_dir = REPOS_DIR / name

    if target_dir.exists() and any(target_dir.iterdir()):
        log.info("仓库目录已存在,跳过 clone: %s", target_dir)
        return target_dir.resolve()

    cmd = ["git", "clone", "--depth", "1"]
    if branch:
        cmd += ["--branch", branch]
    cmd += [git_url, str(target_dir)]

    log.info("clone: %s → %s", git_url, target_dir)
    result = await asyncio.to_thread(
        subprocess.run,
        cmd,
        capture_output=True,
    )
    if result.returncode != 0:
        err = (result.stderr or b"").decode("utf-8", errors="replace").strip()
        # 清理半成品目录
        if target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)
        raise RuntimeError(f"git clone 失败: {err}")
    log.info("clone 完成: %s", target_dir)
    return target_dir.resolve()


def prepare_repo(
    repo_path: str,
    repo_type: str = "local",
    git_url: str = "",
    branch: str = "",
) -> RepoInfo:
    """准备代码仓库:本地路径校验或 clone,返回 RepoInfo。

    主 Agent 准备阶段(preparing)调用。不在此触发 gitnexus analyze(M6/M7 负责)。
    """
    if repo_type == "git" or is_git_url(repo_path):
        url = git_url or repo_path
        loop = asyncio.get_event_loop()
        if loop.is_running():
            # 已在事件循环中,调用方应 await clone_repo
            raise RuntimeError("prepare_repo 在事件循环中,请用 await clone_repo")
        path = loop.run_until_complete(clone_repo(url, branch))
        return RepoInfo(
            repo_path=str(path),
            repo_type="git",
            repo_name=path.name,
            git_url=url,
            branch=branch,
            is_indexed=has_gitnexus_index(path),
        )

    path = validate_local_path(repo_path)
    return RepoInfo(
        repo_path=str(path),
        repo_type="local",
        repo_name=path.name,
        is_indexed=has_gitnexus_index(path),
    )


def has_gitnexus_index(repo_path: Path | str) -> bool:
    """检查仓库是否已建 GitNexus 索引(.gitnexus 目录)。"""
    return (Path(repo_path) / ".gitnexus").exists()


def build_file_tree(
    repo_path: Path | str,
    max_entries: int = MAX_FILE_TREE_ENTRIES,
    include_dirs: bool = True,
) -> FileTreeNode:
    """构建文件树(过滤非源码目录/二进制文件)。

    供主 Agent 代码概览用(§6.1:先看文件树识别技术栈)。
    """
    root = Path(repo_path)
    root_node = FileTreeNode(path="", name=root.name, is_dir=True)

    count = 0

    def _walk(node: FileTreeNode, current: Path) -> None:
        nonlocal count
        if count >= max_entries:
            return
        try:
            entries = sorted(current.iterdir(), key=lambda e: (not e.is_dir(), e.name.lower()))
        except (PermissionError, OSError):
            return
        for entry in entries:
            if count >= max_entries:
                break
            if entry.is_dir():
                if entry.name in SKIP_DIRS:
                    continue
                if not include_dirs:
                    continue
                child = FileTreeNode(
                    path=str(entry.relative_to(root)).replace("\\", "/"),
                    name=entry.name,
                    is_dir=True,
                )
                node.children.append(child)
                _walk(child, entry)
            else:
                if entry.suffix.lower() in SKIP_SUFFIXES:
                    continue
                if entry.suffix.lower() not in SOURCE_SUFFIXES and entry.name not in {
                    "Dockerfile", "Makefile", "pom.xml", "build.gradle",
                    "settings.gradle", "go.mod", "Cargo.toml", "requirements.txt",
                    "package.json", "Gemfile",
                }:
                    continue
                try:
                    size = entry.stat().st_size
                except OSError:
                    size = 0
                child = FileTreeNode(
                    path=str(entry.relative_to(root)).replace("\\", "/"),
                    name=entry.name,
                    is_dir=False,
                    size=size,
                )
                node.children.append(child)
                count += 1

    _walk(root_node, root)
    return root_node


def file_tree_to_list(node: FileTreeNode, prefix: str = "") -> list[dict]:
    """文件树扁平化成列表(供 LLM 概览 / JSON 序列化)。"""
    result: list[dict] = []
    for child in node.children:
        rel = f"{prefix}{child.name}" if not prefix else f"{prefix}/{child.name}"
        result.append({
            "path": child.path or rel,
            "name": child.name,
            "is_dir": child.is_dir,
            "size": child.size,
        })
        if child.is_dir and child.children:
            result.extend(file_tree_to_list(child, rel))
    return result


def detect_language(repo_path: Path | str) -> str:
    """根据源码文件分布检测主语言。首期只支持 java,后续扩展。"""
    root = Path(repo_path)
    counts: dict[str, int] = {}
    try:
        for entry in root.rglob("*"):
            if entry.is_file() and not any(p in SKIP_DIRS for p in entry.parts):
                suffix = entry.suffix.lower()
                if suffix == ".java":
                    counts["java"] = counts.get("java", 0) + 1
                elif suffix == ".py":
                    counts["python"] = counts.get("python", 0) + 1
                elif suffix in (".js", ".ts"):
                    counts["javascript"] = counts.get("javascript", 0) + 1
                elif suffix == ".go":
                    counts["go"] = counts.get("go", 0) + 1
    except (PermissionError, OSError):
        pass
    if not counts:
        return "unknown"
    return max(counts, key=counts.get)


def file_tree_summary(node: FileTreeNode, max_files: int = 200) -> str:
    """生成文件树文本摘要(供 LLM system prompt 注入)。"""
    lines: list[str] = [node.name + "/"]
    count = 0

    def _render(n: FileTreeNode, indent: str) -> None:
        nonlocal count
        for child in n.children:
            if count >= max_files:
                lines.append(f"{indent}... (截断,文件数超过 {max_files})")
                return
            if child.is_dir:
                lines.append(f"{indent}{child.name}/")
                _render(child, indent + "  ")
            else:
                lines.append(f"{indent}{child.name}")
                count += 1

    _render(node, "")
    return "\n".join(lines)
