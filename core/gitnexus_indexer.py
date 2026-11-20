"""GitNexus 索引构建 — 对应方案 §五「调度通过 GitNexus 执行 GitAnalyze 构建代码索引」。

索引成功 → 后续直接复用 export_java_apis / 预提取;
索引失败 → 由 LangGraph 条件边进入资产测绘兜底或受限审计模式。

注意: 本地 ``.gitnexus/`` 与 GitNexus CLI 全局 repo 注册表是两套机制。
``export_endpoint`` 预提取依赖 CLI 的 ``--repo <目录名>`` 能在 ``gitnexus list`` 中解析。
因此 ``ensure_gitnexus_index`` 在本地索引存在时仍会校验 CLI 注册,缺失则重新 ``analyze``。
"""

from __future__ import annotations

import asyncio
import logging
import os
import subprocess
import shutil
from dataclasses import dataclass
from pathlib import Path

from core.config import AgentConfig, get_config
from core.repo_manager import has_gitnexus_index

log = logging.getLogger("audit.gitnexus_index")

_PROBE_CYPHER = "RETURN 1 AS ok LIMIT 1"


@dataclass
class IndexBuildResult:
    success: bool
    already_indexed: bool = False
    cli_reregistered: bool = False
    error: str = ""


def repo_label(repo_path: str | Path) -> str:
    return Path(repo_path).name


def resolve_gitnexus_cmd(config: AgentConfig | None = None) -> str:
    """解析 gitnexus 可执行命令: 配置 > GITNEXUS_CMD 环境变量 > PATH。"""
    cfg = config or get_config()
    cmd = (cfg.gitnexus_cmd or "").strip()
    if cmd:
        return cmd
    override = os.environ.get("GITNEXUS_CMD", "").strip()
    if override:
        return override
    resolved = shutil.which("gitnexus")
    if resolved:
        return resolved
    return ""


def _decode_output(data: bytes | None) -> str:
    return (data or b"").decode("utf-8", errors="replace")


def _cli_registered_from_output(label: str, stdout: str, stderr: str, returncode: int) -> bool:
    if returncode == 0:
        return True
    combined = f"{stdout}\n{stderr}"
    if f'Repository "{label}" not found' in combined:
        return False
    if "not found. Available:" in combined:
        return False
    # 其它错误(语法/图库)视为已注册,避免反复 analyze
    return True


async def is_gitnexus_cli_registered(
    repo_path: str | Path,
    cmd: str | None = None,
) -> bool:
    """探测 GitNexus CLI 全局注册表是否包含该仓库(按目录名标签)。"""
    root = Path(repo_path).resolve()
    label = repo_label(root)
    gitnexus_cmd = (cmd or resolve_gitnexus_cmd()).strip()
    if not gitnexus_cmd:
        return False

    try:
        result = await asyncio.to_thread(
            subprocess.run,
            f'{gitnexus_cmd} cypher "{_PROBE_CYPHER}" --repo "{label}"',
            capture_output=True,
            cwd=str(root),
            timeout=30,
            shell=True,
        )
    except Exception as exc:  # noqa: BLE001
        log.debug("GitNexus CLI 注册探测异常(%s): %s", label, exc)
        return False

    stdout = _decode_output(result.stdout)
    stderr = _decode_output(result.stderr)
    registered = _cli_registered_from_output(label, stdout, stderr, result.returncode or 0)
    if not registered:
        log.debug("GitNexus CLI 未注册仓库 %s (rc=%s)", label, result.returncode)
    return registered


async def _run_gitnexus_analyze(
    repo_path: Path,
    cmd: str,
    timeout: int,
) -> tuple[bool, str]:
    """执行 gitnexus analyze,返回 (成功与否, 错误摘要)。"""
    try:
        result = await asyncio.to_thread(
            subprocess.run,
            f'{cmd} analyze "{repo_path}"',
            capture_output=True,
            cwd=str(repo_path),
            timeout=timeout,
            shell=True,
        )
    except subprocess.TimeoutExpired:
        return False, f"analyze timeout ({timeout}s)"
    if result.returncode == 0 and has_gitnexus_index(repo_path):
        return True, ""
    err = _decode_output(result.stderr or result.stdout)[:500]
    return False, err or f"analyze exit {result.returncode}"


def _should_rebuild_index(err: str) -> bool:
    """analyze 失败且错误表明本地索引不完整/未注册时,可清库重建。"""
    markers = (
        "did not finalize",
        "registry entry",
        "lbug.wal",
        "incomplete and was not registered",
    )
    low = err.lower()
    return any(m in low for m in markers)


async def _analyze_with_rebuild(
    repo_path: Path,
    cmd: str,
    timeout: int,
) -> tuple[bool, str]:
    ok, err = await _run_gitnexus_analyze(repo_path, cmd, timeout)
    if ok or not _should_rebuild_index(err):
        return ok, err
    index_dir = repo_path / ".gitnexus"
    if not index_dir.exists():
        return ok, err
    log.warning(
        "GitNexus analyze 检测到损坏/未注册索引,清理 %s 后重建",
        index_dir,
    )
    shutil.rmtree(index_dir, ignore_errors=True)
    return await _run_gitnexus_analyze(repo_path, cmd, timeout)


async def ensure_gitnexus_index(
    repo_path: str,
    config: AgentConfig | None = None,
) -> IndexBuildResult:
    """确保仓库 GitNexus 可用: 本地索引 + CLI 全局注册。"""
    cfg = config or get_config()
    root = Path(repo_path)
    if not root.is_dir():
        return IndexBuildResult(success=False, error=f"仓库路径不存在: {repo_path}")

    cmd = resolve_gitnexus_cmd(cfg)
    local_index = has_gitnexus_index(root)
    timeout = max(60, int(getattr(cfg, "recon_timeout", 600) or 600))

    if local_index and cmd:
        if await is_gitnexus_cli_registered(root, cmd):
            log.info("GitNexus 索引已存在且 CLI 已注册: %s", repo_path)
            return IndexBuildResult(success=True, already_indexed=True)
        log.warning(
            "本地 .gitnexus 存在但 GitNexus CLI 未注册仓库 %s,执行 analyze 注册",
            repo_label(root),
        )
    elif local_index:
        log.warning(
            "本地 .gitnexus 存在但未找到 gitnexus 命令,预提取(context/cypher)可能失败: %s",
            repo_path,
        )
        return IndexBuildResult(success=True, already_indexed=True)

    if not cmd:
        log.warning("未配置 AGENT_GITNEXUS_CMD 且 PATH 无 gitnexus,跳过 analyze")
        return IndexBuildResult(success=False, error="gitnexus_cmd 未配置")

    try:
        ok, err = await _analyze_with_rebuild(root, cmd, timeout)
        if not ok:
            log.warning("GitNexus analyze 失败: %s", err)
            return IndexBuildResult(success=False, error=err)

        if not await is_gitnexus_cli_registered(root, cmd):
            msg = f"analyze 完成但 CLI 仍未注册仓库 {repo_label(root)}"
            log.warning(msg)
            return IndexBuildResult(success=False, error=msg)

        if local_index:
            log.info("GitNexus CLI 注册完成(本地索引已存在): %s", repo_path)
            return IndexBuildResult(success=True, already_indexed=True, cli_reregistered=True)

        log.info("GitNexus analyze 成功: %s", repo_path)
        return IndexBuildResult(success=True, already_indexed=False)
    except asyncio.TimeoutError:
        return IndexBuildResult(success=False, error=f"gitnexus analyze 超时({timeout}s)")
    except Exception as exc:  # noqa: BLE001
        log.warning("GitNexus analyze 异常: %s", exc)
        return IndexBuildResult(success=False, error=f"{type(exc).__name__}: {exc}")


def gitnexus_export_available(repo_path: str) -> bool:
    """索引存在且内置 GitNexus 导出模块可导入。"""
    if not has_gitnexus_index(repo_path):
        return False
    try:
        from tools.gitnexus_audit import export_java_apis  # noqa: F401
        return True
    except ImportError:
        return False
