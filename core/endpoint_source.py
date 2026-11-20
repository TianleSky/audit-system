"""EndpointSourceProvider — 单接口源码提取(方案 §9)。

替代旧 orch._gitnexus_preextractor() + core/gitnexus_preextractor.py。
两步提取:
  Step A: prepare() — Planning Bootstrap (≤ planning_source_max_chars)
  Step B: enrich_for_types() — 按漏洞类型选择相关块 (≤ scan_source_max_chars)

GitNexus 失败时降级到 local_handler_bootstrap()（只读 handler，status=partial）。
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

from core.config import AgentConfig, get_config
from core.source_context import EndpointSourceContext, SourceBlock
from core.source_paths import normalize_repo_relative_path

log = logging.getLogger("audit.endpoint_source")

# 全局源码提取信号量(方案 §11.2)
_source_extract_semaphore: asyncio.Semaphore | None = None


def _get_source_semaphore(concurrency: int = 2) -> asyncio.Semaphore:
    global _source_extract_semaphore
    if _source_extract_semaphore is None:
        _source_extract_semaphore = asyncio.Semaphore(concurrency)
    return _source_extract_semaphore


def reset_source_semaphore() -> None:
    """测试用: 重置全局信号量。"""
    global _source_extract_semaphore
    _source_extract_semaphore = None


class EndpointSourceProvider:
    """单接口源码 provider。替代旧 orch._gitnexus_preextractor()。"""

    def __init__(
        self,
        repo_path: str,
        config: AgentConfig | None = None,
    ):
        self.repo_path = repo_path
        self.config = config or get_config()
        # 跨服务边界增强器(可选,orchestrator 在 Bootstrap 后注入)
        self.cross_enricher = None  # CrossServiceEnricher | None
        # 任务选定的漏洞类型(供跨服务指纹判定授权类;orchestrator 注入)。
        # None 表示任务未限定类型(全目录含授权类,不做类型闸门)。
        self.task_vuln_types: list[str] | None = None

    async def prepare(self, endpoint: dict) -> EndpointSourceContext:
        """Step A: Planning Bootstrap。

        1. 尝试 GitNexus export_endpoint(max_depth, max_blocks, max_chars)
        2. 失败时降级到 local_handler_bootstrap()（只读 handler，status=partial）
        3. 返回 EndpointSourceContext
        """
        cfg = self.config
        sem = _get_source_semaphore(cfg.global_source_extract_concurrency)

        async with sem:
            try:
                ctx = await asyncio.to_thread(
                    self._gitnexus_extract, endpoint, cfg,
                )
            except Exception as exc:
                log.warning(
                    "GitNexus 提取失败 %s %s: %s, 降级到 local handler",
                    endpoint.get("http_method", ""),
                    endpoint.get("path", ""),
                    exc,
                )
                ctx = self._local_handler_bootstrap(endpoint)

        # 跨服务边界增强(指纹命中才执行;不改变现有提取逻辑)
        if self.cross_enricher is not None:
            try:
                from core.cross_service import feign_boundary_fingerprint
                if feign_boundary_fingerprint(ctx, self.task_vuln_types):
                    ctx = await self.cross_enricher.enrich(ctx)
            except Exception as exc:  # noqa: BLE001
                log.warning("跨服务增强异常(非阻断) %s: %s", endpoint.get("path", ""), exc)
        return ctx

    def _gitnexus_extract(
        self, endpoint: dict, cfg: AgentConfig,
    ) -> EndpointSourceContext:
        """同步调用 GitNexus export_endpoint 并转换为 EndpointSourceContext。"""
        from tools.gitnexus_audit.export_endpoint import (
            EndpointExportError,
            export_endpoint,
            slim_for_audit,
        )

        result = export_endpoint(
            self.repo_path,
            route=endpoint.get("path", ""),
            function=endpoint.get("function_name", ""),
            method=endpoint.get("http_method", ""),
            controller=endpoint.get("controller", ""),
            file_path=endpoint.get("file_path", ""),
            start_line=endpoint.get("start_line"),
            max_depth=cfg.source_max_depth,
        )
        slim = slim_for_audit(result)
        return self._slim_to_context(slim, cfg)

    def _slim_to_context(
        self, slim: dict, cfg: AgentConfig,
    ) -> EndpointSourceContext:
        """将 slim_for_audit 输出转换为 EndpointSourceContext。"""
        coverage = slim.get("coverage") or {}
        blocks: list[SourceBlock] = []
        handler: SourceBlock | None = None
        total_chars = 0
        truncated_reasons: list[str] = []

        max_blocks = cfg.source_max_blocks
        max_chars = cfg.source_max_chars
        max_lines = cfg.source_max_lines_per_block

        for item in slim.get("content") or []:
            if len(blocks) >= max_blocks:
                truncated_reasons.append("max_blocks")
                break

            content = str(item.get("content") or "")
            # 按行截断
            lines = content.split("\n")
            if len(lines) > max_lines:
                content = "\n".join(lines[:max_lines]) + "\n// ... truncated (max_lines_per_block) ..."
                truncated_reasons.append(f"max_lines:{item.get('name', '')}")

            if total_chars + len(content) > max_chars:
                truncated_reasons.append("max_chars")
                break

            block = SourceBlock(
                symbol_uid=str(item.get("uid") or ""),
                name=str(item.get("name") or ""),
                kind="handler" if item.get("kind") == "handler" else "callee",
                depth=int(item.get("depth") or 0),
                file_path=str(item.get("file") or "").replace("\\", "/"),
                start_line=item.get("start_line"),
                end_line=item.get("end_line"),
                content=content,
            )
            total_chars += len(content)

            if block.kind == "handler" and handler is None:
                handler = block
            else:
                blocks.append(block)

        # coverage 信息
        boundaries = list(coverage.get("boundaries") or [])
        status = "ready" if coverage.get("status") == "complete" else "partial"
        if coverage.get("epistemic") == "lower-bound":
            status = "partial"

        return EndpointSourceContext(
            status=status,
            origin="gitnexus",
            handler=handler,
            blocks=blocks,
            inputs=slim.get("inputs") or [],
            outputs=slim.get("outputs"),
            edges=slim.get("edges") or [],
            boundaries=boundaries,
            truncated_reasons=truncated_reasons,
            total_chars=total_chars,
        )

    def _local_handler_bootstrap(self, endpoint: dict) -> EndpointSourceContext:
        """本地降级: 只读 handler 行范围，status=partial, origin=local。

        绝不宣称获得完整调用链。
        """
        file_path = endpoint.get("file_path", "")
        start_line = endpoint.get("start_line")
        end_line = endpoint.get("end_line")

        handler: SourceBlock | None = None
        if file_path and start_line and end_line:
            try:
                full_path = Path(self.repo_path) / file_path
                if full_path.exists():
                    lines = full_path.read_text(encoding="utf-8", errors="replace").split("\n")
                    s = max(0, int(start_line) - 1)
                    e = min(len(lines), int(end_line))
                    content = "\n".join(lines[s:e])
                    if content.strip():
                        handler = SourceBlock(
                            symbol_uid="",
                            name=endpoint.get("function_name", ""),
                            kind="handler",
                            depth=0,
                            file_path=file_path.replace("\\", "/"),
                            start_line=int(start_line),
                            end_line=int(end_line),
                            content=content,
                        )
            except (OSError, ValueError) as exc:
                log.debug("local_handler_bootstrap 读取失败: %s", exc)

        return EndpointSourceContext(
            status="partial",
            origin="local",
            handler=handler,
            blocks=[],
            inputs=endpoint.get("inputs") or [],
            outputs=endpoint.get("outputs"),
            edges=[],
            boundaries=["local_fallback"],
            truncated_reasons=["gitnexus_unavailable"],
            total_chars=len(handler.content) if handler else 0,
        )

    def enrich_for_types(
        self,
        ctx: EndpointSourceContext,
        selected_types: list[str],
    ) -> EndpointSourceContext:
        """Step B: 按漏洞类型从已有 blocks 中选择相关块。

        当前实现: 直接返回原 ctx（enrichment 在 ScanView 层面通过
        ctx.enrich_for_types() 实现）。未来可扩展为触发二次 GitNexus 查询。
        """
        return ctx
