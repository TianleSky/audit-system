"""LegacyRegexRouteProvider(方案 §6.1)。

包装旧的 file_tools.scan_spring_endpoints 正则结果,仅用于与 AST 结果对照,
验证旧正则漏报面(两套正则共同漏掉 27 个接口的事故)。禁止作为主路由源。
"""
from __future__ import annotations

import logging
from pathlib import Path

from core.routes.models import RouteCandidate, sha256_text
from core.routes.providers.base import RouteProviderBase

logger = logging.getLogger(__name__)


class LegacyRegexRouteProvider(RouteProviderBase):
    name = "legacy_regex"

    def scan(self, repo_root) -> list[RouteCandidate]:
        # 惰性导入避免 core.routes → core.tools 的启动期循环依赖
        from core.tools.file_tools import scan_spring_endpoints

        candidates: list[RouteCandidate] = []
        for ep in scan_spring_endpoints(repo_root):
            file_path = str(ep.get("file_path") or "")
            source_sha = ""
            if file_path and Path(file_path).exists():
                try:
                    source_sha = sha256_text(
                        Path(file_path).read_text(encoding="utf-8", errors="replace")
                    )
                except Exception:
                    source_sha = ""
            controller = str(ep.get("controller") or "")
            function = str(ep.get("function") or "")
            candidates.append(RouteCandidate.build(
                http_method=str(ep.get("method") or "GET"),
                path=str(ep.get("path") or ""),
                controller_fqn=controller,
                function_name=function,
                signature=f"{controller}.{function}",
                file_path=file_path,
                start_line=int(ep.get("start_line") or 0),
                end_line=int(ep.get("end_line") or 0),
                annotation_line=int(ep.get("start_line") or 0),
                annotation_text="",
                source_sha256=source_sha,
                provider=self.name,
            ))
        return candidates
