"""GitnexusRouteProvider(方案 §6.3)。

把 GitNexus 调用图导出的路由条目标准化为 RouteCandidate,
与 AST Provider 并行运行做交叉验证(禁止互相兜底)。
"""
from __future__ import annotations

import logging
from pathlib import Path

from core.routes.models import RouteCandidate, sha256_text
from core.routes.providers.base import RouteProviderBase

logger = logging.getLogger(__name__)


class GitnexusRouteProvider(RouteProviderBase):
    name = "gitnexus"

    def __init__(self, graph_entries: list[dict] | None = None):
        """graph_entries: GitNexus 导出的路由条目列表。

        每个条目至少包含: http_method/method, path, controller/handler_fqn,
        function/function_name; 可选 file_path, signature, start_line, end_line。
        """
        self._entries: list[dict] = list(graph_entries or [])

    def set_entries(self, graph_entries: list[dict]) -> None:
        self._entries = list(graph_entries or [])

    def scan(self, repo_root=None) -> list[RouteCandidate]:
        candidates: list[RouteCandidate] = []
        for e in self._entries:
            method = str(e.get("http_method") or e.get("method") or "").strip().upper() or "GET"
            path = str(e.get("path") or "").strip()
            if not path:
                continue
            controller = str(
                e.get("controller_fqn") or e.get("controller") or e.get("handler_fqn") or ""
            ).strip()
            function = str(e.get("function_name") or e.get("function") or "").strip()
            file_path = str(e.get("file_path") or e.get("file") or "").strip()
            signature = str(e.get("signature") or "").strip()
            source_sha = str(e.get("source_sha256") or "").strip()
            if not source_sha and file_path and Path(file_path).exists():
                try:
                    source_sha = sha256_text(
                        Path(file_path).read_text(encoding="utf-8", errors="replace")
                    )
                except Exception:
                    source_sha = ""
            candidates.append(RouteCandidate.build(
                http_method=method,
                path=path,
                controller_fqn=controller,
                function_name=function,
                signature=signature or f"{controller}.{function}",
                file_path=file_path,
                start_line=int(e.get("start_line") or 0),
                end_line=int(e.get("end_line") or 0),
                annotation_line=int(e.get("annotation_line") or 0),
                annotation_text=str(e.get("annotation_text") or ""),
                source_sha256=source_sha,
                provider=self.name,
                extra={k: v for k, v in e.items() if k.startswith("extra_")} or e.get("extra") or {},
            ))
        return candidates
