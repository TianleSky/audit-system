"""路由候选统一模型(方案 §6.2)。

所有 Provider(Spring AST / Servlet / JAX-RS / CXF SOAP / GitNexus 图 / legacy 正则)
的输出必须统一为 RouteCandidate。分析、LLM 输入输出与证据关联必须使用稳定
endpoint_key,不能继续只按 method+path 静默合并。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field


def normalize_route_path(path: str | None) -> str:
    """规范化路由路径: 去空白、保证 / 前缀、折叠重复斜杠、去尾部斜杠(根路径保留)。

    路径变量 {id} 原样保留 —— 它是路由契约的一部分。
    """
    p = (path or "").strip()
    if not p:
        return "/"
    if not p.startswith("/"):
        p = "/" + p
    while "//" in p:
        p = p.replace("//", "/")
    if len(p) > 1 and p.endswith("/"):
        p = p.rstrip("/")
    return p or "/"


def compute_endpoint_key(
    http_method: str,
    normalized_path: str,
    controller_fqn: str,
    signature: str,
    file_path: str,
) -> str:
    """§6.2 稳定 endpoint_key 公式。"""
    raw = f"{http_method}|{normalized_path}|{controller_fqn}|{signature}|{file_path}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class RouteCandidate:
    """单个路由注册候选(不可变)。"""

    endpoint_key: str
    http_method: str
    path: str
    normalized_path: str
    controller_fqn: str
    function_name: str
    signature: str
    file_path: str
    start_line: int
    end_line: int
    annotation_line: int
    annotation_text: str
    source_sha256: str
    provider: str
    # SOAP operation 等框架特有证据(service_qname/port_name/operation_name 等)
    extra: dict = field(default_factory=dict)

    @classmethod
    def build(
        cls,
        *,
        http_method: str,
        path: str,
        controller_fqn: str,
        function_name: str,
        signature: str,
        file_path: str,
        start_line: int,
        end_line: int,
        annotation_line: int,
        annotation_text: str,
        source_sha256: str,
        provider: str,
        extra: dict | None = None,
    ) -> "RouteCandidate":
        normalized = normalize_route_path(path)
        method = (http_method or "").strip().upper() or "GET"
        return cls(
            endpoint_key=compute_endpoint_key(method, normalized, controller_fqn, signature, file_path),
            http_method=method,
            path=path or "",
            normalized_path=normalized,
            controller_fqn=controller_fqn,
            function_name=function_name,
            signature=signature,
            file_path=file_path,
            start_line=int(start_line),
            end_line=int(end_line),
            annotation_line=int(annotation_line),
            annotation_text=annotation_text,
            source_sha256=source_sha256,
            provider=provider,
            extra=dict(extra or {}),
        )
