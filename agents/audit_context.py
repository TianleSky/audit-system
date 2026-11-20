"""漏洞审计上下文组装 — 纯函数工具。

编排逻辑在 orchestration/stages/audit.py；本模块仅提供
business JSON、EndpointContext 组装与任务级 audit_plan 镜像。
"""

from __future__ import annotations

import json

from agents.endpoint_auditor import EndpointContext
from core.source_context import EndpointSourceContext, SourceBlock


def _coerce_source_ctx(source_ctx) -> EndpointSourceContext:
    """将旧 dict 格式(来自 gitnexus_preextract)转换为 EndpointSourceContext。

    新流水线传入 EndpointSourceContext 实例,此函数仅为兼容过渡期脚本/测试。
    """
    if source_ctx is None:
        return EndpointSourceContext()
    if isinstance(source_ctx, EndpointSourceContext):
        return source_ctx
    if isinstance(source_ctx, dict):
        handler_src = source_ctx.get("handler_source", "")
        handler_block = (
            SourceBlock(
                name=source_ctx.get("handler_name", "handler"),
                kind="handler",
                depth=0,
                file_path=source_ctx.get("handler_file", ""),
                start_line=source_ctx.get("handler_start_line"),
                end_line=source_ctx.get("handler_end_line"),
                content=handler_src,
            )
            if handler_src
            else None
        )
        callee_blocks = [
            SourceBlock(
                name=c.get("name", ""),
                kind="callee",
                depth=1,
                file_path=c.get("file_path", ""),
                start_line=c.get("start_line"),
                end_line=c.get("end_line"),
                content=c.get("source", ""),
            )
            for c in (source_ctx.get("callee_sources") or [])
        ]
        return EndpointSourceContext(
            status="ready" if handler_src else "partial",
            origin="gitnexus",
            handler=handler_block,
            blocks=callee_blocks,
            inputs=source_ctx.get("inputs") or [],
            outputs=source_ctx.get("outputs"),
            total_chars=len(handler_src) + sum(len(c.get("source", "")) for c in (source_ctx.get("callee_sources") or [])),
        )
    # 未知类型,降级为空
    return EndpointSourceContext()


def build_task_scope_plan(vuln_catalog: list[dict]) -> dict:
    """从调度层传入的本次 catalog 构造 audit_plan(无 LLM)。"""
    selected: list[str] = []
    for item in vuln_catalog:
        tid = str(item.get("id", "")).strip()
        if not tid:
            continue
        selected.append(tid)
    return {
        "selected_types": selected,
        "skipped_types": [],
        "rationale": "任务级漏洞目录(调度层构造);逐接口类型选择在 EndpointAuditor 完成",
    }


def build_endpoint_context(
    endpoint: dict,
    source_ctx: EndpointSourceContext | dict | None,
    business_data: dict | None = None,
) -> EndpointContext:
    """从 EndpointSourceContext + 业务数据组装 EndpointContext(方案 §8.3)。

    source_ctx 支持 EndpointSourceContext(新)或 dict(旧 gitnexus_preextract 兼容)。
    """
    bdata = business_data or {}
    src = _coerce_source_ctx(source_ctx)
    return EndpointContext(
        endpoint_id=endpoint.get("id"),
        method=endpoint.get("http_method", ""),
        path=endpoint.get("path", ""),
        auth_status=endpoint.get("auth_status", "unauth"),
        inputs=src.inputs or endpoint.get("inputs", []),
        outputs=src.outputs or endpoint.get("outputs"),
        file_path=(src.handler.file_path if src.handler else "") or endpoint.get("file_path", ""),
        start_line=(src.handler.start_line if src.handler else None) or endpoint.get("start_line"),
        end_line=(src.handler.end_line if src.handler else None) or endpoint.get("end_line"),
        business_data=bdata,
        source=src,
    )


def build_business_data_json(
    endpoint: dict,
    vuln_catalog: list[dict] | None = None,
    task_attrs: dict | None = None,
) -> dict:
    """整合业务数据 JSON,供 EndpointAuditor 审计。

    包含: 接口信息、接口级鉴权结论、任务属性。
    源码不再嵌入 business_data(由 EndpointSourceContext 独立承载);
    vuln_catalog 不再嵌入(由 planner 独立紧凑传入)。
    """
    attrs = task_attrs or {}

    auth_ev = endpoint.get("auth_evidence") or {}
    if isinstance(auth_ev, str):
        try:
            auth_ev = json.loads(auth_ev)
        except (json.JSONDecodeError, TypeError):
            auth_ev = {}
    task_attrs_from_ev = auth_ev.get("task_attrs", {}) if isinstance(auth_ev, dict) else {}

    return {
        "endpoint": {
            "id": endpoint.get("id"),
            "method": endpoint.get("http_method", ""),
            "path": endpoint.get("path", ""),
            "controller": endpoint.get("controller", ""),
            "function": endpoint.get("function_name", ""),
            "file_path": endpoint.get("file_path", ""),
            "start_line": endpoint.get("start_line"),
            "end_line": endpoint.get("end_line"),
            "description": endpoint.get("description", ""),
        },
        "auth": {
            "auth_status": endpoint.get("auth_status", "unauth"),
            "auth_type": endpoint.get("auth_type", ""),
            "auth_methods": endpoint.get("auth_methods", []),
            "auth_evidence": auth_ev if isinstance(auth_ev, dict) else {},
            "is_effective": auth_ev.get("is_effective") if isinstance(auth_ev, dict) else None,
        },
        "task_attrs": {
            "project_type": task_attrs_from_ev.get("project_type", attrs.get("project_type", "toc")),
            "is_public": task_attrs_from_ev.get("is_public", attrs.get("is_public", True)),
            "gateway_auth": task_attrs_from_ev.get("gateway_auth", attrs.get("gateway_auth", "unknown")),
            "vuln_types": attrs.get("vuln_types", []),
        },
    }
