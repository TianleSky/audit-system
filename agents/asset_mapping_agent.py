"""资产测绘 Agent — 仅负责接口发现/补漏,不做鉴权与过滤画像。"""

from __future__ import annotations

import asyncio
import logging

from core.agent_base import BaseAgent, RunRecorder
from core.config import AgentConfig, RoleLimits, compute_role_limits, get_config
from core.context import ContextManager
from core.llm import LLMClient
from core.quality_issues import record_persistence_issue
from core.routes.completeness import build_completeness_report
from core.routes.coordinator import build_default_providers, reconcile_route_sets
from core.routes.models import RouteCandidate, normalize_route_path, sha256_text
from core.routes.providers.gitnexus import GitnexusRouteProvider

from agents.recon_common import (
    EndpointData,
    merge_endpoints,
    parse_endpoints_from_route_map,
    persist_discovery_endpoints,
)

log = logging.getLogger("audit.asset_mapping")


def build_llm_discovery_prompt(existing: list[EndpointData]) -> str:
    """LLM 辅助扫描:补全确定性接口发现工具未覆盖的 HTTP 入口。"""
    sample = "\n".join(
        f"- {e.http_method} {e.path}" for e in (existing or [])[:40]
    ) or "(暂无)"
    return (
        "## 资产测绘 — LLM 辅助接口发现\n"
        "你是接口发现专员。你的任务是**补全确定性接口发现工具未覆盖的 HTTP 入口**。\n\n"
        "### 前提\n"
        "- 项目可能是 Java、PHP、Python、多语言或多框架仓库,不预设语言或框架。\n"
        "- 所有结论以源码事实为准;依赖、目录名、命名习惯和框架常识不能单独证明路由存在。\n"
        "- 资产范围:外部 HTTP 请求可到达的路由、处理函数及其真实注册关系。\n"
        "- 已有接口只是去重基准,不代表资产已经完整。\n"
        "- 无法确认路由与处理函数真实绑定时,不输出该入口。\n\n"
        "### 参考线索(非穷举,不限于以下框架)\n"
        "- Java: Spring MVC/WebFlux、Servlet、Struts、JAX-RS、WebService、自定义路由\n"
        "- PHP: Laravel、Symfony、ThinkPHP、Slim、原生入口脚本、自定义路由表\n"
        "- Python: Django、Flask、FastAPI/Starlette、Tornado、aiohttp、自定义 URL 分发\n"
        "- 配置路由、路由分组/前缀、蓝图、子路由、继承和封装注册也在识别范围内\n\n"
        "### 纪律\n"
        "- **只输出真实读到源码的入口**,禁止凭框架名臆造 path。\n"
        "- 读不到源码的条目不要输出。\n"
        "- 与已有接口重复的不要输出。\n\n"
        f"## 已有接口(去重基准,共 {len(existing or [])} 个,展示前 40)\n{sample}\n\n"
        "## 输出 JSON 数组(字段与 route_map 兼容)\n"
        '[{"path":"/api/items","method":"GET","controller":"ItemHandler",'
        '"function":"list_items","file_path":"src/routes/items.py","start_line":10}]\n\n'
        "### 输出约束\n"
        "- 顶层只能是 JSON 数组;path 和 method 必填。\n"
        "- 一个入口明确支持多个 HTTP method 时,按 method 拆成多条记录。\n"
        "- start_line 只能是整数,无法确认时直接省略该字段。\n"
        "- 没有新增入口时输出 []。\n"
        "- 禁止 Markdown 代码块;禁止 Final Answer: 前缀;禁止任何额外解释。\n"
        "只输出纯 JSON 数组。"
    )


# role 仍为 recon(事件/会话报告统一口径),仅预算 key 按 Agent 细分。
def _default_limits(config: AgentConfig | None = None) -> RoleLimits:
    return compute_role_limits("asset_mapping", config or get_config())


class AssetMappingAgent(BaseAgent):
    """资产测绘 Agent:接口发现 + 补漏,产出 endpoints 发现字段。"""

    def __init__(
        self,
        llm: LLMClient,
        task_id: str,
        repo_path: str = "",
        repo_name: str = "",
        tool_executor=None,
        tools: dict | None = None,
        config: AgentConfig | None = None,
        limits: RoleLimits | None = None,
        cancel_callback=None,
        task_attrs: dict | None = None,
        existing_endpoints: list[EndpointData] | None = None,
        run_recorder: RunRecorder | None = None,
    ) -> None:
        ctx = ContextManager()
        ctx.add_system(
            "你是白盒代码审计流水线的资产测绘 Agent。\n"
            "职责:从 Java、PHP、Python 或混合技术栈源码中发现全部 HTTP 接口入口,补漏入库。\n"
            "你不做鉴权判定,也不做输入/输出过滤画像。\n\n"
            "工具有 read_file / search_code / list_files,用于源码检索和阅读。\n"
            "框架线索仅作参考,不限制识别范围;所有 path / method / handler / file_path / start_line "
            "都必须有真实源码依据,禁止编造。\n"
            "最终输出必须服从固定 JSON 契约,以便系统解析和入库。"
        )
        super().__init__(
            role="asset_mapping",
            llm=llm,
            context=ctx,
            tools=tools,
            tool_executor=tool_executor,
            config=config,
            limits=limits or _default_limits(config),
            cancel_callback=cancel_callback,
            task_id=task_id,
            run_recorder=run_recorder,
        )
        self.task_id = task_id
        self.repo_path = repo_path or ""
        self.repo_name = repo_name or ""
        self.task_attrs = task_attrs or {}
        self.endpoints: list[EndpointData] = list(existing_endpoints or [])
        self.endpoint_id_map: dict[tuple[str, str], int] = {}
        self.route_manifest = None  # RouteManifest | None (§6.3 双 Provider 交叉验证结果)
        self.route_completeness = None  # RouteCompletenessReport | None (§6.4 门禁)

    async def _emit_step(
        self, event_type: str, message: str, metadata: dict | None = None,
    ) -> None:
        from core.llm_monitor import emit_event
        from core.event_display import stage_db

        md = dict(metadata or {})
        md.setdefault("stage", "asset_mapping")
        db_agent, db_phase, _ = stage_db("asset_mapping")
        await emit_event(
            event_type,
            message=message,
            phase=db_phase,
            metadata=md,
            agent_name=db_agent,
        )

    async def _discover_via_gitnexus(self) -> list | None:
        """GitNexus 调用图导出。

        返回 None = 导出不可用(未运行,记录 graph_provider_unavailable);
        运行失败必须抛异常,由 reconcile 记录 graph_exception —— 禁止静默吞掉。
        """
        from core.gitnexus_indexer import gitnexus_export_available

        if not gitnexus_export_available(self.repo_path):
            await self._emit_step(
                "info", "GitNexus 导出不可用,图侧 Provider 未运行",
                {"discovery_method": "gitnexus", "skipped": True},
            )
            return None
        from tools.gitnexus_audit.export_java_apis import export_java_apis

        routes = await asyncio.to_thread(export_java_apis, self.repo_path)
        if not isinstance(routes, list):
            raise RuntimeError(
                f"gitnexus export returned non-list: {type(routes).__name__}"
            )
        await self._emit_step(
            "info",
            f"GitNexus 导出 {len(routes)} 条路由",
            {"discovery_method": "gitnexus", "route_count": len(routes)},
        )
        return routes

    async def _discover_via_route_map(self) -> list | None:
        tool = self.tools.get("route_map") if self.tools else None
        if tool is None:
            await self._emit_step(
                "info", "route_map 工具不可用,跳过",
                {"discovery_method": "route_map", "skipped": True},
            )
            return None
        await self._emit_step(
            "tool_call",
            "调用 route_map 扫描确定性路由",
            {"tool_name": "route_map", "tool_input": {}},
        )
        try:
            result = await asyncio.wait_for(tool.execute(), timeout=60.0)
        except Exception as exc:  # noqa: BLE001
            log.warning("route_map 工具执行失败: %s", exc)
            await self._emit_step(
                "tool_error",
                f"route_map 失败: {exc}",
                {"tool_name": "route_map", "error": str(exc)},
            )
            raise RuntimeError(f"route_map execution failed: {exc}") from exc
        if not getattr(result, "success", False):
            err = getattr(result, "error", "") or "unknown"
            await self._emit_step(
                "tool_error",
                f"route_map 未成功: {err}",
                {"tool_name": "route_map", "error": err},
            )
            raise RuntimeError(f"route_map not successful: {err}")
        data = getattr(result, "data", None)
        if not isinstance(data, list):
            raise RuntimeError(
                f"route_map returned non-list data: {type(data).__name__}"
            )
        route_count = len(data) if isinstance(data, list) else 0
        await self._emit_step(
            "tool_result",
            f"route_map 返回 {route_count} 条路由",
            {
                "tool_name": "route_map",
                "tool_output": {"route_count": route_count, "sample": (data or [])[:5]},
            },
        )
        return data

    async def run_llm_discovery_supplement(
        self, existing: list[EndpointData]
    ) -> list[EndpointData]:
        """LLM + 工具补扫确定性工具遗漏入口,与 existing 去重合并。"""
        prompt = build_llm_discovery_prompt(existing)
        result = await super().run(prompt)
        if not result.success:
            log.warning("LLM 辅助发现失败: %s", result.error)
            return existing
        discovered = parse_endpoints_from_route_map(result.final_answer)
        if not discovered:
            return existing
        merged = merge_endpoints(existing, discovered)
        added = len(merged) - len(existing)
        if added:
            log.info("LLM 辅助发现补入 %d 个入口 (task=%s)", added, self.task_id)
            await self._emit_step(
                "info",
                f"LLM 辅助发现补入 {added} 个入口",
                {"discovery_method": "llm_supplement", "added_count": added},
            )
        return merged

    def _filter_target_interfaces(self, eps: list[EndpointData]) -> list[EndpointData]:
        targets = self.task_attrs.get("target_interfaces") or []
        if not targets:
            return eps
        target_set = {str(t).strip() for t in targets if str(t).strip()}
        if not target_set:
            return eps
        matched: list[EndpointData] = []
        for ep in eps:
            if ep.path in target_set:
                matched.append(ep)
                continue
            for t in target_set:
                prefix = t.rstrip("*")
                if prefix and ep.path.startswith(prefix):
                    matched.append(ep)
                    break
        return matched

    # ── §6.3 双 Provider 并行交叉验证 ───────────────────────────────

    @staticmethod
    def _route_dicts_to_candidates(data: list) -> list[RouteCandidate]:
        """route_map 工具 dict → RouteCandidate(统一 AST 侧路由模型)。"""
        from pathlib import Path as _Path

        out: list[RouteCandidate] = []
        if not isinstance(data, list):
            return out
        for item in data:
            if not isinstance(item, dict):
                continue
            path = str(item.get("path") or item.get("url") or "").strip()
            if not path:
                continue
            method = str(item.get("method") or item.get("http_method") or "GET")
            controller = str(item.get("controller") or item.get("class") or "")
            function = str(item.get("function") or item.get("function_name") or "")
            file_path = str(item.get("file_path") or item.get("file") or "")
            sha = ""
            if file_path:
                try:
                    sha = sha256_text(
                        _Path(file_path).read_text(encoding="utf-8", errors="replace")
                    )
                except Exception:  # noqa: BLE001 — 源码不可读时证据缺失留待门禁
                    sha = ""
            out.append(RouteCandidate.build(
                http_method=method,
                path=path,
                controller_fqn=controller,
                function_name=function,
                signature=str(item.get("signature") or f"{controller}.{function}"),
                file_path=file_path,
                start_line=int(item.get("start_line") or 0),
                end_line=int(item.get("end_line") or 0),
                annotation_line=int(item.get("annotation_line") or item.get("start_line") or 0),
                annotation_text=str(item.get("annotation_text") or ""),
                source_sha256=sha,
                provider="route_map_ast",
            ))
        return out

    @staticmethod
    def _flatten_gitnexus_rows(rows: list) -> list[dict]:
        """GitNexus IR 行扁平化: 接口身份在嵌套 api 子对象,位置在下划线字段。"""
        entries: list[dict] = []
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            api = row.get("api") if isinstance(row.get("api"), dict) else {}
            entry = {
                "http_method": str(
                    row.get("http_method") or row.get("method")
                    or api.get("http_method") or api.get("method") or "GET"
                ),
                "path": str(
                    row.get("path") or row.get("url")
                    or api.get("path") or api.get("url") or ""
                ),
                "controller_fqn": str(
                    row.get("controller_fqn") or row.get("controller")
                    or api.get("controller_fqn") or api.get("controller")
                    or api.get("handler_fqn") or ""
                ),
                "function_name": str(
                    row.get("function_name") or row.get("function")
                    or api.get("function_name") or api.get("function") or ""
                ),
                "signature": str(row.get("signature") or api.get("signature") or ""),
                "file_path": str(row.get("_file_path") or row.get("file_path") or ""),
                "start_line": row.get("_start_line") or row.get("start_line") or 0,
                "end_line": row.get("_end_line") or row.get("end_line") or 0,
            }
            if entry["path"]:
                entries.append(entry)
        return entries

    async def _run_dual_provider_discovery(
        self,
    ) -> tuple:
        """§6.3: 两个 Provider 必须并行运行,交叉验证,禁止互相兑底。

        返回 (RouteManifest, ast_rows, graph_rows)。
        """
        ast_result, graph_result = await asyncio.gather(
            self._discover_via_route_map(),
            self._discover_via_gitnexus(),
            return_exceptions=True,
        )
        ast_rows = list(ast_result) if isinstance(ast_result, list) else []
        graph_rows = list(graph_result) if isinstance(graph_result, list) else []
        ast_candidates = (
            self._route_dicts_to_candidates(ast_rows)
            if isinstance(ast_result, list) else ast_result
        )
        graph_candidates = (
            GitnexusRouteProvider(self._flatten_gitnexus_rows(graph_rows)).scan()
            if isinstance(graph_result, list) else graph_result
        )
        manifest = reconcile_route_sets(ast_candidates, graph_candidates)
        await self._emit_step(
            "info",
            "双 Provider 路由交叉验证完成",
            {
                "route_manifest": {
                    "candidates": len(manifest.candidates),
                    "provider_agreement": len(manifest.provider_agreement_keys),
                    "graph_missing_route": len(manifest.graph_missing_route_keys),
                    "graph_only_unresolved": len(manifest.graph_only_unresolved),
                    "duplicate_registrations": len(manifest.duplicate_registrations),
                    "ast_exception": manifest.ast_exception,
                    "graph_exception": manifest.graph_exception,
                },
            },
        )
        return manifest, ast_rows, graph_rows

    def _endpoints_from_manifest(
        self, manifest, ast_rows: list, graph_rows: list,
    ) -> list[EndpointData]:
        """manifest 候选 → EndpointData。

        - 优先保留 AST 侧原始 dict(含 security_annotations/description/inputs);
        - 规则2 graph_missing_route 标记附加到 description;
        - 规则4 重复注册: 图侧 handler 不同的条目一并保留,禁止静默去重。
        """
        ast_eps = parse_endpoints_from_route_map(ast_rows or [])
        ast_index: dict[tuple, EndpointData] = {}
        for ep in ast_eps:
            ast_index.setdefault(
                (ep.http_method.upper(), normalize_route_path(ep.path),
                 ep.controller, ep.function_name),
                ep,
            )
        # 图侧扁平条目 → EndpointData(规则4 保留全部注册源)
        graph_eps = parse_endpoints_from_route_map(
            self._flatten_gitnexus_rows(graph_rows or [])
        )

        eps: list[EndpointData] = []
        seen: set[tuple] = set()
        graph_missing_keys = set(manifest.graph_missing_route_keys)
        for c in manifest.candidates:
            match = ast_index.get(
                (c.http_method, c.normalized_path,
                 c.controller_fqn.split(".")[-1], c.function_name)
            ) or ast_index.get(
                (c.http_method, c.normalized_path, c.controller_fqn, c.function_name)
            )
            if match is not None:
                ep = match
            else:
                ep = EndpointData(
                    http_method=c.http_method,
                    path=c.normalized_path,
                    controller=c.controller_fqn,
                    function_name=c.function_name,
                    file_path=c.file_path,
                    start_line=c.start_line or None,
                    end_line=c.end_line or None,
                    description=f"{c.controller_fqn}.{c.function_name} - "
                                f"{c.http_method} {c.normalized_path}",
                )
            if c.endpoint_key in graph_missing_keys and "[graph_missing_route]" not in ep.description:
                ep.description = (ep.description + " [graph_missing_route]").strip()
            key = (ep.http_method.upper(), ep.path)
            if key not in seen:
                seen.add(key)
                eps.append(ep)

        # 规则4: method+path 相同但 handler 不同 → 图侧注册源也保留(不静默覆盖)
        dup_keys = {
            (str(d.get("http_method", "")).upper(), str(d.get("normalized_path", "")))
            for d in manifest.duplicate_registrations
        }
        ast_identities = {
            (ep.http_method.upper(), normalize_route_path(ep.path),
             ep.controller, ep.function_name)
            for ep in ast_eps
        }
        for g in graph_eps:
            gkey = (g.http_method.upper(), normalize_route_path(g.path))
            if gkey not in dup_keys:
                continue
            gid = (g.http_method.upper(), normalize_route_path(g.path),
                   g.controller, g.function_name)
            if gid in ast_identities:
                continue  # 规则1 已一致的图侧条目不重复入库
            if g.controller or g.function_name:
                g.description = (g.description + " [duplicate_route_registration]").strip()
            if gkey not in seen:
                seen.add(gkey)
                eps.append(g)
        return eps

    async def _record_route_quality_issues(self, manifest) -> None:
        """§6.3: 交叉验证缺口/重复/异常全部记质量问题,不得静默。"""
        if manifest.ast_exception:
            record_persistence_issue(
                self.task_id, "route_reconcile", "ast_provider",
                f"ast_exception:{manifest.ast_exception}",
            )
        if manifest.graph_exception:
            record_persistence_issue(
                self.task_id, "route_reconcile", "graph_provider",
                f"graph_exception:{manifest.graph_exception}",
            )
        for key in manifest.graph_missing_route_keys:
            record_persistence_issue(
                self.task_id, "route_reconcile", f"endpoint_key={key[:16]}",
                "graph_missing_route: AST 发现但调用图缺失该路由",
            )
        for item in manifest.graph_only_unresolved:
            record_persistence_issue(
                self.task_id, "route_reconcile",
                f"{item.get('http_method')} {item.get('path')}",
                f"graph_only_unresolved:{item.get('reason')} "
                f"handler={item.get('controller')}#{item.get('function')}",
            )
        for item in manifest.duplicate_registrations:
            record_persistence_issue(
                self.task_id, "route_reconcile",
                f"{item.get('http_method')} {item.get('normalized_path')}",
                "duplicate_route_registration: "
                f"ast={item.get('ast_handler')} graph={item.get('graph_handlers')}",
            )

    async def _full_tool_discovery(self) -> list[EndpointData]:
        """§6.3: AST route_map 与 GitNexus 图并行运行、交叉验证,再 LLM 补扫。

        禁止“GitNexus 成功就不运行 route_map”的 fallback —— 两个 Provider
        的职责是交叉验证,不是互相兑底。
        """
        await self._emit_step(
            "feature_start",
            "资产测绘: 开始接口发现",
            {"step": "discovery", "repo_path": self.repo_path},
        )
        manifest, ast_rows, graph_rows = await self._run_dual_provider_discovery()
        self.route_manifest = manifest
        eps = self._endpoints_from_manifest(manifest, ast_rows, graph_rows)
        await self._record_route_quality_issues(manifest)
        eps = await self.run_llm_discovery_supplement(eps)
        log.info(
            "工具发现完成: %d 个 (一致=%d, graph_missing=%d, graph_only=%d, task=%s)",
            len(eps), len(manifest.provider_agreement_keys),
            len(manifest.graph_missing_route_keys),
            len(manifest.graph_only_unresolved), self.task_id,
        )
        sample = [
            {
                "http_method": ep.http_method,
                "path": ep.path,
                "controller": ep.controller,
                "file_path": ep.file_path,
            }
            for ep in eps[:30]
        ]
        await self._emit_step(
            "thinking_end",
            f"接口发现完成: {len(eps)} 个 (双 Provider 交叉验证+llm)",
            {
                "discovery_method": "route_map+gitnexus",
                "endpoint_count": len(eps),
                "provider_agreement": len(manifest.provider_agreement_keys),
                "graph_missing_route": len(manifest.graph_missing_route_keys),
                "graph_only_unresolved": len(manifest.graph_only_unresolved),
                "duplicate_registrations": len(manifest.duplicate_registrations),
                "sample_endpoints": sample,
            },
        )
        return eps

    async def _build_route_completeness(self, persisted_count: int) -> None:
        """§6.4 路由完整性门禁。非 complete 必须留痕;禁止用“看起来完整”替代。"""
        manifest = self.route_manifest
        if manifest is None:
            return
        raw_total = 0
        unconsumed: list[dict] = []
        detected: list[str] = []
        enabled: list[str] = []
        try:
            providers, detected_set, enabled_set = build_default_providers(self.repo_path)
            detected = sorted(detected_set)
            enabled = sorted(enabled_set)
            for p in providers:
                try:
                    raw_total += p.raw_registration_count(self.repo_path)
                    unconsumed.extend(
                        {**u, "provider": p.name}
                        for u in p.unconsumed_annotations(self.repo_path)
                    )
                except Exception as exc:  # noqa: BLE001 — 门禁输入失败必须留痕
                    unconsumed.append(
                        {"provider": p.name, "reason": f"completeness_exception:{exc}"}
                    )
        except Exception as exc:  # noqa: BLE001
            log.warning("路由完整性门禁输入构造失败: %s", exc)
            unconsumed.append({"reason": f"completeness_input_exception:{exc}"})

        report = build_completeness_report(
            candidates=list(manifest.candidates),
            raw_mapping_annotation_count=raw_total,
            unconsumed_annotation_locations=unconsumed,
            persisted_endpoint_count=persisted_count,
            ast_only_keys=list(manifest.graph_missing_route_keys),
            graph_only_keys=[
                f"{g.get('http_method')} {g.get('path')}"
                for g in manifest.graph_only_unresolved
            ],
            duplicate_registrations=list(manifest.duplicate_registrations),
            detected_frameworks=detected,
            enabled_frameworks=enabled,
        )
        reasons = list(report.reasons)
        if manifest.ast_exception:
            reasons.append(f"ast_exception:{manifest.ast_exception}")
        if manifest.graph_exception:
            reasons.append(f"graph_exception:{manifest.graph_exception}")
        if reasons != report.reasons:
            report.reasons = reasons
        # Provider 未成功运行 → 没有交叉证据,门禁不得为 complete
        if (manifest.ast_exception or manifest.graph_exception) and report.status == "complete":
            report.status = "partial"
        self.route_completeness = report
        await self._emit_step(
            "info",
            f"路由完整性门禁: {report.status}",
            {
                "route_completeness": report.status,
                "reasons": reasons,
                "raw_annotations": report.raw_mapping_annotation_count,
                "parsed": report.parsed_registration_count,
                "unique": report.unique_endpoint_count,
                "persisted": report.persisted_endpoint_count,
            },
        )
        if report.status != "complete":
            record_persistence_issue(
                self.task_id, "route_completeness",
                f"status={report.status}",
                "; ".join(reasons)[:500] or "unknown",
            )
            log.warning(
                "路由完整性门禁未通过: %s reasons=%s (task=%s) —— 任务不得标记全量扫描完成",
                report.status, reasons, self.task_id,
            )

    async def run(self, mode: str = "full_scan") -> list[EndpointData]:
        """资产测绘入口(带 agent_runs 记账)。

        mode:
          full_scan — §6.3 双 Provider 并行交叉验证 + LLM 补扫,全量发现;
          completion — 以已有接口为基准,双 Provider + LLM 补漏;
          restricted — 全量发现后仅保留 target_interfaces。
        """
        return await self._recorded(self._run_asset_mapping(mode))

    async def _run_asset_mapping(self, mode: str) -> list[EndpointData]:
        if mode == "completion":
            base = list(self.endpoints)
            try:
                manifest, ast_rows, graph_rows = await self._run_dual_provider_discovery()
                self.route_manifest = manifest
                route_eps = self._endpoints_from_manifest(manifest, ast_rows, graph_rows)
                if route_eps:
                    base = merge_endpoints(base, route_eps)
                await self._record_route_quality_issues(manifest)
                base = await self.run_llm_discovery_supplement(base)
                added = len(base) - len(self.endpoints)
                if added:
                    log.info("completion 校验补入 %d 个漏项 (task=%s)", added, self.task_id)
            except Exception as exc:  # noqa: BLE001 — 漏项校验失败非阻断
                log.warning("completion 校验失败(非阻断): %s", exc)
            self.endpoints = base
        elif mode == "restricted":
            self.endpoints = self._filter_target_interfaces(await self._full_tool_discovery())
        else:
            self.endpoints = await self._full_tool_discovery()

        id_map = await persist_discovery_endpoints(self.task_id, self.endpoints)
        if id_map:
            self.endpoint_id_map.update(id_map)
        if self.route_manifest is not None:
            await self._build_route_completeness(len(id_map or {}))
        await self._emit_step(
            "info",
            f"资产测绘完成: mode={mode}, 入库 {len(self.endpoints)} 个接口",
            {
                "mode": mode,
                "endpoint_count": len(self.endpoints),
                "persisted_keys": len(id_map or {}),
            },
        )
        return self.endpoints
