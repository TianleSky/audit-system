"""路由 Coordinator(方案 §6.3 / §6.5)。

- reconcile_route_sets: AST 与 GitNexus 调用图双 Provider 交叉验证合并。
  两个 Provider 的职责是交叉验证,不是互相兜底 —— 禁止"GitNexus 成功就不运行
  route_map"的 fallback 逻辑。
- detect_frameworks: 按仓库特征识别应启用的 Provider。
- discover_repo_routes: Coordinator 入口,按仓库特征启用对应 Provider。
"""
from __future__ import annotations

import logging
from pathlib import Path

from pydantic import BaseModel, Field

from core.routes.models import RouteCandidate
from core.routes.providers.base import RouteProviderBase
from core.routes.providers.cxf_soap_ast import CxfSoapAstRouteProvider
from core.routes.providers.gitnexus import GitnexusRouteProvider
from core.routes.providers.jaxrs_ast import JaxRsAstRouteProvider
from core.routes.providers.servlet_ast import ServletAstRouteProvider
from core.routes.providers.spring_ast import SpringAstRouteProvider

logger = logging.getLogger(__name__)


class RouteManifest(BaseModel):
    """双 Provider 交叉验证后的路由清单。"""

    candidates: list[RouteCandidate] = Field(default_factory=list)
    provider_agreement_keys: list[str] = Field(default_factory=list)
    graph_missing_route_keys: list[str] = Field(default_factory=list)
    graph_only_unresolved: list[dict] = Field(default_factory=list)
    duplicate_registrations: list[dict] = Field(default_factory=list)
    ast_exception: str = ""
    graph_exception: str = ""


def _route_identity(c: RouteCandidate) -> tuple[str, str, str, str]:
    """路由语义身份: (http_method, normalized_path, controller_fqn, function_name)。

    endpoint_key 含 signature/file_path/provider,双 Provider 很难逐字段一致;
    交叉验证必须用语义身份核对,否则全部路由都会被判为不一致。
    """
    return (c.http_method, c.normalized_path, c.controller_fqn, c.function_name)


def reconcile_route_sets(
    ast_routes: list[RouteCandidate] | Exception | None,
    graph_routes: list[RouteCandidate] | Exception | None,
) -> RouteManifest:
    """§6.3 合并规则:

    1. 两者一致 → provider_agreement=true。
    2. AST 独有 → 保留接口,标记 graph_missing_route。
    3. GitNexus 独有 → 必须重新从源码定位注册关系;无法定位则不作为真实路由,
       但记录质量问题(graph_only_unresolved)。
    4. method+path 相同但 handler 不同 → 保留所有注册源并标记
       duplicate_route_registration,禁止静默覆盖。

    输入语义:
    - list(含空列表) → 该 Provider 实际运行过,按四规则交叉验证;
    - Exception → 该 Provider 运行失败,记录 *_exception;
    - None → 该 Provider 不可用(未运行),记录 *_exception=*_provider_unavailable。
    某侧未成功运行时不得对另一侧做 graph_missing / graph_only 判定
    (没有交叉证据就不能判缺失),候选原样保留。
    """
    manifest = RouteManifest()

    ast_ran = ast_routes is not None and not isinstance(ast_routes, Exception)
    graph_ran = graph_routes is not None and not isinstance(graph_routes, Exception)

    if ast_routes is None:
        manifest.ast_exception = "ast_provider_unavailable"
    elif isinstance(ast_routes, Exception):
        manifest.ast_exception = f"{type(ast_routes).__name__}: {ast_routes}"
    ast_list: list[RouteCandidate] = list(ast_routes) if ast_ran else []

    if graph_routes is None:
        manifest.graph_exception = "graph_provider_unavailable"
    elif isinstance(graph_routes, Exception):
        manifest.graph_exception = f"{type(graph_routes).__name__}: {graph_routes}"
    graph_list: list[RouteCandidate] = list(graph_routes) if graph_ran else []

    # 语义身份索引(图侧)
    graph_by_identity: dict[tuple, list[RouteCandidate]] = {}
    for g in graph_list:
        graph_by_identity.setdefault(_route_identity(g), []).append(g)
    graph_by_mp: dict[tuple[str, str], list[RouteCandidate]] = {}
    for g in graph_list:
        graph_by_mp.setdefault((g.http_method, g.normalized_path), []).append(g)

    matched_graph_ids: set[tuple] = set()

    # ── AST 候选逐个核对(图侧未成功运行时不做缺失判定,原样保留) ──
    for a in ast_list:
        if not graph_ran:
            manifest.candidates.append(a)
            continue
        identity = _route_identity(a)
        if identity in graph_by_identity:
            # 规则1: 语义一致(method+path+controller+function)
            manifest.provider_agreement_keys.append(a.endpoint_key)
            for g in graph_by_identity[identity]:
                matched_graph_ids.add(_route_identity(g))
            manifest.candidates.append(a)
            continue
        graph_same_mp = graph_by_mp.get((a.http_method, a.normalized_path), [])
        if graph_same_mp:
            # 规则4: method+path 相同但 handler 不同 → 保留全部并标记重复
            manifest.duplicate_registrations.append({
                "http_method": a.http_method,
                "normalized_path": a.normalized_path,
                "ast_endpoint_key": a.endpoint_key,
                "ast_handler": f"{a.controller_fqn}#{a.function_name}",
                "graph_handlers": [
                    f"{g.controller_fqn}#{g.function_name}" for g in graph_same_mp
                ],
                "flag": "duplicate_route_registration",
            })
            for g in graph_same_mp:
                matched_graph_ids.add(_route_identity(g))
            manifest.candidates.append(a)
        else:
            # 规则2: AST 独有 → 保留并标记 graph_missing_route
            manifest.graph_missing_route_keys.append(a.endpoint_key)
            manifest.candidates.append(RouteCandidate(
                endpoint_key=a.endpoint_key,
                http_method=a.http_method,
                path=a.path,
                normalized_path=a.normalized_path,
                controller_fqn=a.controller_fqn,
                function_name=a.function_name,
                signature=a.signature,
                file_path=a.file_path,
                start_line=a.start_line,
                end_line=a.end_line,
                annotation_line=a.annotation_line,
                annotation_text=a.annotation_text,
                source_sha256=a.source_sha256,
                provider=a.provider,
                extra={**a.extra, "graph_missing_route": True},
            ))

    # ── 规则3: GitNexus 独有 → 不作为真实路由,记录质量问题 ──
    # AST 侧未成功运行时无法从源码核对,同样不得作为真实路由,但原因码区分。
    unresolved_reason = (
        "graph_route_not_located_in_source" if ast_ran else "ast_provider_unavailable"
    )
    ast_mps = {(a.http_method, a.normalized_path) for a in ast_list}
    for g in graph_list:
        gid = _route_identity(g)
        if gid in matched_graph_ids:
            continue
        if ast_ran and (g.http_method, g.normalized_path) in ast_mps:
            continue  # 已在规则4中作为重复注册保留
        manifest.graph_only_unresolved.append({
            "http_method": g.http_method,
            "path": g.normalized_path,
            "controller": g.controller_fqn,
            "function": g.function_name,
            "reason": unresolved_reason,
        })

    return manifest


# ─────────────────────────────────────────────────────────────────────────────
# 仓库特征检测 → Provider 启用(§6.5)
# ─────────────────────────────────────────────────────────────────────────────

_SKIP_DIRS = {".git", "target", "build", "node_modules", ".gradle", "out", ".venv"}

_BUILD_FILES = ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle")

_FRAMEWORK_MARKERS = {
    "spring": ("spring-web", "spring-boot-starter-web", "@RestController", "RequestMapping"),
    "servlet": ("javax.servlet", "jakarta.servlet", "servlet-api", "@WebServlet"),
    "jaxrs": ("javax.ws.rs", "jakarta.ws.rs", "jersey", "cxf-rt-frontend-jaxrs"),
    "cxf": ("org.apache.cxf", "cxf-rt", "@WebService", "jaxws"),
}


def _iter_feature_files(repo_root: Path):
    for name in _BUILD_FILES:
        for f in repo_root.rglob(name):
            if not any(part in _SKIP_DIRS for part in f.parts):
                yield f
    for jf in repo_root.rglob("*.java"):
        if any(part in _SKIP_DIRS for part in jf.parts):
            continue
        yield jf


def detect_frameworks(repo_root) -> set[str]:
    """扫描构建文件与源码特征,返回检测到的框架集合。"""
    found: set[str] = set()
    base = Path(repo_root)
    for f in _iter_feature_files(base):
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        # 大文件只看前 200KB 即可覆盖依赖声明与类头注解
        head = text[:200_000]
        for fw, markers in _FRAMEWORK_MARKERS.items():
            if fw in found:
                continue
            if any(m in head for m in markers):
                found.add(fw)
    return found


def build_default_providers(
    repo_root,
    custom_mapping_registry: dict[str, list[str] | None] | None = None,
    enabled: set[str] | None = None,
) -> tuple[list[RouteProviderBase], set[str], set[str]]:
    """按仓库特征构造应启用的 Provider。

    返回 (providers, detected_frameworks, enabled_frameworks)。
    detected - enabled 非空时完整性门禁必须为 partial。
    """
    detected = detect_frameworks(repo_root)
    enabled_set = enabled if enabled is not None else set(detected)

    providers: list[RouteProviderBase] = []
    if "spring" in enabled_set:
        providers.append(SpringAstRouteProvider(custom_mapping_registry))
    if "servlet" in enabled_set:
        providers.append(ServletAstRouteProvider())
    if "jaxrs" in enabled_set:
        providers.append(JaxRsAstRouteProvider())
    if "cxf" in enabled_set:
        providers.append(CxfSoapAstRouteProvider())
    return providers, detected, enabled_set & detected


def discover_repo_routes(
    repo_root,
    custom_mapping_registry: dict[str, list[str] | None] | None = None,
    graph_entries: list[dict] | None = None,
    enabled_frameworks: set[str] | None = None,
) -> dict:
    """Coordinator 统一入口: 按仓库特征启用 Provider 并汇总结果。

    返回 {candidates, providers, detected_frameworks, enabled_frameworks,
          disabled_detected_frameworks, raw_counts, unconsumed, manifest?}
    """
    providers, detected, enabled = build_default_providers(
        repo_root, custom_mapping_registry, enabled_frameworks
    )

    candidates: list[RouteCandidate] = []
    raw_counts: dict[str, int] = {}
    unconsumed: list[dict] = []
    for p in providers:
        try:
            found = p.scan(repo_root)
        except Exception as exc:
            logger.exception("route provider %s failed: %s", p.name, exc)
            unconsumed.append({"provider": p.name, "reason": f"provider_exception:{exc}"})
            continue
        candidates.extend(found)
        try:
            raw_counts[p.name] = p.raw_registration_count(repo_root)
            unconsumed.extend(
                {**u, "provider": p.name} for u in p.unconsumed_annotations(repo_root)
            )
        except Exception as exc:  # 门禁输入失败不得静默
            logger.exception("route provider %s completeness input failed: %s", p.name, exc)
            unconsumed.append({"provider": p.name, "reason": f"completeness_exception:{exc}"})

    manifest: RouteManifest | None = None
    if graph_entries is not None:
        graph = GitnexusRouteProvider(graph_entries).scan()
        manifest = reconcile_route_sets(candidates, graph)
        candidates = list(manifest.candidates)

    return {
        "candidates": candidates,
        "providers": [p.name for p in providers],
        "detected_frameworks": sorted(detected),
        "enabled_frameworks": sorted(enabled),
        "disabled_detected_frameworks": sorted(detected - enabled),
        "raw_counts": raw_counts,
        "unconsumed": unconsumed,
        "manifest": manifest,
    }
