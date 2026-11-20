"""core.routes: V2 共享 AST 路由解析库(方案 §6)。

两套独立 Mapping 正则(file_tools / extract_api)共同漏掉 27 个接口的事故后,
所有路由发现必须统一走本包的 AST Provider。
"""
from core.routes.coordinator import (
    RouteManifest,
    discover_repo_routes,
    detect_frameworks,
    reconcile_route_sets,
)
from core.routes.completeness import RouteCompletenessReport, build_completeness_report
from core.routes.models import RouteCandidate, compute_endpoint_key, normalize_route_path

__all__ = [
    "RouteCandidate",
    "RouteCompletenessReport",
    "RouteManifest",
    "build_completeness_report",
    "compute_endpoint_key",
    "discover_repo_routes",
    "detect_frameworks",
    "normalize_route_path",
    "reconcile_route_sets",
]
