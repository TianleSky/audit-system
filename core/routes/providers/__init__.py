"""路由 Provider 集合(方案 §6.1)。"""
from core.routes.providers.base import RouteProviderBase
from core.routes.providers.spring_ast import SpringAstRouteProvider
from core.routes.providers.servlet_ast import ServletAstRouteProvider
from core.routes.providers.jaxrs_ast import JaxRsAstRouteProvider
from core.routes.providers.cxf_soap_ast import CxfSoapAstRouteProvider
from core.routes.providers.gitnexus import GitnexusRouteProvider
from core.routes.providers.legacy_regex import LegacyRegexRouteProvider

__all__ = [
    "RouteProviderBase",
    "SpringAstRouteProvider",
    "ServletAstRouteProvider",
    "JaxRsAstRouteProvider",
    "CxfSoapAstRouteProvider",
    "GitnexusRouteProvider",
    "LegacyRegexRouteProvider",
]
