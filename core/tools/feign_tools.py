"""Feign 跨服务兜底工具 — agent 侧补救通道(跨服务边界验证深度改造 §3.7)。

当调度层预注入的 depth=-1 下游材料缺失、且调用链终止于 Feign 时,
agent 可主动调用这三个只读工具补救(非主路径):
  list_feign_clients        - 列出主仓库全部 @FeignClient 下游服务
  resolve_feign_downstream  - 四态定位下游(源码/契约链接/jar)并读取实现源码
  feign_contract_fields     - javap/源码提取契约接口方法签名与 DTO 字段

全部只读,输出有界(≤ 8000 字符由 ToolResult.to_string 统一截断)。
"""

from __future__ import annotations

import asyncio
import json

from core.config import get_config
from core.tools.base import AgentTool, ToolResult

_IMPL_SNIPPET_MAX = 6000


class ListFeignClientsTool(AgentTool):
    """列出主仓库全部 @FeignClient 声明及其下游服务名。"""

    def __init__(self, repo_path: str) -> None:
        self.base = repo_path

    @property
    def name(self) -> str:
        return "list_feign_clients"

    @property
    def description(self) -> str:
        return (
            "列出当前仓库全部 @FeignClient 声明(下游服务名/客户端接口/所在文件)。"
            '无参数。用于调用链终止于 Feign 转发时确认下游服务名, '
            '再配合 resolve_feign_downstream 取证下游归属校验。'
        )

    @property
    def parameters_schema(self) -> dict:
        return {"type": "object", "properties": {}, "required": []}

    async def _execute(self, **kwargs) -> ToolResult:
        from core.feign_resolver import scan_feign_clients

        clients = await asyncio.to_thread(scan_feign_clients, self.base)
        if not clients:
            return ToolResult(success=True, data="未发现 @FeignClient 声明。")
        return ToolResult(success=True, data=clients)


class ResolveFeignDownstreamTool(AgentTool):
    """四态定位 Feign 下游并读取实现源码(轨道B/C 的 agent 侧兜底)。"""

    def __init__(self, repo_path: str) -> None:
        self.base = repo_path

    @property
    def name(self) -> str:
        return "resolve_feign_downstream"

    @property
    def description(self) -> str:
        return (
            "定位 @FeignClient 下游服务并取证其实现源码。"
            '参数: {"service_name": "mall-promotion"(必填), '
            '"interface": "CrowdFundingApi"(可选,缺省按服务名找实现), '
            '"method": "productSettle"(可选)}。'
            "返回 mode(gitnexus_linked/source_available/decompiled/unknown)、"
            "下游实现源码片段与候选 Mapper XML 路径。"
            "下游实现中若存在 accountId/userId 等值过滤,说明归属校验在下游,IDOR 不成立。"
        )

    @property
    def parameters_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "service_name": {"type": "string", "description": "Feign 下游服务名"},
                "interface": {"type": "string", "description": "Feign 接口名(可选)"},
                "method": {"type": "string", "description": "方法名(可选)"},
            },
            "required": ["service_name"],
        }

    async def _execute(self, **kwargs) -> ToolResult:
        from core.feign_resolver import (
            guess_mapper_xmls,
            locate_feign_impl,
            resolve_availability,
        )

        service_name = str(kwargs.get("service_name") or "").strip()
        if not service_name:
            return ToolResult(success=False, error="service_name 必填")
        iface = str(kwargs.get("interface") or "").strip()
        method = str(kwargs.get("method") or "").strip()

        cfg = get_config()
        avail = await asyncio.to_thread(
            resolve_availability,
            self.base, service_name, None, cfg.cross_service_source_roots,
        )
        mode = avail.get("mode", "unknown")
        out: dict = {"mode": mode, "service_name": service_name}

        if mode == "source_available" and avail.get("downstream_repo"):
            repo = avail["downstream_repo"]
            target = iface or service_name
            impl = await asyncio.to_thread(
                locate_feign_impl, repo,
                f"{target}.{method}" if method else target,
            )
            if impl:
                content = impl.get("content") or ""
                if len(content) > _IMPL_SNIPPET_MAX:
                    content = content[:_IMPL_SNIPPET_MAX] + "\n// ... truncated ..."
                out["impl"] = {
                    "file_path": impl.get("file_path"),
                    "start_line": impl.get("start_line"),
                    "end_line": impl.get("end_line"),
                    "impl_class": impl.get("impl_class"),
                    "content": content,
                }
                out["mapper_xmls"] = await asyncio.to_thread(
                    guess_mapper_xmls, repo,
                    impl.get("impl_class") or target,
                )
            else:
                out["note"] = "下游仓库存在但未定位到实现类,可用 search_code 在下游目录补查"
        elif mode == "decompiled" and avail.get("jar"):
            from core.cross_service import _track_c_contract_source

            client_type = iface or (service_name.replace("-", " ").title().replace(" ", "") + "Api")
            source = await _track_c_contract_source(avail["jar"], client_type)
            if source:
                if len(source) > _IMPL_SNIPPET_MAX:
                    source = source[:_IMPL_SNIPPET_MAX] + "\n// ... truncated ..."
                out["contract_source"] = source
            else:
                out["jar"] = avail["jar"]
                out["note"] = "反编译未命中目标接口,可用 feign_contract_fields 换类名重试"
        else:
            out["note"] = (
                "下游不可取证(无本地源码且无 apimodel jar)。"
                "授权类结论只能定'待验证'且 severity ≤ medium,禁止凭'本地无校验'定 high。"
            )
        return ToolResult(success=True, data=out)


class FeignContractFieldsTool(AgentTool):
    """javap 提取 apimodel jar 中契约接口/DTO 的方法签名与字段。"""

    def __init__(self, repo_path: str) -> None:
        self.base = repo_path

    @property
    def name(self) -> str:
        return "feign_contract_fields"

    @property
    def description(self) -> str:
        return (
            "提取 Feign 契约接口/DTO 的方法签名与字段(javap,不反编译整包)。"
            '参数: {"service_name": "mall-promotion"(必填), '
            '"fqn": "com.mall.promotion.api.CouponApi"(必填,全限定类名)}。'
            "用于验证契约是否携带服务端身份字段(userId/accountId 等)。"
        )

    @property
    def parameters_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "service_name": {"type": "string", "description": "Feign 下游服务名"},
                "fqn": {"type": "string", "description": "全限定类名"},
            },
            "required": ["service_name", "fqn"],
        }

    async def _execute(self, **kwargs) -> ToolResult:
        from core.feign_resolver import contract_fields_from_jar, resolve_availability

        service_name = str(kwargs.get("service_name") or "").strip()
        fqn = str(kwargs.get("fqn") or "").strip()
        if not service_name or not fqn:
            return ToolResult(success=False, error="service_name 与 fqn 必填")

        cfg = get_config()
        avail = await asyncio.to_thread(
            resolve_availability,
            self.base, service_name, None, cfg.cross_service_source_roots,
        )
        jar = avail.get("jar") or ""
        if not jar:
            return ToolResult(
                success=False,
                error=json.dumps({
                    "mode": avail.get("mode", "unknown"),
                    "note": "未定位到 apimodel jar,无法 javap",
                }, ensure_ascii=False),
            )
        sig = await asyncio.to_thread(contract_fields_from_jar, jar, fqn)
        if not sig:
            return ToolResult(success=False, error=f"javap 未命中 {fqn}(检查全限定名)")
        return ToolResult(success=True, data=sig)
