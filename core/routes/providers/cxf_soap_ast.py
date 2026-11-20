"""CxfSoapAstRouteProvider(方案 §6.5)。

必须识别的注册形式: @WebService、@WebMethod、SEI/实现类、CXF endpoint 配置。
完整性依据: 每个未排除 SOAP operation 都生成稳定 operation key。

禁止只生成一个笼统的 /soap HTTP 路由而省略方法 —— 每个 operation 一条候选,
operation 名进入 signature 参与 endpoint_key 计算。
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

from core.routes.models import RouteCandidate
from core.routes.providers.base import (
    ClassInfo,
    RouteProviderBase,
    build_java_file_model,
    iter_java_files,
)

logger = logging.getLogger(__name__)

_SKIP_RETURN_TYPES = {"", "private", "static"}


class CxfSoapAstRouteProvider(RouteProviderBase):
    name = "cxf_soap_ast"

    def __init__(self):
        self._cache: dict[str, tuple[list[RouteCandidate], int, list[dict]]] = {}

    def scan(self, repo_root) -> list[RouteCandidate]:
        candidates, _, _ = self._scan_impl(Path(repo_root))
        return candidates

    def raw_registration_count(self, repo_root) -> int:
        _, raw, _ = self._scan_impl(Path(repo_root))
        return raw

    def unconsumed_annotations(self, repo_root) -> list[dict]:
        _, _, unconsumed = self._scan_impl(Path(repo_root))
        return unconsumed

    # ── 实现 ────────────────────────────────────────────────────────────────

    def _scan_impl(self, repo_root: Path):
        key = str(repo_root.resolve())
        if key in self._cache:
            return self._cache[key]

        classes: list[ClassInfo] = []
        for jf, source in iter_java_files(repo_root):
            model = build_java_file_model(jf, source)
            classes.extend(model.classes)

        # CXF endpoint 配置: serviceName/bean id/接口简单名 → address
        address_by_name = self._scan_cxf_configs(repo_root)

        by_name: dict[str, ClassInfo] = {}
        for cls in classes:
            by_name.setdefault(cls.name, cls)
            by_name.setdefault(cls.fqn, cls)

        raw_count = 0
        unconsumed: list[dict] = []
        candidates: list[RouteCandidate] = []

        for cls in classes:
            ws_ann = cls.annotation("WebService")
            if ws_ann is None:
                continue
            raw_count += 1

            # SEI: @WebService(endpointInterface=...) 或实现的接口
            sei = self._resolve_sei(cls, ws_ann, by_name)
            service_qname, port_name = self._service_identity(cls, ws_ann)

            address = (
                address_by_name.get(service_qname)
                or address_by_name.get(cls.name)
                or address_by_name.get(sei.name if sei else "")
                or "/soap"
            )

            emitted = 0
            for m in cls.methods:
                wm = m.annotation("WebMethod")
                if wm is not None and "exclude" in wm.text and re.search(r"exclude\s*=\s*true", wm.text):
                    continue  # @WebMethod(exclude = true) 显式排除
                if cls.kind == "interface":
                    # SEI 接口本身的方法也是 operation 声明
                    pass
                if not m.name or m.name == cls.name:
                    continue
                op_name = self._operation_name(m, wm)
                candidates.append(RouteCandidate.build(
                    http_method="POST",
                    path=address,
                    controller_fqn=cls.fqn,
                    function_name=op_name,
                    signature=f"soap:{cls.name}.{m.name}({', '.join(t for t, _ in m.params)})".replace(" ", ""),
                    file_path=cls.file_path,
                    start_line=m.start_line,
                    end_line=m.end_line,
                    annotation_line=(wm or ws_ann).line,
                    annotation_text=(wm.text if wm else ws_ann.text),
                    source_sha256=cls.source_sha256,
                    provider=self.name,
                    extra={
                        "service_qname": service_qname,
                        "port_name": port_name,
                        "operation_name": op_name,
                        "sei_fqn": sei.fqn if sei else "",
                        "soap_address": address,
                    },
                ))
                emitted += 1
            if emitted == 0:
                unconsumed.append({
                    "file": cls.file_path, "line": ws_ann.line,
                    "annotation": "WebService", "reason": "no_operation_emitted",
                })

        result = (candidates, raw_count, unconsumed)
        self._cache[key] = result
        return result

    def _resolve_sei(self, cls: ClassInfo, ws_ann, by_name: dict[str, ClassInfo]) -> ClassInfo | None:
        m = re.search(r'endpointInterface\s*=\s*"([^"]+)"', ws_ann.text)
        if m:
            sei = by_name.get(m.group(1)) or by_name.get(m.group(1).split(".")[-1])
            if sei is not None:
                return sei
        for iface_name in cls.interfaces:
            iface = by_name.get(iface_name)
            if iface is not None and iface.has_annotation("WebService"):
                return iface
        return None

    @staticmethod
    def _service_identity(cls: ClassInfo, ws_ann) -> tuple[str, str]:
        ns = re.search(r'targetNamespace\s*=\s*"([^"]+)"', ws_ann.text)
        svc = re.search(r'serviceName\s*=\s*"([^"]+)"', ws_ann.text)
        port = re.search(r'portName\s*=\s*"([^"]+)"', ws_ann.text)
        qname = f"{{{ns.group(1)}}}{svc.group(1)}" if ns and svc else cls.name
        return qname, (port.group(1) if port else f"{cls.name}Port")

    @staticmethod
    def _operation_name(m, wm) -> str:
        if wm is not None:
            match = re.search(r'operationName\s*=\s*"([^"]+)"', wm.text)
            if match:
                return match.group(1)
        return m.name

    def _scan_cxf_configs(self, repo_root: Path) -> dict[str, str]:
        """扫描 CXF spring/xml 配置中的 endpoint address。"""
        out: dict[str, str] = {}
        addr_re = re.compile(r'address\s*=\s*"([^"]+)"')
        name_re = re.compile(r'(?:serviceName|id|implementor|serviceClass)\s*=\s*"([^"]+)"')
        skip_dirs = {".git", "target", "build", "node_modules"}
        for xf in list(repo_root.rglob("*.xml")):
            if any(part in skip_dirs for part in xf.parts):
                continue
            try:
                text = xf.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            if "jaxws" not in text and "soap:address" not in text and "cxf" not in text.lower():
                continue
            # 每个 endpoint 块: 粗略按 <...endpoint 或 soap:address 附近配对
            for block in re.split(r"<(?=jaxws:endpoint|soap:address|bean\b)", text):
                addr = addr_re.search(block)
                if not addr:
                    continue
                name = name_re.search(block)
                if name:
                    val = name.group(1)
                    out[val] = addr.group(1)
                    out[val.split(".")[-1]] = addr.group(1)
        return out
