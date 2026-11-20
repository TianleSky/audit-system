"""ServletAstRouteProvider(方案 §6.5)。

必须识别的注册形式: @WebServlet、web.xml、HttpServlet#doGet/doPost/...。
完整性依据: servlet mapping 与覆写方法的笛卡尔积均被消费。
"""
from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from pathlib import Path

from core.routes.models import RouteCandidate
from core.routes.providers.base import (
    ClassInfo,
    RouteProviderBase,
    annotation_string_values,
    build_java_file_model,
    iter_java_files,
)

logger = logging.getLogger(__name__)

_DO_METHODS = {
    "doGet": "GET", "doPost": "POST", "doPut": "PUT", "doDelete": "DELETE",
    "doHead": "HEAD", "doOptions": "OPTIONS", "doTrace": "TRACE",
}
_ALL_METHODS = tuple(_DO_METHODS.values())


class ServletAstRouteProvider(RouteProviderBase):
    name = "servlet_ast"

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

        # 类名 → ClassInfo(按简单名与全限定名索引)
        by_name: dict[str, ClassInfo] = {}
        for cls in classes:
            by_name.setdefault(cls.name, cls)
            by_name.setdefault(cls.fqn, cls)

        raw_count = 0
        unconsumed: list[dict] = []
        candidates: list[RouteCandidate] = []

        # ── @WebServlet 注解 ──
        for cls in classes:
            ann = cls.annotation("WebServlet")
            if ann is None:
                continue
            raw_count += 1
            source = self._read(cls.file_path)
            patterns = annotation_string_values(ann, source, keys=("", "value", "urlPatterns"))
            self._consume_servlet(cls, patterns, ann.text, ann.line, candidates)
            if not patterns:
                unconsumed.append({
                    "file": cls.file_path, "line": ann.line, "annotation": "WebServlet",
                    "reason": "no_url_pattern_resolved",
                })
            elif not self._servlet_methods(cls):
                unconsumed.append({
                    "file": cls.file_path, "line": ann.line, "annotation": "WebServlet",
                    "reason": "no_do_method_override",
                })

        # ── web.xml servlet-mapping ──
        for web_xml in list(repo_root.rglob("web.xml")):
            if any(part in {".git", "target", "build", "node_modules"} for part in web_xml.parts):
                continue
            mappings = self._parse_web_xml(web_xml)
            for m in mappings:
                raw_count += 1
                cls = by_name.get(m["servlet_class"].split(".")[-1]) or by_name.get(m["servlet_class"])
                if cls is None:
                    unconsumed.append({
                        "file": str(web_xml), "line": 0, "annotation": "servlet-mapping",
                        "reason": f"servlet_class_not_found:{m['servlet_class']}",
                    })
                    continue
                self._consume_servlet(cls, m["url_patterns"], f"web.xml:{m['servlet_name']}", 0, candidates)
                if not self._servlet_methods(cls):
                    unconsumed.append({
                        "file": str(web_xml), "line": 0, "annotation": "servlet-mapping",
                        "reason": f"no_do_method_override:{m['servlet_class']}",
                    })

        result = (candidates, raw_count, unconsumed)
        self._cache[key] = result
        return result

    def _servlet_methods(self, cls: ClassInfo) -> list[str]:
        methods: list[str] = []
        for m in cls.methods:
            if m.name in _DO_METHODS:
                methods.append(_DO_METHODS[m.name])
        if not methods and any(m.name == "service" for m in cls.methods):
            methods = list(_ALL_METHODS)
        return methods

    def _consume_servlet(
        self, cls: ClassInfo, patterns: list[str], ann_text: str, ann_line: int,
        candidates: list[RouteCandidate],
    ) -> None:
        methods = self._servlet_methods(cls)
        for pattern in patterns:
            for http_method in methods:
                fn = next((m for m in cls.methods if _DO_METHODS.get(m.name) == http_method), None) \
                    or next((m for m in cls.methods if m.name == "service"), None)
                if fn is None:
                    continue
                candidates.append(RouteCandidate.build(
                    http_method=http_method,
                    path=pattern,
                    controller_fqn=cls.fqn,
                    function_name=fn.name,
                    signature=fn.signature,
                    file_path=cls.file_path,
                    start_line=fn.start_line,
                    end_line=fn.end_line,
                    annotation_line=ann_line,
                    annotation_text=ann_text,
                    source_sha256=cls.source_sha256,
                    provider=self.name,
                ))

    def _parse_web_xml(self, web_xml: Path) -> list[dict]:
        """解析 web.xml 的 servlet-class 与 url-pattern 映射。"""
        try:
            root = ET.parse(web_xml).getroot()
        except Exception as exc:
            logger.warning("web.xml parse failed %s: %s", web_xml, exc)
            return []
        ns = ""
        if root.tag.startswith("{"):
            ns = root.tag.split("}")[0] + "}"
        servlets: dict[str, str] = {}
        for s in root.findall(f"{ns}servlet"):
            name_el = s.find(f"{ns}servlet-name")
            cls_el = s.find(f"{ns}servlet-class")
            if name_el is not None and cls_el is not None and cls_el.text:
                servlets[(name_el.text or "").strip()] = cls_el.text.strip()
        out: list[dict] = []
        for m in root.findall(f"{ns}servlet-mapping"):
            name_el = m.find(f"{ns}servlet-name")
            if name_el is None:
                continue
            name = (name_el.text or "").strip()
            patterns = [
                (u.text or "").strip()
                for u in m.findall(f"{ns}url-pattern")
                if u.text and u.text.strip()
            ]
            if name in servlets and patterns:
                out.append({
                    "servlet_name": name,
                    "servlet_class": servlets[name],
                    "url_patterns": patterns,
                })
        return out

    @staticmethod
    def _read(file_path: str) -> str:
        try:
            return Path(file_path).read_text(encoding="utf-8", errors="replace")
        except Exception:
            return ""
