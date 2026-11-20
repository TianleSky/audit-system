"""JaxRsAstRouteProvider(方案 §6.5)。

必须识别的注册形式: @Path、@GET/@POST/@PUT/@DELETE/@PATCH/@HEAD/@OPTIONS、
Application/@ApplicationPath base path。
完整性依据: 类/接口/方法 path 和 HTTP method 全部组合。
"""
from __future__ import annotations

import logging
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

_HTTP_ANNOTATIONS = {
    "GET": "GET", "POST": "POST", "PUT": "PUT", "DELETE": "DELETE",
    "PATCH": "PATCH", "HEAD": "HEAD", "OPTIONS": "OPTIONS",
}


class JaxRsAstRouteProvider(RouteProviderBase):
    name = "jaxrs_ast"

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

        # Application base path: 所有组合都带上前缀; 无 Application 时不加前缀
        app_paths: list[str] = []
        for cls in classes:
            if self._extends_application(cls):
                ann = cls.annotation("ApplicationPath")
                if ann is not None:
                    vals = annotation_string_values(ann, self._read(cls.file_path))
                    app_paths.extend(vals)

        raw_count = 0
        unconsumed: list[dict] = []
        candidates: list[RouteCandidate] = []

        for cls in classes:
            class_path_ann = cls.annotation("Path")
            class_paths = [""]
            if class_path_ann is not None:
                raw_count += 1
                class_paths = annotation_string_values(class_path_ann, self._read(cls.file_path)) or [""]

            for m in cls.methods:
                http_methods = [
                    _HTTP_ANNOTATIONS[a.name] for a in m.annotations if a.name in _HTTP_ANNOTATIONS
                ]
                method_path_ann = m.annotation("Path")
                if not http_methods and method_path_ann is None:
                    continue
                if method_path_ann is not None:
                    raw_count += 1
                elif http_methods:
                    raw_count += 1
                method_paths = [""]
                if method_path_ann is not None:
                    method_paths = annotation_string_values(
                        method_path_ann, self._read(cls.file_path)
                    ) or [""]
                if not http_methods:
                    # JAX-RS: 未标注 HTTP 方法注解的资源方法默认 GET
                    http_methods = ["GET"]
                bases = app_paths or [""]
                for base in bases:
                    for cp in class_paths:
                        for mp in method_paths:
                            full = self._join(base, self._join(cp, mp))
                            for hm in http_methods:
                                candidates.append(RouteCandidate.build(
                                    http_method=hm,
                                    path=full,
                                    controller_fqn=cls.fqn,
                                    function_name=m.name,
                                    signature=m.signature,
                                    file_path=cls.file_path,
                                    start_line=m.start_line,
                                    end_line=m.end_line,
                                    annotation_line=(method_path_ann or (m.annotations[0] if m.annotations else None) or class_path_ann).line if (method_path_ann or m.annotations or class_path_ann) else 0,
                                    annotation_text=(method_path_ann.text if method_path_ann else ""),
                                    source_sha256=cls.source_sha256,
                                    provider=self.name,
                                    extra={"application_path": base} if base else {},
                                ))
                if method_path_ann is not None and not candidates:
                    unconsumed.append({
                        "file": cls.file_path, "line": method_path_ann.line,
                        "annotation": "Path", "reason": "no_route_emitted",
                    })

        result = (candidates, raw_count, unconsumed)
        self._cache[key] = result
        return result

    @staticmethod
    def _extends_application(cls: ClassInfo) -> bool:
        return any(i in ("Application",) or i.endswith(".Application") for i in cls.interfaces)

    @staticmethod
    def _join(a: str, b: str) -> str:
        a = (a or "").strip()
        b = (b or "").strip()
        if a and b:
            return a.rstrip("/") + "/" + b.lstrip("/")
        return a or b

    @staticmethod
    def _read(file_path: str) -> str:
        try:
            return Path(file_path).read_text(encoding="utf-8", errors="replace")
        except Exception:
            return ""
