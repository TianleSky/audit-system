"""SpringAstRouteProvider(方案 §6.2)。

基于 tree-sitter Java AST 识别 Spring 路由,必须至少支持:

- 裸 @GetMapping、@PostMapping、@PutMapping、@DeleteMapping、@PatchMapping
- @GetMapping()
- @GetMapping("/x")
- @GetMapping(value = "/x")、@GetMapping(path = "/x")
- @GetMapping({"/x", "/y"})
- @RequestMapping(method = RequestMethod.GET)
- 多 HTTP Method 数组
- 类级和方法级 path 组合
- 接口定义路由、实现类 handler
- @VersionMapping、@ApiVersion 等项目自定义组合(custom_mapping_registry)
- 注解与方法签名之间存在多行 Swagger 注解(AST 天然免疫)
- 泛型、数组、换行参数、默认接口方法(AST 天然免疫)
- 无 public/private/protected 修饰符的 package-private handler(AST 天然免疫)

解析结果统一为 RouteCandidate;endpoint_key 按 §6.2 公式计算。
"""
from __future__ import annotations

import logging
from pathlib import Path

from core.routes.models import RouteCandidate
from core.routes.providers.base import (
    AnnotationInfo,
    ClassInfo,
    JavaFileModel,
    MethodInfo,
    RouteProviderBase,
    annotation_has_unresolvable_value,
    annotation_http_methods,
    annotation_string_values,
    build_java_file_model,
    iter_java_files,
)

logger = logging.getLogger(__name__)

ALL_HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")


class SpringAstRouteProvider(RouteProviderBase):
    name = "spring_ast"

    SHORTHAND_MAPPINGS = {
        "GetMapping": ["GET"],
        "PostMapping": ["POST"],
        "PutMapping": ["PUT"],
        "DeleteMapping": ["DELETE"],
        "PatchMapping": ["PATCH"],
    }

    def __init__(self, custom_mapping_registry: dict[str, list[str] | None] | None = None):
        """custom_mapping_registry: 项目自定义组合注解 → HTTP 方法列表。

        例: {"VersionMapping": ["GET", "POST"], "ApiVersion": None}
        值为 None 表示方法同 @RequestMapping(由 method= 参数或全部方法决定)。
        """
        self._custom: dict[str, list[str] | None] = dict(custom_mapping_registry or {})
        self._cache: dict[str, tuple[list[RouteCandidate], int, list[dict]]] = {}
        self._unresolvable: list[dict] = []

    # ── RouteProviderBase 契约 ──────────────────────────────────────────────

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

    def _mapping_names(self) -> set[str]:
        return set(self.SHORTHAND_MAPPINGS) | {"RequestMapping"} | set(self._custom)

    def _is_mapping(self, ann: AnnotationInfo) -> bool:
        return ann.name in self._mapping_names()

    def _first_mapping(self, anns: list[AnnotationInfo]) -> AnnotationInfo | None:
        for a in anns:
            if self._is_mapping(a):
                return a
        return None

    def _scan_impl(self, repo_root: Path):
        key = str(repo_root.resolve())
        if key in self._cache:
            return self._cache[key]

        models: list[JavaFileModel] = []
        for jf, source in iter_java_files(repo_root):
            models.append(build_java_file_model(jf, source))

        wanted = self._mapping_names()
        raw_positions: list[tuple[str, int, str]] = []
        interface_index: dict[str, ClassInfo] = {}
        controllers: list[ClassInfo] = []

        for model in models:
            for cls in model.classes:
                if cls.kind == "interface":
                    interface_index.setdefault(cls.name, cls)
                if cls.has_annotation("RestController", "Controller"):
                    controllers.append(cls)
                for ann in cls.annotations:
                    if ann.name in wanted:
                        raw_positions.append((cls.file_path, ann.line, ann.name))
                for m in cls.methods:
                    for ann in m.annotations:
                        if ann.name in wanted:
                            raw_positions.append((cls.file_path, ann.line, ann.name))

        consumed: set[tuple[str, int]] = set()
        self._unresolvable = []
        candidates: list[RouteCandidate] = []

        for ctrl in controllers:
            self._scan_controller(ctrl, interface_index, consumed, candidates)

        unconsumed = [
            {"file": f, "line": ln, "annotation": nm, "reason": "not_consumed"}
            for (f, ln, nm) in raw_positions
            if (f, ln) not in consumed
        ]
        unconsumed.extend(self._unresolvable)

        # 去重(同一 handler+method+path 多次注册时保留全部注册源由 coordinator 标记,
        # 此处仅按 endpoint_key 去重完全相同的候选)
        seen: set[str] = set()
        unique: list[RouteCandidate] = []
        for c in candidates:
            if c.endpoint_key in seen:
                continue
            seen.add(c.endpoint_key)
            unique.append(c)

        result = (unique, len(raw_positions), unconsumed)
        self._cache[key] = result
        return result

    def _scan_controller(
        self,
        ctrl: ClassInfo,
        interface_index: dict[str, ClassInfo],
        consumed: set[tuple[str, int]],
        candidates: list[RouteCandidate],
    ) -> None:
        # ── 类级 base path(类级数组同样按笛卡尔积消费)──
        base_ann = self._first_mapping(ctrl.annotations)
        base_paths = [""]
        if base_ann is not None:
            base_paths = self._paths_of(base_ann, ctrl) or [""]
            consumed.add((ctrl.file_path, base_ann.line))

        # ── 直接写在 Controller 上的方法路由 ──
        direct_functions: set[str] = set()
        for method in ctrl.methods:
            ann = self._first_mapping(method.annotations)
            if ann is None:
                continue
            consumed.add((ctrl.file_path, ann.line))
            direct_functions.add(method.name)
            self._emit(ctrl, method, ann, base_paths, ctrl, method, candidates)

        # ── 接口定义路由、实现类 handler ──
        for iface_name in ctrl.interfaces:
            iface = interface_index.get(iface_name)
            if iface is None:
                continue
            iface_base_ann = self._first_mapping(iface.annotations)
            iface_base_paths = [""]
            if iface_base_ann is not None:
                iface_base_paths = self._paths_of(iface_base_ann, iface) or [""]
                consumed.add((iface.file_path, iface_base_ann.line))

            for im in iface.methods:
                ann = self._first_mapping(im.annotations)
                if ann is None:
                    continue
                impl = self._find_impl_method(ctrl, im)
                if impl is None:
                    # 接口声明了路由但找不到实现 handler → 不消费,门禁必须暴露
                    continue
                if impl.name in direct_functions:
                    # 实现方法自己已有路由:以直接路由为准;接口注解视为被遮蔽(已消费)
                    consumed.add((iface.file_path, ann.line))
                    continue
                consumed.add((iface.file_path, ann.line))
                # handler 为实现类方法; 注解文本/行号保留接口处证据
                self._emit(iface, im, ann, iface_base_paths, ctrl, impl, candidates)

    def _find_impl_method(self, ctrl: ClassInfo, iface_method: MethodInfo) -> MethodInfo | None:
        for m in ctrl.methods:
            if m.name == iface_method.name and m.param_count == iface_method.param_count:
                return m
        # 参数数量无法匹配时退回按名字匹配(泛型擦除场景),避免漏报
        for m in ctrl.methods:
            if m.name == iface_method.name:
                return m
        return None

    def _paths_of(self, ann: AnnotationInfo, owner: ClassInfo) -> list[str]:
        source = self._source_of(owner)
        if annotation_has_unresolvable_value(ann):
            self._unresolvable.append({
                "file": owner.file_path,
                "line": ann.line,
                "annotation": ann.name,
                "reason": "unresolvable_constant_reference",
            })
        return annotation_string_values(ann, source)

    def _source_of(self, cls: ClassInfo) -> str:
        # ClassInfo 所在文件的源码(模型内已持有 hash; 源码从缓存模型重建成本高,
        # 这里直接按需重读文件 —— 文件已被 iter_java_files 读过,OS 页缓存命中)
        try:
            return Path(cls.file_path).read_text(encoding="utf-8", errors="replace")
        except Exception:
            return ""

    def _methods_of(self, ann: AnnotationInfo, owner: ClassInfo) -> list[str]:
        if ann.name in self.SHORTHAND_MAPPINGS:
            return list(self.SHORTHAND_MAPPINGS[ann.name])
        if ann.name in self._custom and self._custom[ann.name]:
            return list(self._custom[ann.name])  # type: ignore[arg-type]
        # @RequestMapping / 自定义组合: 由 method= 决定, 缺省为全部方法
        methods = annotation_http_methods(ann, self._source_of(owner))
        return methods or list(ALL_HTTP_METHODS)

    def _emit(
        self,
        ann_owner: ClassInfo,
        ann_method: MethodInfo,
        ann: AnnotationInfo,
        base_paths: list[str],
        handler_cls: ClassInfo,
        handler_method: MethodInfo,
        candidates: list[RouteCandidate],
    ) -> None:
        http_methods = self._methods_of(ann, ann_owner)
        sub_paths = self._paths_of(ann, ann_owner) or [""]
        for mth in http_methods:
            for bp in base_paths:
                for sp in sub_paths:
                    full = self._join_paths(bp, sp)
                    candidates.append(RouteCandidate.build(
                        http_method=mth,
                        path=full,
                        controller_fqn=handler_cls.fqn,
                        function_name=handler_method.name,
                        signature=handler_method.signature,
                        file_path=handler_cls.file_path,
                        start_line=handler_method.start_line,
                        end_line=handler_method.end_line,
                        annotation_line=ann.line,
                        annotation_text=ann.text,
                        source_sha256=handler_cls.source_sha256,
                        provider=self.name,
                        extra={
                            "annotation_file": ann_owner.file_path,
                            "annotation_owner": ann_owner.name,
                            "annotation_end_line": ann_method.end_line,
                            "route_source": "interface" if ann_owner is not handler_cls else "direct",
                        },
                    ))

    @staticmethod
    def _join_paths(base: str, sub: str) -> str:
        base = (base or "").strip()
        sub = (sub or "").strip()
        if base and sub:
            return base.rstrip("/") + "/" + sub.lstrip("/")
        return base or sub
