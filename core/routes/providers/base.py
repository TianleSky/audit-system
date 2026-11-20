"""路由 Provider 基类与共享 Java AST 文件模型(方案 §6.1/§6.5)。

共享 Java 文件模型由 tree-sitter 解析得到,被 SpringAst / ServletAst / JaxRsAst /
CxfSoapAst 四个 Provider 复用,避免再次出现多套各自为政的解析正则。
"""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from core.routes.models import RouteCandidate, sha256_text

logger = logging.getLogger(__name__)


class RouteProviderBase(ABC):
    """所有路由 Provider 的统一契约。"""

    name: str = "base"

    @abstractmethod
    def scan(self, repo_root) -> list[RouteCandidate]:
        """扫描仓库并返回路由候选。失败必须抛异常,由调用方记录;禁止静默吞掉。"""

    # ── 完整性门禁输入(§6.4):原始注册注解数 / 已消费注册数 / 未消费位置 ──

    def raw_registration_count(self, repo_root) -> int:
        """该 Provider 能识别的原始注册注解/声明数量(默认与解析数一致)。"""
        return len(self.scan(repo_root))

    def unconsumed_annotations(self, repo_root) -> list[dict]:
        """检测到但未被任何 Provider 消费的注册注解位置。"""
        return []


# ─────────────────────────────────────────────────────────────────────────────
# 共享 Java AST 文件模型
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class AnnotationInfo:
    name: str                      # 简单名, 如 "GetMapping"
    text: str                      # 注解完整源码文本
    line: int                      # 1-based
    args: dict                     # element_value_pair 键值; 默认值存于 "" 键
    node: object = None            # tree-sitter 节点(内部使用)


@dataclass
class MethodInfo:
    name: str
    return_type: str
    params: list[tuple[str, str]]  # [(类型, 参数名)]
    annotations: list[AnnotationInfo] = field(default_factory=list)
    start_line: int = 0
    end_line: int = 0
    has_body: bool = True

    @property
    def signature(self) -> str:
        plist = ", ".join(f"{t} {n}" for t, n in self.params)
        return f"{self.return_type} {self.name}({plist})".strip()

    @property
    def param_count(self) -> int:
        return len(self.params)

    def annotation(self, *names: str) -> AnnotationInfo | None:
        wanted = set(names)
        for a in self.annotations:
            if a.name in wanted:
                return a
        return None


@dataclass
class ClassInfo:
    kind: str                                  # "class" | "interface"
    name: str
    package: str
    annotations: list[AnnotationInfo] = field(default_factory=list)
    methods: list[MethodInfo] = field(default_factory=list)
    interfaces: list[str] = field(default_factory=list)   # implements/extends 简单名
    file_path: str = ""
    source_sha256: str = ""
    line: int = 0

    @property
    def fqn(self) -> str:
        return f"{self.package}.{self.name}" if self.package else self.name

    def has_annotation(self, *names: str) -> bool:
        wanted = set(names)
        return any(a.name in wanted for a in self.annotations)

    def annotation(self, *names: str) -> AnnotationInfo | None:
        wanted = set(names)
        for a in self.annotations:
            if a.name in wanted:
                return a
        return None


@dataclass
class JavaFileModel:
    file_path: str
    source: str
    source_sha256: str
    source_bytes: bytes = b""
    package: str = ""
    classes: list[ClassInfo] = field(default_factory=list)


# ─────────────────────────────────────────────────────────────────────────────
# tree-sitter 解析(惰性初始化,语言全局缓存)
# ─────────────────────────────────────────────────────────────────────────────

_LANGUAGE = None


def _java_language():
    global _LANGUAGE
    if _LANGUAGE is None:
        import tree_sitter_java
        from tree_sitter import Language

        _LANGUAGE = Language(tree_sitter_java.language())
    return _LANGUAGE


def _parser():
    from tree_sitter import Parser

    p = Parser(_java_language())
    return p


def parse_java_source(source: str):
    return _parser().parse(source.encode("utf-8"))


def iter_java_files(repo_root) -> list[tuple[Path, str]]:
    """读取仓库内全部 .java 源码(跳过构建目录)。"""
    base = Path(repo_root)
    out: list[tuple[Path, str]] = []
    skip_dirs = {".git", "target", "build", "node_modules", ".gradle", "out"}
    for jf in base.rglob("*.java"):
        if any(part in skip_dirs for part in jf.parts):
            continue
        try:
            text = jf.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        out.append((jf, text))
    return out


def build_java_file_model(file_path, source: str) -> JavaFileModel:
    """tree-sitter 解析单个 Java 文件为结构化模型。"""
    source_bytes = source.encode("utf-8")
    model = JavaFileModel(
        file_path=str(file_path),
        source=source,
        source_sha256=sha256_text(source),
        source_bytes=source_bytes,
    )
    try:
        tree = _parser().parse(source_bytes)
    except Exception as exc:  # pragma: no cover - tree-sitter 不可用时向上传播
        raise RuntimeError(f"tree-sitter parse failed for {file_path}: {exc}") from exc

    for child in tree.root_node.children:
        if child.type == "package_declaration":
            model.package = _scoped_name_text(child, source_bytes)
        elif child.type in ("class_declaration", "interface_declaration"):
            model.classes.append(_parse_type_decl(child, source_bytes, model.package, str(file_path)))
    return model


def _as_bytes(source) -> bytes:
    """内部统一用 bytes 切片(tree-sitter 偏移为 UTF-8 字节偏移)。"""
    if isinstance(source, bytes):
        return source
    return source.encode("utf-8")


def _node_text(node, source) -> str:
    b = _as_bytes(source)
    return b[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _scoped_name_text(node, source) -> str:
    """package_declaration / scoped_identifier 的文本(去掉关键字)。"""
    for c in node.children:
        if c.type in ("scoped_identifier", "identifier"):
            return _node_text(c, source)
    return ""


def _parse_annotations(parent_node, source) -> list[AnnotationInfo]:
    out: list[AnnotationInfo] = []
    marker = None
    for c in parent_node.children:
        if c.type == "modifiers":
            marker = c
            break
    container = marker if marker is not None else parent_node
    for c in container.children:
        if c.type in ("marker_annotation", "annotation"):
            out.append(_parse_annotation(c, source))
    return out


def _parse_annotation(node, source) -> AnnotationInfo:
    name = ""
    args: dict = {}
    for c in node.children:
        if c.type in ("identifier", "scoped_identifier") and not name:
            name = _node_text(c, source).split(".")[-1]
        elif c.type == "annotation_argument_list":
            args = _parse_annotation_args(c, source)
    return AnnotationInfo(
        name=name,
        text=_node_text(node, source),
        line=node.start_point[0] + 1,
        args=args,
        node=node,
    )


def _parse_annotation_args(node, source) -> dict:
    """解析注解参数为 {键: 值节点}。无键的默认值存于 "" 键。

    值为 string_literal / array_initializer / field_access / identifier 等节点;
    提取文本由调用方完成(可区分常量引用与字面量)。
    """
    args: dict = {}
    for c in node.children:
        if c.type == "element_value_pair":
            key: str | None = None
            val = None
            for cc in c.children:
                if cc.type == "=":
                    continue
                if key is None:
                    key = _node_text(cc, source)
                else:
                    val = cc
            if key:
                args[key] = val
        elif c.type not in ("(", ")", ","):
            args.setdefault("", c)
    return args


def _parse_type_decl(node, source, package: str, file_path: str) -> ClassInfo:
    kind = "interface" if node.type == "interface_declaration" else "class"
    name = ""
    interfaces: list[str] = []
    body = None
    for c in node.children:
        if c.type == "identifier" and not name:
            name = _node_text(c, source)
        elif c.type in ("superclass", "super_interfaces", "extends_interfaces"):
            interfaces.extend(_type_list_names(c, source))
        elif c.type in ("class_body", "interface_body"):
            body = c
    cls = ClassInfo(
        kind=kind,
        name=name,
        package=package,
        annotations=_parse_annotations(node, source),
        interfaces=interfaces,
        file_path=file_path,
        source_sha256=sha256_text(source.decode("utf-8", errors="replace") if isinstance(source, bytes) else source),
        line=node.start_point[0] + 1,
    )
    if body is not None:
        for mc in body.children:
            if mc.type in ("method_declaration", "constructor_declaration"):
                cls.methods.append(_parse_method(mc, source))
    return cls


def _type_list_names(node, source) -> list[str]:
    names: list[str] = []
    for c in node.children:
        if c.type == "type_list":
            for tc in c.children:
                if tc.type in ("type_identifier", "generic_type"):
                    names.append(_simple_type_name(tc, source))
        elif c.type in ("type_identifier", "generic_type"):
            names.append(_simple_type_name(c, source))
    return names


def _simple_type_name(node, source) -> str:
    txt = _node_text(node, source)
    base = txt.split("<")[0]
    return base.split(".")[-1]


def _parse_method(node, source) -> MethodInfo:
    name = ""
    return_type = ""
    params: list[tuple[str, str]] = []
    has_body = False
    for c in node.children:
        if c.type == "identifier" and not name:
            name = _node_text(c, source)
        elif c.type == "formal_parameters":
            params = _parse_params(c, source)
        elif c.type in ("block", "constructor_body"):
            has_body = True
        elif c.type not in (
            "modifiers", ";", "(", ")", "{", "}", ",",
        ) and not return_type:
            # type_identifier / generic_type / void_type / array_type / integral_type ...
            return_type = _node_text(c, source)
    return MethodInfo(
        name=name,
        return_type=return_type,
        params=params,
        annotations=_parse_annotations(node, source),
        start_line=node.start_point[0] + 1,
        end_line=node.end_point[0] + 1,
        has_body=has_body,
    )


def _parse_params(node, source) -> list[tuple[str, str]]:
    params: list[tuple[str, str]] = []
    for c in node.children:
        if c.type in ("formal_parameter", "spread_parameter"):
            ptype = ""
            pname = ""
            for cc in c.children:
                if cc.type == "modifiers":
                    continue
                if cc.type == "variable_declarator":
                    for vc in cc.children:
                        if vc.type == "identifier":
                            pname = _node_text(vc, source)
                elif cc.type == "identifier":
                    pname = _node_text(cc, source)
                else:
                    ptype = _node_text(cc, source).replace("\n", " ").strip()
            if ptype or pname:
                params.append((ptype or "?", pname or ""))
    return params


# ─────────────────────────────────────────────────────────────────────────────
# 注解值提取辅助(供各 Provider 复用)
# ─────────────────────────────────────────────────────────────────────────────


def annotation_string_values(ann: AnnotationInfo, source, keys: tuple[str, ...] = ("", "value", "path")) -> list[str]:
    """提取注解中的字符串字面量路径值。

    - 常量引用(field_access / identifier)不可解析时返回空列表并记录为不可解析,
      调用方必须将其计入未消费/质量问题,不能静默丢弃。
    """
    values: list[str] = []
    picked_node = None
    for key in keys:
        if key in ann.args and ann.args[key] is not None:
            picked_node = ann.args[key]
            break
    if picked_node is None:
        return values
    _collect_string_literals(picked_node, source, values)
    return values


def annotation_has_unresolvable_value(ann: AnnotationInfo, keys: tuple[str, ...] = ("", "value", "path")) -> bool:
    """注解路径参数是常量引用而非字面量 → 静态不可解析,必须上报。"""
    for key in keys:
        node = ann.args.get(key)
        if node is not None and node.type in ("field_access", "identifier", "binary_expression"):
            return True
    return False


def _collect_string_literals(node, source, out: list[str]) -> None:
    if node.type == "string_literal":
        txt = _node_text(node, source)
        out.append(txt[1:-1] if len(txt) >= 2 else "")
        return
    for c in getattr(node, "children", []) or []:
        _collect_string_literals(c, source, out)


def annotation_http_methods(ann: AnnotationInfo, source) -> list[str]:
    """从 @RequestMapping(method = RequestMethod.GET / {GET, POST}) 提取 HTTP 方法。"""
    node = ann.args.get("method")
    if node is None:
        return []
    methods: list[str] = []
    _collect_request_methods(node, source, methods)
    return methods


def _collect_request_methods(node, source, out: list[str]) -> None:
    if node.type == "field_access":
        txt = _node_text(node, source)
        tail = txt.split(".")[-1].strip().upper()
        if tail in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"}:
            out.append(tail)
        return
    for c in getattr(node, "children", []) or []:
        _collect_request_methods(c, source, out)


def count_raw_annotations(repo_root, names: Iterable[str]) -> tuple[int, list[dict]]:
    """统计仓库内指定名称注解的全部出现位置(完整性门禁 raw 计数)。"""
    wanted = set(names)
    total = 0
    locations: list[dict] = []
    for jf, source in iter_java_files(repo_root):
        try:
            model = build_java_file_model(jf, source)
        except Exception:
            continue
        for cls in model.classes:
            for ann in cls.annotations:
                if ann.name in wanted:
                    total += 1
                    locations.append({"file": str(jf), "line": ann.line, "annotation": ann.name})
            for m in cls.methods:
                for ann in m.annotations:
                    if ann.name in wanted:
                        total += 1
                        locations.append({"file": str(jf), "line": ann.line, "annotation": ann.name})
    return total, locations
