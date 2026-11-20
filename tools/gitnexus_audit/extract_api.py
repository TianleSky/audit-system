"""Extract Spring MVC APIs from GitNexus graph + source slices."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from core.annotation_extractor import collect_annotations_from_sources

from .gitnexus_client import run_cypher
from .description import extract_java_description, summarize_api
from .templates import GET_CONTROLLER_METHODS, GET_INHERITED_CONTROLLER_METHODS, GET_METHOD_CALLS

# §6.1: Mapping 文本解析(HTTP 方法/子路径/类级前缀)统一由共享 AST 路由库
# SpringAstRouteProvider 完成,本模块不再维护 Mapping 正则;
# API_VERSION 仅用于版本号元数据展示(export_endpoint),不参与路由解析。
API_VERSION = re.compile(r"@ApiVersion\s*\(\s*[\"']([^\"']+)[\"']\s*\)")
AUTH_ANNOTATION = re.compile(
    r"@(?:PreAuthorize|Secured|Requires(?:Authentication|Permissions|Roles)|"
    r"IamPermissions|TicketAuth|PermitAll|DenyAll|RolesAllowed)\b"
)
PARAM_LINE = re.compile(
    r"(?:@PathVariable|@RequestParam|@RequestBody|@RequestHeader)\s*(?:\([^)]*\))?\s+"
    r"(?:[\w.<>,\s\[\]?]+?\s+)?(?P<name>\w+)\s*(?:,|\))",
    re.MULTILINE,
)
SIMPLE_PARAM = re.compile(
    r"(?:@PathVariable|@RequestParam|@RequestBody)\s*(?:\([^)]*\))?\s+"
    r"(?P<type>[\w.<>,\[\]?]+)\s+(?P<name>\w+)",
)
PARAM_BLOCK = re.compile(
    r"(?P<annotations>(?:@\w+(?:\([^)]*\))?\s*)*)"
    r"(?:final\s+)?"
    r"(?P<binding>@PathVariable|@RequestParam|@RequestBody|@RequestHeader|@ModelAttribute)"
    r"(?:\s*\([^)]*\))?\s+"
    r"(?P<type>[\w.<>,\[\]?]+)\s+"
    r"(?P<name>\w+)",
    re.MULTILINE,
)
BINDING_MAP = {
    "@PathVariable": "path",
    "@RequestParam": "query",
    "@RequestBody": "body",
    "@RequestHeader": "header",
    "@ModelAttribute": "form",
}
VALIDATION_NAMES = (
    "NotBlank",
    "NotNull",
    "NotEmpty",
    "Size",
    "Pattern",
    "Min",
    "Max",
    "Email",
    "Valid",
    "Length",
    "Range",
    "DecimalMin",
    "DecimalMax",
    "Positive",
    "Negative",
)


def _cypher_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _read_lines(repo_path: Path, rel_path: str, start: int, end: int) -> str:
    file_path = repo_path / rel_path
    if not file_path.exists():
        return ""
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    start_idx = max(start - 1, 0)
    end_idx = min(end, len(lines))
    return "\n".join(lines[start_idx:end_idx])


def _read_class_header(repo_path: Path, rel_path: str, method_start: int) -> str:
    file_path = repo_path / rel_path
    if not file_path.exists():
        return ""
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    header_end = max(method_start - 1, 0)
    return "\n".join(lines[:header_end])


def _ast_route_index(repo_path: Path):
    """共享 AST 路由库候选索引(§6.1: Mapping 解析的唯一来源)。

    返回 (handler_index, inherited_index):
    - handler_index: (handler相对文件, 控制器简单名, 方法名) -> 候选列表
    - inherited_index: (注解所在相对文件, 注解行号, 方法名) -> 候选列表
    """
    from core.routes.providers.spring_ast import SpringAstRouteProvider

    handler_index: dict[tuple[str, str, str], list] = {}
    inherited_index: dict[tuple[str, int, str], list] = {}
    for c in SpringAstRouteProvider().scan(repo_path):
        handler_key = (
            _normalize_source_path(repo_path, c.file_path),
            c.controller_fqn.split(".")[-1],
            c.function_name,
        )
        handler_index.setdefault(handler_key, []).append(c)
        ann_file = _normalize_source_path(
            repo_path, c.extra.get("annotation_file") or c.file_path
        )
        inherited_key = (ann_file, int(c.annotation_line), c.function_name)
        inherited_index.setdefault(inherited_key, []).append(c)
    return handler_index, inherited_index


def _path_segments(path: str) -> list[str]:
    return [p for p in str(path).strip("/").split("/") if p]


def _path_matches(route_filter: str, full_path: str) -> bool:
    """
    Segment-exact path match (suffix). Avoids bind-account matching bind-accounts.
    """
    if not route_filter or not full_path:
        return False
    rf = _path_segments(route_filter)
    fp = _path_segments(full_path)
    if len(rf) > len(fp):
        return False
    return fp[-len(rf) :] == rf


def _normalize_source_path(repo_path: Path, value: str) -> str:
    raw = str(value or "").strip().replace("\\", "/")
    if not raw:
        return ""
    candidate = Path(raw)
    if candidate.is_absolute():
        try:
            return candidate.resolve(strict=False).relative_to(
                repo_path.resolve(strict=False)
            ).as_posix()
        except ValueError:
            return candidate.resolve(strict=False).as_posix()
    return candidate.as_posix().lstrip("./")


def _same_source_file(repo_path: Path, left: str, right: str) -> bool:
    return bool(left and right) and (
        _normalize_source_path(repo_path, left)
        == _normalize_source_path(repo_path, right)
    )


def _extract_validations(annotations: str) -> list[str]:
    """Extract javax/jakarta validation annotations from annotation block."""
    validations: list[str] = []
    for ann in VALIDATION_NAMES:
        for match in re.finditer(rf"@{ann}(?:\(([^)]*)\))?", annotations):
            args = (match.group(1) or "").strip()
            validations.append(f"{ann}({args})" if args else ann)
    return validations


_SCALAR_TYPES = {
    "String", "int", "Integer", "long", "Long", "short", "Short",
    "byte", "Byte", "boolean", "Boolean", "float", "Float", "double", "Double",
    "char", "Character", "BigDecimal", "BigInteger",
}


def _is_dto_type(type_name: str) -> bool:
    """Heuristic: PascalCase non-scalar types are data objects."""
    base = type_name.split("<")[0].strip()
    if base in _SCALAR_TYPES:
        return False
    lower = base.lower()
    if lower.endswith(("form", "dto", "vo", "request", "query", "apply", "model", "params", "param")):
        return True
    return bool(re.match(r"^[A-Z]\w+$", base))


def _parse_parameters(source: str) -> list[dict[str, Any]]:
    """Parse controller parameters with binding + validation annotations."""
    params: list[dict[str, Any]] = []
    seen: set[str] = set()

    for match in PARAM_BLOCK.finditer(source):
        name = match.group("name")
        if name in seen or name in {"log", "tokenContext", "request", "response", "model", "bindingResult"}:
            continue
        seen.add(name)

        binding_ann = match.group("binding")
        binding = BINDING_MAP.get(binding_ann, "unknown")
        annotations = match.group("annotations") or ""
        ptype = match.group("type").strip()
        validations = _extract_validations(annotations)

        taint_source = "USER_INPUT" if binding in {"path", "query", "body", "header", "form"} else "SYSTEM"

        params.append(
            {
                "name": name,
                "type": ptype,
                "source": taint_source,
                "binding": binding,
                "binding_annotation": binding_ann.lstrip("@"),
                "validations": validations,
                "is_dto": _is_dto_type(ptype),
            }
        )

    # Fallback for patterns missed by PARAM_BLOCK
    for match in SIMPLE_PARAM.finditer(source):
        name = match.group("name")
        if name in seen or name in {"log", "tokenContext"}:
            continue
        seen.add(name)
        params.append(
            {
                "name": name,
                "type": match.group("type"),
                "source": "USER_INPUT",
                "binding": "unknown",
                "binding_annotation": "",
                "validations": [],
                "is_dto": _is_dto_type(match.group("type")),
            }
        )

    for match in PARAM_LINE.finditer(source):
        name = match.group("name")
        if name in seen or name in {"log", "tokenContext"}:
            continue
        seen.add(name)
        params.append(
            {
                "name": name,
                "type": "String",
                "source": "USER_INPUT",
                "binding": "unknown",
                "binding_annotation": "",
                "validations": [],
                "is_dto": False,
            }
        )

    return params


def _parse_auth(source: str, class_header: str) -> dict[str, Any]:
    combined = class_header + "\n" + source
    methods: list[str] = []
    for match in AUTH_ANNOTATION.finditer(combined):
        name = match.group(0).lstrip("@").split("(")[0]
        if name not in methods:
            methods.append(name)
    return {
        "has_auth_check": bool(methods),
        "auth_methods": methods,
    }


def _fetch_calls(controller: str, function: str, repo_path: Path) -> dict[str, list[str]]:
    query = GET_METHOD_CALLS % {
        "controller": _cypher_literal(controller),
        "function": _cypher_literal(function),
    }
    try:
        rows = run_cypher(query, repo_path=repo_path)
    except RuntimeError:
        return {"service_calls": [], "dao_calls": []}

    service_calls: list[str] = []
    dao_calls: list[str] = []
    for row in rows:
        name = row.get("name")
        if not name:
            continue
        kind = str(row.get("kind") or "")
        file_path = str(row.get("file_path") or "").lower()
        label = name
        if kind == "Method" and file_path:
            label = f"{Path(file_path).stem}.{name}" if file_path.endswith(".java") else name
        if any(token in file_path for token in ("dao", "mapper", "repository")) or any(
            token in name.lower() for token in ("dao", "mapper", "repository")
        ):
            dao_calls.append(label)
        elif kind == "Method" or "service" in file_path or name[0].islower():
            service_calls.append(label)
    return {
        "service_calls": sorted(set(service_calls)),
        "dao_calls": sorted(set(dao_calls)),
    }


def _fetch_controller_method_rows(
    repo_path: Path,
    *,
    function: str = "",
    controller: str = "",
    file_path: str = "",
    page_size: int = 120,
) -> list[dict[str, Any]]:
    """Paginate cypher results — gitnexus CLI truncates large JSON (~64KB)."""
    filters: list[str] = []
    if function.strip():
        filters.append(f"m.name = '{_cypher_literal(function.strip())}'")
    if controller.strip():
        filters.append(f"c.name = '{_cypher_literal(controller.strip())}'")
    normalized_file = _normalize_source_path(repo_path, file_path)
    if normalized_file:
        filters.append(f"m.filePath = '{_cypher_literal(normalized_file)}'")

    def _with_filters(template: str) -> str:
        base = template.strip()
        if not filters:
            return base
        marker = "\nRETURN"
        if marker not in base:
            raise RuntimeError("GET_CONTROLLER_METHODS missing RETURN marker")
        query_head, query_return = base.split(marker, 1)
        return (
            query_head
            + "\n    AND "
            + "\n    AND ".join(filters)
            + marker
            + query_return
        )

    def _fetch(template: str) -> list[dict[str, Any]]:
        base = _with_filters(template)
        if "ORDER BY" in base:
            head, order = base.rsplit("ORDER BY", 1)
            order_clause = f"ORDER BY{order}"
        else:
            head, order_clause = base, ""

        rows: list[dict[str, Any]] = []
        offset = 0
        while True:
            query = (
                f"{head} {order_clause} SKIP {offset} LIMIT {page_size}"
            ).strip()
            batch = run_cypher(query, repo_path=repo_path)
            if not batch:
                break
            rows.extend(batch)
            if len(batch) < page_size:
                break
            offset += page_size
        return rows

    direct = _fetch(GET_CONTROLLER_METHODS)
    inherited = _fetch(GET_INHERITED_CONTROLLER_METHODS)

    # 同一个 Controller 可能实现多个接口，按真实 Handler 身份去重。
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, int]] = set()
    for row in [*direct, *inherited]:
        key = (
            str(row.get("controller") or ""),
            str(row.get("function") or ""),
            str(row.get("file_path") or ""),
            int(row.get("start_line") or 0),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(row)
    return out


def extract_apis(
    repo_path: str | Path,
    include_data_flow: bool = True,
    *,
    function: str = "",
    route: str = "",
    method: str = "",
    controller: str = "",
    file_path: str = "",
    start_line: int | None = None,
) -> list[dict[str, Any]]:
    repo_path = Path(repo_path).resolve()
    function_filter = function.strip()
    route_filter = route.strip()
    method_filter = method.strip().upper()
    controller_filter = controller.strip()
    file_filter = file_path.strip()
    try:
        start_filter = int(start_line) if start_line not in (None, "") else None
    except (TypeError, ValueError):
        start_filter = None

    # 精确 endpoint 身份存在时，route 只作为提示，不再作为硬过滤。
    has_exact_identity = bool(file_filter or controller_filter or start_filter)

    rows = _fetch_controller_method_rows(
        repo_path,
        function=function_filter,
        controller=controller_filter,
        file_path=file_filter,
    )

    # §6.1: 图行的 HTTP 方法/路径一律从共享 AST 路由库候选交叉定位取得,
    # 不再对源码切片做 Mapping 正则解析。
    handler_index, inherited_index = _ast_route_index(repo_path)

    apis: list[dict[str, Any]] = []
    for row in rows:
        row_controller = str(row["controller"])
        function_name = str(row["function"])
        row_file = str(row["file_path"])
        row_start = int(row["start_line"]) + 1

        if function_filter and function_name != function_filter:
            continue
        if controller_filter and row_controller != controller_filter:
            continue
        if file_filter and not _same_source_file(repo_path, row_file, file_filter):
            continue
        if start_filter is not None and abs(row_start - start_filter) > 1:
            continue

        controller_name = row_controller
        file_path_val = row_file
        start_line_val = int(row["start_line"])
        end_line_val = int(row["end_line"])

        # 没有 mapping_* 字段时说明是直接路由，Mapping 与 Handler 是同一个方法。
        mapping_file_val = str(row.get("mapping_file_path") or file_path_val)
        mapping_start_val = int(row.get("mapping_start_line") or start_line_val)
        mapping_end_val = int(row.get("mapping_end_line") or end_line_val)

        # 读取真实实现类方法。
        handler_source = _read_lines(
            repo_path, file_path_val, start_line_val + 1, end_line_val + 1
        )
        controller_header = _read_class_header(
            repo_path, file_path_val, start_line_val + 1
        )

        # 读取路由接口方法。
        mapping_source = _read_lines(
            repo_path, mapping_file_val, mapping_start_val + 1, mapping_end_val + 1
        )
        mapping_header = _read_class_header(
            repo_path, mapping_file_val, mapping_start_val + 1
        )

        # HTTP 方法与完整路径来自共享 AST 路由库候选。
        # 数组多路径/多方法/类级×方法级笛卡尔积时,一个图行对应多个候选,
        # 每个注册都必须输出,不能静默取其一。
        row_file_norm = _normalize_source_path(repo_path, file_path_val)
        candidates = handler_index.get(
            (row_file_norm, row_controller, function_name), []
        )
        if not candidates and mapping_file_val != file_path_val:
            mapping_file_norm = _normalize_source_path(repo_path, mapping_file_val)
            candidates = inherited_index.get(
                (mapping_file_norm, mapping_start_val + 1, function_name), []
            )
        if not candidates:
            # AST 无法定位该图行(源码缺失/注解不可解析)→ 不猜,跳过;
            # 真实路由不会丢: 本地源码兜底扫描会把 AST 可见路由补回。
            continue

        # 参数优先从接口声明解析；接口未解析到时回退到实现方法。
        # (与候选无关的行级证据,在候选循环外一次性解析)
        parameters = _parse_parameters(mapping_source)
        if not parameters and mapping_file_val != file_path_val:
            parameters = _parse_parameters(handler_source)

        # 鉴权同时读取接口和实现类两侧。
        auth = _parse_auth(
            mapping_source + "\n" + handler_source,
            mapping_header + "\n" + controller_header,
        )

        # 安全注解同样合并两侧并去重。
        mapping_annotations = collect_annotations_from_sources(
            mapping_source,
            mapping_header,
            method_file_start_line=mapping_start_val + 1,
        )
        handler_annotations = collect_annotations_from_sources(
            handler_source,
            controller_header,
            method_file_start_line=start_line_val + 1,
        )
        security_annotations = []
        annotation_keys: set[tuple[str, str, str]] = set()
        for annotation in [*mapping_annotations, *handler_annotations]:
            key = (
                str(annotation.get("name") or ""),
                str(annotation.get("args") or ""),
                str(annotation.get("level") or ""),
            )
            if key in annotation_keys:
                continue
            annotation_keys.add(key)
            security_annotations.append(annotation)

        for cand in candidates:
            http_method = cand.http_method
            full_path = cand.normalized_path

            if method_filter and http_method != method_filter:
                continue

            if (
                route_filter
                and not has_exact_identity
                and not _path_matches(route_filter, full_path or "")
            ):
                continue

            description = extract_java_description(
                method_source=handler_source,
                class_header=controller_header,
            )
            description = summarize_api(
                controller=controller_name,
                function=function_name,
                path=full_path or "",
                description=description,
            )

            # 主身份仍指向实际 Handler。
            api: dict[str, Any] = {
                "controller": controller_name,
                "function": function_name,
                "http_method": http_method,
                "path": full_path,
                "description": description,
                "parameters": parameters,
                "auth": auth,
                "security_annotations": security_annotations,
                "file_path": file_path_val,
                "start_line": start_line_val + 1,
                "end_line": end_line_val + 1,
                "uid": row.get("uid", ""),
                "endpoint_key": cand.endpoint_key,
            }

            # 继承路由额外记录路由定义来源。
            if mapping_file_val != file_path_val:
                api["mapping_source"] = {
                    "owner": str(
                        row.get("mapping_owner")
                        or cand.extra.get("annotation_owner")
                        or ""
                    ),
                    "file_path": mapping_file_val,
                    "start_line": mapping_start_val + 1,
                    "end_line": mapping_end_val + 1,
                }

            if include_data_flow:
                api["data_flow"] = _fetch_calls(controller_name, function_name, repo_path)

            apis.append(api)

    return _supplement_from_local_source_scan(
        repo_path,
        apis,
        include_data_flow=include_data_flow,
        function_filter=function_filter,
        route_filter=route_filter,
        method_filter=method_filter,
        controller_filter=controller_filter,
        file_filter=file_filter,
        start_filter=start_filter,
        has_exact_identity=has_exact_identity,
    )


def _supplement_from_local_source_scan(
    repo_path: Path,
    apis: list[dict[str, Any]],
    *,
    include_data_flow: bool,
    function_filter: str,
    route_filter: str,
    method_filter: str,
    controller_filter: str,
    file_filter: str,
    start_filter: int | None,
    has_exact_identity: bool,
) -> list[dict[str, Any]]:
    """Recover Spring routes missing from the graph index."""
    from core.tools.file_tools import scan_spring_endpoints

    # 精确身份去重。
    existing = {
        (
            str(api.get("http_method") or "").upper(),
            str(api.get("path") or ""),
            str(api.get("controller") or ""),
            str(api.get("function") or ""),
        )
        for api in apis
    }

    # route_map 有少数复杂源码可能取不到函数名，再增加路由 + Handler 去重。
    existing_route_handlers = {
        (
            str(api.get("http_method") or "").upper(),
            str(api.get("path") or ""),
            str(api.get("controller") or ""),
            _normalize_source_path(repo_path, api.get("file_path") or ""),
        )
        for api in apis
    }

    for endpoint in scan_spring_endpoints(repo_path):
        http_method = str(endpoint.get("method") or "GET").upper()
        full_path = str(endpoint.get("path") or "")
        controller_name = str(endpoint.get("controller") or "")
        function_name = str(endpoint.get("function") or "")
        handler_file = _normalize_source_path(
            repo_path, endpoint.get("file_path") or ""
        )
        handler_start = int(endpoint.get("start_line") or 1)
        handler_end = int(endpoint.get("end_line") or handler_start)

        identity = (http_method, full_path, controller_name, function_name)
        route_handler = (http_method, full_path, controller_name, handler_file)

        if identity in existing or route_handler in existing_route_handlers:
            continue

        # 单接口导出时仍严格应用所有过滤条件。
        if function_filter and function_name != function_filter:
            continue
        if controller_filter and controller_name != controller_filter:
            continue
        if file_filter and not _same_source_file(repo_path, handler_file, file_filter):
            continue
        if start_filter is not None and abs(handler_start - start_filter) > 1:
            continue
        if method_filter and http_method != method_filter:
            continue
        if (
            route_filter
            and not has_exact_identity
            and not _path_matches(route_filter, full_path)
        ):
            continue

        handler_source = _read_lines(
            repo_path, handler_file, handler_start, handler_end
        )
        controller_header = _read_class_header(
            repo_path, handler_file, handler_start
        )

        mapping = endpoint.get("mapping_source") or {}
        mapping_file = _normalize_source_path(
            repo_path, mapping.get("file_path") or handler_file
        )
        mapping_start = int(mapping.get("start_line") or handler_start)
        mapping_end = int(mapping.get("end_line") or handler_end)
        mapping_source = _read_lines(
            repo_path, mapping_file, mapping_start, mapping_end
        )
        mapping_header = _read_class_header(
            repo_path, mapping_file, mapping_start
        )

        parameters = _parse_parameters(mapping_source)
        if not parameters and mapping_file != handler_file:
            parameters = _parse_parameters(handler_source)

        auth = _parse_auth(
            mapping_source + "\n" + handler_source,
            mapping_header + "\n" + controller_header,
        )

        api: dict[str, Any] = {
            "controller": controller_name,
            "function": function_name,
            "http_method": http_method,
            "path": full_path,
            "description": str(endpoint.get("description") or ""),
            "parameters": parameters,
            "auth": auth,
            "security_annotations": endpoint.get("security_annotations") or [],
            "file_path": handler_file,
            "start_line": handler_start,
            "end_line": handler_end,
            "uid": "",
            "discovery_source": "local_source_fallback",
        }

        if mapping_file != handler_file:
            api["mapping_source"] = {
                "owner": str(mapping.get("owner") or ""),
                "file_path": mapping_file,
                "start_line": mapping_start,
                "end_line": mapping_end,
            }

        if include_data_flow:
            api["data_flow"] = _fetch_calls(
                controller_name, function_name, repo_path
            )

        apis.append(api)
        existing.add(identity)
        existing_route_handlers.add(route_handler)

    return apis