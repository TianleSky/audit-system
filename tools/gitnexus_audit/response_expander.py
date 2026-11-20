"""Expand API response types: Result<T>, PageResult<T>, VO fields."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .form_expander import (
    _find_java_file,
    _gitnexus_properties,
    _is_sensitive,
    _parse_fields_from_source,
)

RETURN_TYPE = re.compile(
    r"public\s+(?P<return_type>[\w.<>,\s\[\]?]+?)\s+\w+\s*\(",
    re.MULTILINE,
)
RETURN_STMT = re.compile(r"return\s+Results\.(\w+)\s*\(\s*(\w+)\s*\)")

# External dependency types not in repo — inferred from usage / PageResults.of
EXTERNAL_SCHEMAS: dict[str, list[dict[str, Any]]] = {
    "Result": [
        {"name": "code", "type": "Integer", "description": "响应码，0=成功"},
        {"name": "msg", "type": "String", "description": "响应消息"},
        {"name": "data", "type": "__TYPE_ARG_0__", "description": "业务数据"},
    ],
    "PageResult": [
        {"name": "pageNo", "type": "Integer", "description": "当前页码"},
        {"name": "pageSize", "type": "Integer", "description": "每页大小"},
        {"name": "totalCount", "type": "Long", "description": "总记录数"},
        {"name": "pageCount", "type": "Long", "description": "总页数"},
        {"name": "results", "type": "List<__TYPE_ARG_0__>", "description": "数据列表"},
    ],
}


def _split_generic_args(s: str) -> list[str]:
    """Split comma-separated generic args respecting nested <> brackets."""
    args: list[str] = []
    depth = 0
    current: list[str] = []
    for ch in s:
        if ch == "<":
            depth += 1
            current.append(ch)
        elif ch == ">":
            depth -= 1
            current.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    if current:
        args.append("".join(current).strip())
    return args


def _parse_type_expr(type_expr: str) -> dict[str, Any]:
    type_expr = type_expr.strip()
    lt = type_expr.find("<")
    if lt == -1:
        simple = type_expr.split(".")[-1].strip()
        return {"name": simple, "raw": type_expr}
    base = type_expr[:lt].split(".")[-1].strip()
    inner = type_expr[lt + 1 : type_expr.rfind(">")]
    type_args = [_parse_type_expr(part) for part in _split_generic_args(inner)]
    return {"name": base, "raw": type_expr, "type_args": type_args}


def _parse_return_type(method_source: str) -> dict[str, Any] | None:
    match = RETURN_TYPE.search(method_source)
    if not match:
        return None
    return _parse_type_expr(match.group("return_type"))


def _expand_vo_fields(repo_path: Path, type_name: str, *, binding_prefix: str) -> list[dict[str, Any]]:
    java_file = _find_java_file(repo_path, type_name)
    source_fields: dict[str, dict[str, Any]] = {}
    if java_file:
        source_fields = _parse_fields_from_source(java_file.read_text(encoding="utf-8", errors="replace"))

    graph_fields = _gitnexus_properties(repo_path, type_name)
    ordered_names = list(source_fields.keys()) if source_fields else [f["name"] for f in graph_fields]
    graph_by_name = {f["name"]: f for f in graph_fields}

    fields: list[dict[str, Any]] = []
    for name in ordered_names:
        src = source_fields.get(name, {})
        graph = graph_by_name.get(name, {})
        ftype = src.get("type") or graph.get("type", "String")
        field: dict[str, Any] = {
            "name": name,
            "type": ftype,
            "source": "RESPONSE_OUTPUT",
            "binding": f"{binding_prefix}.{name}",
            "description": src.get("description") or "",
            "sensitive": _is_sensitive(name) or name.lower() in {"mobile", "hashmobile"},
        }
        if field["sensitive"]:
            field["risk_hint"] = "SENSITIVE_DATA_LEAK"
        fields.append(field)
    return fields


def _resolve_type_node(
    repo_path: Path,
    node: dict[str, Any],
    *,
    binding_prefix: str,
) -> dict[str, Any]:
    name = node["name"]
    type_args = node.get("type_args") or []

    if name in EXTERNAL_SCHEMAS:
        fields: list[dict[str, Any]] = []
        for spec in EXTERNAL_SCHEMAS[name]:
            ftype = spec["type"]
            field: dict[str, Any] = {
                "name": spec["name"],
                "type": ftype,
                "source": "RESPONSE_OUTPUT",
                "binding": f"{binding_prefix}.{spec['name']}",
                "description": spec.get("description", ""),
            }
            if ftype == "__TYPE_ARG_0__" and type_args:
                nested = _resolve_type_node(
                    repo_path,
                    type_args[0],
                    binding_prefix=f"{binding_prefix}.{spec['name']}",
                )
                field["type"] = type_args[0]["name"]
                field["fields"] = nested.get("fields", [])
            elif ftype.startswith("List<") and type_args:
                item_node = type_args[0]
                nested = _resolve_type_node(
                    repo_path,
                    item_node,
                    binding_prefix=f"{binding_prefix}.{spec['name']}[]",
                )
                field["type"] = f"List<{item_node['name']}>"
                field["item_type"] = item_node["name"]
                field["fields"] = nested.get("fields", [])
            fields.append(field)
        return {"name": name, "raw": node.get("raw", name), "fields": fields}

    # VO / DTO / entity in repo
    vo_fields = _expand_vo_fields(repo_path, name, binding_prefix=binding_prefix)
    return {"name": name, "raw": node.get("raw", name), "fields": vo_fields}


def expand_response(
    repo_path: Path,
    method_source: str,
    *,
    binding: str = "response",
) -> dict[str, Any]:
    """
    Parse return type and expand full response envelope.

    Example: Result<PageResult<AccountCancellationRecordVo>>
      -> response.data.results[] with VO fields
    """
    parsed = _parse_return_type(method_source)
    if not parsed:
        return {"return_type": None, "wrapper": None, "body": None}

    body = _resolve_type_node(repo_path, parsed, binding_prefix=binding)

    wrapper_match = RETURN_STMT.search(method_source)
    wrapper_method = wrapper_match.group(1) if wrapper_match else "success"
    wrapper_var = wrapper_match.group(2) if wrapper_match else None

    return {
        "return_type": parsed.get("raw") or parsed["name"],
        "wrapper": {
            "class": "Results",
            "method": wrapper_method,
            "variable": wrapper_var,
        },
        "body": body,
    }