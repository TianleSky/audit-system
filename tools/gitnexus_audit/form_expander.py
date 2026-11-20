"""Expand Form/DTO fields with metadata from GitNexus + Java source + usage trace."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .gitnexus_client import run_cypher
from .io_compact import compact_inputs

SENSITIVE_NAMES = {"vin", "accountid", "userid", "deviceid", "phone", "mobile", "id", "openid", "unionid"}
RESOURCE_ID_NAMES = {"vin", "accountid", "userid", "id", "txid"}

JAVA_FIELD_BLOCK = re.compile(
    r"(?P<annotations>(?:@\w+(?:\([^)]*\))?\s*)*)"
    r"private\s+(?P<type>[\w.<>,\[\]?]+)\s+(?P<name>\w+)\s*(?:=\s*(?P<default>[^;]+))?\s*;",
    re.MULTILINE,
)
API_MODEL_PROPERTY = re.compile(r'@ApiModelProperty\s*\(\s*value\s*=\s*"([^"]*)"')
VALIDATION_NAMES = (
    "NotBlank", "NotNull", "NotEmpty", "Size", "Pattern", "Min", "Max",
    "Email", "Valid", "Length", "Range", "DecimalMin", "DecimalMax",
)
FORM_GET = re.compile(r"form\.get(\w+)\(\)")
WRAPPER_STMT = re.compile(r"wrapper\.\w+\([^;]+\)", re.DOTALL)
FORM_GET_IN_STMT = re.compile(r"form\.get(\w+)\(\)")
DB_GET_IN_STMT = re.compile(r"::get(\w+)")


def _getter_to_field(getter: str) -> str:
    if getter.startswith("get") and len(getter) > 3:
        rest = getter[3:]
        return rest[0].lower() + rest[1:]
    return getter[:1].lower() + getter[1:] if getter else getter


def _db_getter_to_column(db_getter: str) -> str:
    name = db_getter[3:] if db_getter.startswith("get") else db_getter
    return _camel_to_snake(name)


def _cypher_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _find_java_file(repo_path: Path, type_name: str) -> Path | None:
    hits = list(repo_path.rglob(f"{type_name}.java"))
    return hits[0] if hits else None


def _gitnexus_properties(repo_path: Path, class_name: str) -> list[dict[str, str]]:
    query = f"""
MATCH (c:Class {{name: '{_cypher_literal(class_name)}'}})
      -[:CodeRelation {{type: 'HAS_PROPERTY'}}]->(p)
RETURN p.name AS name, p.declaredType AS type
ORDER BY p.name
"""
    try:
        rows = run_cypher(query, repo_path=repo_path)
    except RuntimeError:
        return []
    return [
        {"name": row["name"], "type": row.get("type", "String")}
        for row in rows
        if row.get("name") and row["name"] != "serialVersionUID"
    ]


def _extract_validations(annotations: str) -> list[str]:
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
    base = type_name.split("<")[0].strip()
    if base in _SCALAR_TYPES:
        return False
    lower = base.lower()
    if lower.endswith(("form", "dto", "vo", "request", "query", "apply", "model", "params", "param")):
        return True
    return bool(re.match(r"^[A-Z]\w+$", base))


def _resolve_dto_class(type_name: str) -> str:
    """ParamVo<Form> -> Form; FormApply -> FormApply."""
    generic = re.search(r"<(\w+)>", type_name)
    if generic:
        return generic.group(1)
    return type_name.split("<")[0].strip()


def _parse_fields_from_source(source: str) -> dict[str, dict[str, Any]]:
    """Parse Java fields with @ApiModelProperty description, validations and defaults."""
    fields: dict[str, dict[str, Any]] = {}
    for match in JAVA_FIELD_BLOCK.finditer(source):
        name = match.group("name")
        if name == "serialVersionUID":
            continue

        annotations = match.group("annotations") or ""
        desc_match = API_MODEL_PROPERTY.search(annotations)
        default_raw = match.group("default")
        default_val: Any = None
        if default_raw is not None:
            default_val = default_raw.strip()

        fields[name] = {
            "name": name,
            "type": match.group("type"),
            "source": "USER_INPUT",
            "description": desc_match.group(1) if desc_match else "",
            "default": default_val,
            "validations": _extract_validations(annotations),
            "sensitive": _is_sensitive(name),
        }
    return fields


def _camel_to_snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _trace_form_usage(service_sources: list[str]) -> dict[str, dict[str, Any]]:
    """Extract form.getXxx() usage and DB column mapping from service/controller code."""
    usage: dict[str, dict[str, Any]] = {}
    combined = "\n".join(service_sources)

    for getter in FORM_GET.findall(combined):
        field = _getter_to_field(getter)
        entry = usage.setdefault(
            field,
            {"used_in_query": False, "query_role": None, "db_column": None},
        )
        entry["used_in_query"] = True
        if field in {"pageNo", "pageSize"}:
            entry["query_role"] = "pagination"

    for stmt in WRAPPER_STMT.findall(combined):
        form_match = FORM_GET_IN_STMT.search(stmt)
        db_match = DB_GET_IN_STMT.search(stmt)
        if not form_match or not db_match:
            continue
        field = _getter_to_field(form_match.group(1))
        usage[field] = {
            "used_in_query": True,
            "query_role": "filter",
            "db_column": _db_getter_to_column(db_match.group(1)),
        }

    return usage


def _is_sensitive(name: str) -> bool:
    return name.lower().replace("_", "") in SENSITIVE_NAMES


def expand_form_type(
    repo_path: Path,
    type_name: str,
    *,
    param_name: str = "form",
    binding: str = "body",
    service_sources: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Full field expansion: GitNexus properties + Java metadata + service usage.
    """
    repo_path = Path(repo_path)
    java_file = _find_java_file(repo_path, type_name)
    source_fields: dict[str, dict[str, Any]] = {}
    if java_file:
        source_fields = _parse_fields_from_source(java_file.read_text(encoding="utf-8", errors="replace"))

    graph_fields = _gitnexus_properties(repo_path, type_name)
    usage = _trace_form_usage(service_sources or [])

    # Merge: prefer source order from Java file, fallback to graph property order
    ordered_names: list[str] = []
    if source_fields:
        ordered_names = list(source_fields.keys())
    else:
        ordered_names = [f["name"] for f in graph_fields]

    graph_by_name = {f["name"]: f for f in graph_fields}
    result: list[dict[str, Any]] = []

    for name in ordered_names:
        src = source_fields.get(name, {})
        graph = graph_by_name.get(name, {})
        use = usage.get(name, {})

        field: dict[str, Any] = {
            "name": name,
            "type": src.get("type") or graph.get("type", "String"),
            "source": "USER_INPUT",
            "binding": f"{binding}.{param_name}.{name}",
            "description": src.get("description") or "",
            "default": src.get("default"),
            "validations": src.get("validations") or [],
            "used_in_query": bool(use.get("used_in_query")),
            "query_role": use.get("query_role"),
            "db_column": use.get("db_column"),
            "sensitive": src.get("sensitive", _is_sensitive(name)),
        }
        if _is_sensitive(name):
            field["risk_hint"] = "POTENTIAL_BOLA_FILTER" if name.lower().replace("_", "") in RESOURCE_ID_NAMES else "SENSITIVE"
        result.append(field)

    return result


def expand_parameters(
    repo_path: Path,
    parameters: list[dict[str, str]],
    *,
    service_sources: list[str] | None = None,
) -> list[dict[str, Any]]:
    expanded: list[dict[str, Any]] = []
    for param in parameters:
        ptype = param.get("type", "")
        pname = param.get("name", "param")
        binding = param.get("binding", "unknown")
        binding_ann = param.get("binding_annotation", "")

        if _is_dto_type(ptype):
            dto_binding = binding if binding != "unknown" else "body"
            dto_class = _resolve_dto_class(ptype)
            fields = expand_form_type(
                repo_path,
                dto_class,
                param_name=pname,
                binding=dto_binding,
                service_sources=service_sources,
            )
            expanded.append(
                {
                    "name": pname,
                    "type": ptype,
                    "source": "USER_INPUT",
                    "taint_source": "USER_INPUT",
                    "binding": dto_binding,
                    "binding_annotation": binding_ann or "RequestBody",
                    "validations": param.get("validations") or [],
                    "description": f"{ptype} data object",
                    "is_dto": True,
                    "fields": fields,
                }
            )
        else:
            expanded.append(
                {
                    "name": pname,
                    "type": ptype,
                    "source": param.get("source", "USER_INPUT"),
                    "taint_source": param.get("source", "USER_INPUT"),
                    "binding": binding,
                    "binding_annotation": binding_ann,
                    "validations": param.get("validations") or [],
                    "description": param.get("description", ""),
                    "sensitive": _is_sensitive(pname),
                    "is_dto": False,
                }
            )
    return compact_inputs(expanded)