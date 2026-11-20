"""Full GitNexus traversal export for a single HTTP endpoint."""

from __future__ import annotations

import json
import re
from collections import deque
from pathlib import Path
from typing import Any

from .extract_api import extract_apis as extract_java_apis, _read_lines
from .form_expander import expand_parameters
from .gitnexus_client import run_cypher, run_gitnexus
from .io_compact import compact_inputs, compact_outputs
from .normalize import risk_tags_from_fields
from .response_expander import expand_response

MYBATIS_PAGE = re.compile(r"\bsuper\.page\s*\(")
AUDIT_EDGE_TYPES = {"CALLS", "METHOD_IMPLEMENTS"}


class EndpointExportError(ValueError):
    code = "endpoint_export_error"


class EndpointNotFoundError(EndpointExportError):
    code = "api_not_found"


class EndpointAmbiguousError(EndpointExportError):
    code = "ambiguous_api_match"

    def __init__(self, message: str, candidates: list[dict[str, Any]]):
        super().__init__(message)
        self.candidates = candidates


def _csv_api_version(route_path: str) -> str | None:
    for part in str(route_path).strip("/").split("/"):
        if re.match(r"^v[\d-]", part, re.I):
            return part
    return None


def _disambiguate_apis(
    apis: list[dict[str, Any]],
    repo_path: Path,
    *,
    csv_route_path: str = "",
    vin_param: str = "",
) -> list[dict[str, Any]]:
    """Narrow ambiguous matches using CSV version / request-body type hints."""
    if len(apis) <= 1:
        return apis

    from .extract_api import API_VERSION, _read_lines

    remaining = list(apis)

    csv_ver = _csv_api_version(csv_route_path)
    if csv_ver:
        by_version: list[dict[str, Any]] = []
        for api in remaining:
            source = _read_lines(
                repo_path,
                api["file_path"],
                int(api.get("start_line") or 0),
                int(api.get("end_line") or 0),
            )
            ver_match = API_VERSION.search(source)
            if ver_match:
                if ver_match.group(1).lower() == csv_ver.lower():
                    by_version.append(api)
            else:
                by_version.append(api)
        if by_version:
            remaining = by_version

    if len(remaining) <= 1:
        return remaining

    body_hint = str(vin_param or "").strip()
    if body_hint and not body_hint.startswith("{"):
        by_body: list[dict[str, Any]] = []
        for api in remaining:
            source = _read_lines(
                repo_path,
                api["file_path"],
                int(api.get("start_line") or 0),
                int(api.get("end_line") or 0),
            )
            if body_hint in source:
                by_body.append(api)
        if len(by_body) == 1:
            return by_body

    return remaining


def _load_repo_meta(repo_path: Path) -> dict[str, Any]:
    """Load GitNexus index summary — exclude fileHashes (1000+ entries, useless for audit)."""
    meta_file = repo_path / ".gitnexus" / "meta.json"
    if not meta_file.exists():
        return {}
    try:
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}

    file_hashes = meta.get("fileHashes") or {}
    return {
        "indexedAt": meta.get("indexedAt"),
        "lastCommit": meta.get("lastCommit"),
        "remoteUrl": meta.get("remoteUrl"),
        "stats": meta.get("stats"),
        "file_count": len(file_hashes) if isinstance(file_hashes, dict) else None,
    }


def _context(
    name: str,
    file_path: str,
    repo_path: Path,
    *,
    uid: str = "",
) -> dict[str, Any]:
    args = ["context"]
    if uid:
        args.extend(["--uid", uid])
    else:
        args.append(name)
        if file_path:
            args.extend(["--file", file_path])
    args.append("--content")
    return run_gitnexus(args, repo_path=repo_path)


def _collect_edges(context: dict[str, Any]) -> list[dict[str, str]]:
    edges: list[dict[str, str]] = []
    symbol = context.get("symbol") or {}
    from_uid = symbol.get("uid", "")
    if not from_uid:
        return edges

    outgoing = context.get("outgoing") or {}
    for rel_type, items in outgoing.items():
        if not isinstance(items, list):
            continue
        for item in items:
            to_uid = item.get("uid")
            if not to_uid:
                continue
            edges.append({"from": from_uid, "to": to_uid, "type": rel_type.upper()})

    incoming = context.get("incoming") or {}
    for rel_type, items in incoming.items():
        if not isinstance(items, list):
            continue
        for item in items:
            from_uid_in = item.get("uid")
            if not from_uid_in:
                continue
            edges.append({"from": from_uid_in, "to": from_uid, "type": rel_type.upper()})
    return edges


def _traverse_call_graph(
    entry_name: str,
    entry_file: str,
    repo_path: Path,
    max_depth: int = 8,
    entry_uid: str = "",
    *,
    max_blocks: int = 48,
    max_chars: int = 120000,
    max_lines_per_block: int = 400,
) -> tuple[
    dict[str, dict[str, Any]],
    list[dict[str, str]],
    dict[str, Any],
]:
    """BFS via gitnexus context — collect symbol details + edges + coverage.

    预算控制(方案 §9.3):
    - max_blocks: 最多解析的 symbol 数
    - max_chars: 累计字符上限
    - max_lines_per_block: 单块行数上限
    - seen 优先用 UID 去重(区分 Java 重载)
    """
    symbols: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []
    queue: deque[tuple[str, str, int, str]] = deque([
        (entry_name, entry_file, 0, entry_uid)
    ])
    # UID 优先去重; UID 缺失时回退 (name, file_path)。
    # 回退键不得包含 depth: 否则自环/环调用在每层深度都被当作新节点,
    # 导致重复遍历直到 max_depth(文档 §9.3 要求稳定身份去重)。
    seen_uids: set[str] = set()
    seen_fallback: set[tuple[str, str]] = set()

    coverage: dict[str, Any] = {
        "status": "complete",
        "epistemic": "exact",
        "boundaries": [],
        "max_depth": max_depth,
        "reached_depth": 0,
        "visited_count": 0,
        "resolved_count": 0,
        "unresolved_count": 0,
        "truncated_count": 0,
        "unresolved": [],
        "truncated": [],
        "truncated_reasons": [],
    }

    total_chars = 0

    while queue:
        # 预算检查
        if len(symbols) >= max_blocks:
            coverage["truncated_reasons"].append("max_blocks")
            break
        if total_chars >= max_chars:
            coverage["truncated_reasons"].append("max_chars")
            break

        name, file_path, depth, symbol_uid = queue.popleft()

        # UID 优先去重
        if symbol_uid:
            if symbol_uid in seen_uids:
                continue
            seen_uids.add(symbol_uid)
        else:
            fallback_key = (name, file_path)
            if fallback_key in seen_fallback:
                continue
            seen_fallback.add(fallback_key)

        coverage["visited_count"] += 1
        coverage["reached_depth"] = max(
            coverage["reached_depth"], depth
        )

        try:
            ctx = _context(name, file_path, repo_path, uid=symbol_uid)
        except RuntimeError as exc:
            coverage["unresolved_count"] += 1
            if len(coverage["unresolved"]) < 50:
                coverage["unresolved"].append({
                    "name": name,
                    "file_path": file_path,
                    "depth": depth,
                    "reason": f"context_error:{type(exc).__name__}",
                })
            continue

        if ctx.get("status") != "found":
            coverage["unresolved_count"] += 1
            if len(coverage["unresolved"]) < 50:
                coverage["unresolved"].append({
                    "name": name,
                    "file_path": file_path,
                    "depth": depth,
                    "reason": f"status:{ctx.get('status', 'unknown')}",
                })
            continue

        if ctx.get("epistemic") == "lower-bound":
            coverage["status"] = "partial"
            coverage["epistemic"] = "lower-bound"
            for boundary in ctx.get("boundaries") or []:
                if len(coverage["boundaries"]) < 50:
                    coverage["boundaries"].append(boundary)

        symbol = ctx.get("symbol") or {}
        uid = symbol.get("uid", "")

        # Skip class-level nodes: they return the entire class file as
        # content, which is noise for per-endpoint audit.  Method-level
        # callees (constructors, getters, etc.) are still captured.
        if uid.startswith("Class:"):
            continue

        # Fix content boundary: GitNexus stores startLine/endLine with a
        # consistent -1 offset, and the content field includes extra lines
        # before (previous method closing brace) and after (next method
        # signature).  Re-read from the actual file with +1 correction.
        sym_file = symbol.get("filePath", "")
        sym_start = int(symbol.get("startLine", 0) or 0)
        sym_end = int(symbol.get("endLine", 0) or 0)
        if sym_file and sym_start > 0 and sym_end > 0:
            clean = _read_lines(repo_path, sym_file, sym_start + 1, sym_end + 1)
            if clean:
                # 按行截断
                lines = clean.split("\n")
                if len(lines) > max_lines_per_block:
                    clean = "\n".join(lines[:max_lines_per_block]) + "\n// ... truncated (max_lines_per_block) ..."
                    coverage["truncated_reasons"].append(f"max_lines:{name}")
                symbol["content"] = clean
                symbol["startLine"] = sym_start + 1
                symbol["endLine"] = sym_end + 1

        # 累计字符预算
        content_len = len(symbol.get("content") or "")
        total_chars += content_len

        coverage["resolved_count"] += 1
        ctx["_audit_depth"] = depth

        if uid:
            symbols[uid] = ctx

        edges.extend(_collect_edges(ctx))

        outgoing = ctx.get("outgoing") or {}
        calls = outgoing.get("calls") or []

        if depth >= max_depth:
            for callee in calls:
                callee_name = callee.get("name")
                callee_file = callee.get("filePath")
                if not callee_name or not callee_file:
                    continue
                callee_uid = str(callee.get("uid") or "")
                # UID 去重检查
                if callee_uid and callee_uid in seen_uids:
                    continue
                if not callee_uid:
                    fk = (callee_name, callee_file)
                    if fk in seen_fallback:
                        continue
                coverage["truncated_count"] += 1
                if len(coverage["truncated"]) < 50:
                    coverage["truncated"].append({
                        "name": callee_name,
                        "file_path": callee_file,
                        "depth": depth + 1,
                    })
            continue

        for callee in calls:
            callee_name = callee.get("name")
            callee_file = callee.get("filePath")
            if not callee_name or not callee_file:
                continue
            callee_uid = str(callee.get("uid") or "")
            # UID 去重检查
            if callee_uid and callee_uid in seen_uids:
                continue
            if not callee_uid:
                fk = (callee_name, callee_file)
                if fk in seen_fallback:
                    continue
            queue.append((
                callee_name,
                callee_file,
                depth + 1,
                callee_uid,
            ))

    unique_edges: list[dict[str, str]] = []
    seen_edges: set[tuple[str, str, str]] = set()
    for edge in edges:
        if edge["type"] not in AUDIT_EDGE_TYPES:
            continue
        edge_key = (edge["from"], edge["to"], edge["type"])
        if edge_key in seen_edges:
            continue
        seen_edges.add(edge_key)
        unique_edges.append(edge)

    if coverage["unresolved_count"] or coverage["truncated_count"]:
        coverage["status"] = "partial"

    return symbols, unique_edges, coverage


def _community_for_method(repo_path: Path, file_path: str, method_name: str) -> list[dict[str, Any]]:
    query = f"""
MATCH (m:Method {{name: '{method_name}', filePath: '{file_path}'}})
      -[:CodeRelation {{type: 'MEMBER_OF'}}]->(c:Community)
RETURN c.heuristicLabel AS label, c.symbolCount AS symbol_count, c.cohesion AS cohesion
"""
    try:
        return run_cypher(query, repo_path=repo_path)
    except RuntimeError:
        return []


def _detect_data_access(symbols: dict[str, dict[str, Any]]) -> list[str]:
    hits: list[str] = []
    for ctx in symbols.values():
        content = (ctx.get("symbol") or {}).get("content") or ""
        if MYBATIS_PAGE.search(content):
            hits.append("MyBatis-Plus super.page()")
        if "LambdaQueryWrapper" in content:
            hits.append("MyBatis-Plus LambdaQueryWrapper query")
    return sorted(set(hits))


def _service_sources(symbols: dict[str, dict[str, Any]], entry_name: str) -> list[str]:
    sources: list[str] = []
    for ctx in symbols.values():
        symbol = ctx.get("symbol") or {}
        path = symbol.get("filePath") or ""
        name = symbol.get("name") or ""
        content = symbol.get("content") or ""
        if not content:
            continue
        if "service" in path.lower() or "impl" in path.lower():
            sources.append(content)
        elif name == entry_name:
            sources.append(content)
    return sources


def _flat_input_fields(expanded_inputs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    fields: list[dict[str, Any]] = []
    for item in expanded_inputs:
        if item.get("fields"):
            fields.extend(item["fields"])
        else:
            fields.append(item)
    return fields


def export_endpoint(
    repo_path: str | Path,
    *,
    lang: str = "java",
    route: str = "",
    function: str = "",
    method: str = "",
    controller: str = "",
    file_path: str = "",
    start_line: int | None = None,
    csv_route_path: str = "",
    vin_param: str = "",
    max_depth: int = 8,
    max_blocks: int = 48,
    max_chars: int = 120000,
    max_lines_per_block: int = 400,
) -> dict[str, Any]:
    repo_path = Path(repo_path).resolve()
    if lang == "java":
        extract_fn = extract_java_apis
    else:
        from .php.extract_api import extract_apis as extract_php_apis
        extract_fn = extract_php_apis

    extract_kwargs: dict[str, Any] = {
        "include_data_flow": False,
        "function": function,
        "route": route,
        "method": method,
    }
    if lang == "java":
        extract_kwargs.update({
            "controller": controller,
            "file_path": file_path,
            "start_line": start_line,
        })

    apis = extract_fn(repo_path, **extract_kwargs)
    apis = _disambiguate_apis(
        apis,
        repo_path,
        csv_route_path=csv_route_path,
        vin_param=vin_param,
    )
    if not apis:
        raise EndpointNotFoundError(
            "No API found for "
            f"route={route!r} method={method!r} function={function!r} "
            f"controller={controller!r} file_path={file_path!r}"
        )

    if len(apis) > 1:
        message = (
            f"Ambiguous API match ({len(apis)} hits) for "
            f"route={route!r} method={method!r} function={function!r}: "
            + ", ".join(
                f"{a['http_method']} {a['path']} "
                f"({a['controller']}.{a['function']} @ {a['file_path']})"
                for a in apis
            )
        )
        raise EndpointAmbiguousError(message, apis)

    api_raw = apis[0]
    entry_name = api_raw["function"]
    entry_file = api_raw["file_path"]
    auth = api_raw.get("auth") or {"has_auth_check": False, "auth_methods": []}

    symbols, edges, coverage = _traverse_call_graph(
        entry_name,
        entry_file,
        repo_path,
        max_depth=max_depth,
        entry_uid=str(api_raw.get("uid") or ""),
        max_blocks=max_blocks,
        max_chars=max_chars,
        max_lines_per_block=max_lines_per_block,
    )
    service_src = _service_sources(symbols, entry_name)
    inputs = expand_parameters(
        repo_path,
        api_raw.get("parameters", []),
        service_sources=service_src,
    )

    entry_ctx = next(
        (
            ctx
            for ctx in symbols.values()
            if (ctx.get("symbol") or {}).get("name") == entry_name
        ),
        {},
    )
    method_source = (entry_ctx.get("symbol") or {}).get("content") or ""
    outputs = expand_response(repo_path, method_source)
    communities = _community_for_method(repo_path, entry_file, entry_name)
    data_access = _detect_data_access(symbols)
    input_fields = _flat_input_fields(inputs)

    return {
        "api": {
            "id": f"{api_raw['controller']}.{api_raw['function']}",
            "path": api_raw.get("path"),
            "method": api_raw.get("http_method"),
            "controller": api_raw["controller"],
            "function": api_raw["function"],
            "file": entry_file,
            "description": api_raw.get("description") or "",
            "auth": {
                "has_auth_check": bool(auth.get("has_auth_check")),
                "auth_methods": list(auth.get("auth_methods") or []),
            },
            "risk_tags": risk_tags_from_fields(input_fields, auth),
        },
        "inputs": inputs,
        "outputs": outputs,
        "gitnexus": {
            "meta": _load_repo_meta(repo_path),
            "communities": communities,
            "data_access": data_access,
            "symbols": symbols,
            "edges": edges,
            "coverage": coverage,
        },
    }


def slim_for_audit(full: dict[str, Any]) -> dict[str, Any]:
    """Return compact endpoint source IR with explicit handler identity."""
    api = full.get("api") or {}
    entry_name = str(api.get("function") or "")
    entry_file = str(api.get("file") or "").replace("\\", "/")

    contents: list[dict[str, Any]] = []
    for ctx in (full.get("gitnexus") or {}).get("symbols", {}).values():
        sym = ctx.get("symbol") or {}
        content = sym.get("content") or ""
        if not content:
            continue
        sym_file = str(sym.get("filePath") or "").replace("\\", "/")
        is_handler = (
            sym.get("name") == entry_name
            and sym_file == entry_file
        )
        contents.append({
            "name": sym.get("name"),
            "uid": sym.get("uid"),
            "kind": "handler" if is_handler else "callee",
            "depth": int(ctx.get("_audit_depth") or 0),
            "file": sym.get("filePath"),
            "start_line": sym.get("startLine"),
            "end_line": sym.get("endLine"),
            "content": content,
        })

    contents.sort(key=lambda item: (
        0 if item["kind"] == "handler" else 1,
        int(item.get("depth") or 0),
        str(item.get("file") or ""),
        int(item.get("start_line") or 0),
    ))

    return {
        "api": api,
        "inputs": compact_inputs(full.get("inputs") or []),
        "outputs": compact_outputs(full.get("outputs")),
        "content": contents,
        "edges": (full.get("gitnexus") or {}).get("edges") or [],
        "coverage": (full.get("gitnexus") or {}).get("coverage") or {},
    }