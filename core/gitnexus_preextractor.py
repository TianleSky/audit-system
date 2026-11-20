# -*- coding: utf-8 -*-
"""GitNexus preextractor - batch source-code extraction via built-in gitnexus_audit tools.

Calls ``export_endpoint`` + ``slim_for_audit`` to traverse the full CALLS graph
(BFS, max_depth=8), returning every symbol's source code along the path:
Controller -> Service -> DAO -> ...
"""

from __future__ import annotations

import asyncio
import logging
import re
import textwrap
from pathlib import Path
from typing import Any

from core.source_paths import normalize_repo_relative_path

# --- 原 source_delivery.py 常量/函数(已迁移内联,source_delivery.py 已删除) ---
SOURCE_MODE_GITNEXUS = "gitnexus"
SOURCE_MODE_AGENT_READ = "agent_read"

PREEXTRACT_NOT_ATTEMPTED = "not_attempted"
PREEXTRACT_SUCCESS = "success"
PREEXTRACT_UNAVAILABLE = "unavailable"
PREEXTRACT_NOT_FOUND = "not_found"
PREEXTRACT_AMBIGUOUS = "ambiguous"
PREEXTRACT_EMPTY = "empty"
PREEXTRACT_STALE = "stale"
PREEXTRACT_ERROR = "error"


def empty_source_delivery(
    status: str,
    error_code: str = "",
    error_message: str = "",
) -> dict[str, Any]:
    """Stable result for every GitNexus failure path."""
    return {
        "source_delivery_version": 1,
        "source_mode": SOURCE_MODE_AGENT_READ,
        "source_origin": "none",
        "preextract_status": status,
        "preextract_error_code": error_code,
        "preextract_error_message": error_message[:1000],
        "handler_source": "",
        "handler_source_id": "",
        "handler_file": "",
        "handler_start_line": None,
        "handler_end_line": None,
        "callee_sources": [],
        "direct_callees": [],
        "inputs": [],
        "outputs": None,
        "source_manifest": [],
        "gitnexus_edges": [],
        "coverage": {
            "status": "unknown",
            "epistemic": "unknown",
            "boundaries": [],
            "max_depth": 8,
            "reached_depth": 0,
            "visited_count": 0,
            "resolved_count": 0,
            "unresolved_count": 0,
            "truncated_count": 0,
        },
    }


def _positive_int(value: Any) -> int | None:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


def build_source_manifest(
    blocks,
    repo_root: str,
) -> list[dict[str, Any]]:
    """Build non-content metadata for source blocks injected into the LLM."""
    import hashlib
    manifest: list[dict[str, Any]] = []
    seen: set[tuple[str, int | None, int | None, str]] = set()

    for block in blocks:
        content = str(block.get("content") or block.get("source") or "")
        if not content.strip():
            continue

        path = normalize_repo_relative_path(
            repo_root,
            block.get("file") or block.get("file_path"),
        )
        start = _positive_int(block.get("start_line"))
        end = _positive_int(block.get("end_line"))
        content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        line_count = len(content.splitlines())
        range_verified = bool(
            path
            and start
            and end
            and start <= end
            and line_count == end - start + 1
        )

        dedupe_key = (path or "", start, end, content_hash)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        identity = f"{path or ''}:{start or ''}:{end or ''}:{content_hash}"
        source_id = "gn:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]
        manifest.append({
            "source_id": source_id,
            "name": str(block.get("name") or ""),
            "kind": str(block.get("kind") or "callee"),
            "file_path": path or "",
            "start_line": start,
            "end_line": end,
            "depth": int(block.get("depth") or 0),
            "content_sha256": content_hash,
            "char_count": len(content),
            "line_count": line_count,
            "range_verified": range_verified,
        })

    return manifest


def source_id_for(
    manifest: list[dict[str, Any]],
    *,
    kind: str,
    file_path: str,
    start_line: int | None,
    end_line: int | None,
) -> str:
    for item in manifest:
        if (
            item.get("kind") == kind
            and item.get("file_path") == file_path
            and item.get("start_line") == start_line
            and item.get("end_line") == end_line
        ):
            return str(item.get("source_id") or "")
    return ""

log = logging.getLogger("audit.gitnexus")


def gitnexus_audit_available() -> bool:
    """Return True if the built-in GitNexus audit tools are importable."""
    try:
        from tools.gitnexus_audit.export_endpoint import export_endpoint  # noqa: F401
        return True
    except ImportError:
        return False


def _gitnexus_available(repo_path: str) -> bool:
    """Check if .gitnexus index exists for the repo."""
    return bool(repo_path) and (Path(repo_path) / ".gitnexus").exists()


# ---------------------------------------------------------------------------
# Single-endpoint extraction
# ---------------------------------------------------------------------------


def _handler_is_valid(
    handler: dict[str, Any],
    endpoint: dict,
    repo_path: str,
) -> tuple[bool, str]:
    """Validate that the handler block is trustworthy before declaring success."""
    source = str(handler.get("content") or "")
    if not source.strip():
        return False, "handler_source_empty"

    function = str(
        endpoint.get("function_name") or endpoint.get("function") or ""
    ).strip()
    if function and function not in source:
        return False, "handler_function_not_in_source"

    handler_file = str(handler.get("file") or "")
    endpoint_file = str(endpoint.get("file_path") or "")
    if endpoint_file and handler_file:
        norm_handler = normalize_repo_relative_path(repo_path, handler_file)
        norm_endpoint = normalize_repo_relative_path(repo_path, endpoint_file)
        if norm_handler and norm_endpoint and norm_handler != norm_endpoint:
            return False, "handler_file_mismatch"

    start = handler.get("start_line")
    end = handler.get("end_line")
    if start is not None and end is not None:
        try:
            s, e = int(start), int(end)
            if s <= 0 or e <= 0 or s > e:
                return False, "handler_range_invalid"
            line_count = len(source.splitlines())
            if line_count != e - s + 1:
                return False, "handler_source_misaligned"
        except (TypeError, ValueError):
            return False, "handler_range_invalid"

    if handler_file and repo_path:
        full_path = Path(repo_path) / handler_file.replace("\\", "/")
        if not full_path.exists():
            return False, "handler_file_not_on_disk"

    return True, ""


async def gitnexus_preextract(
    endpoint: dict,
    repo_path: str,
    *,
    csv_route_path: str = "",
    vin_param: str = "",
) -> dict[str, Any]:
    """Fetch full call-chain source for a single endpoint via GitNexus.

    Returns a unified source-delivery dict (see core.source_delivery).
    Never raises — all failure paths return empty_source_delivery with status.
    """
    if not repo_path:
        return empty_source_delivery(
            PREEXTRACT_UNAVAILABLE, "repo_path_missing", "repo_path is empty"
        )

    if not _gitnexus_available(repo_path):
        log.debug("GitNexus index not found for %s, skipping", repo_path)
        return empty_source_delivery(
            PREEXTRACT_UNAVAILABLE, "gitnexus_index_missing",
            f"No .gitnexus index at {repo_path}",
        )

    if not gitnexus_audit_available():
        log.warning("GitNexus audit tools not importable")
        return empty_source_delivery(
            PREEXTRACT_UNAVAILABLE, "gitnexus_tools_unavailable",
            "tools.gitnexus_audit not importable",
        )

    route = endpoint.get("path", "")
    function = endpoint.get("function_name", "") or endpoint.get("function", "")
    method = endpoint.get("http_method", "") or endpoint.get("method", "")
    controller = endpoint.get("controller", "")
    file_path = endpoint.get("file_path", "")
    start_line = endpoint.get("start_line")

    from tools.gitnexus_audit.export_endpoint import (
        EndpointAmbiguousError,
        EndpointNotFoundError,
        export_endpoint,
        slim_for_audit,
    )

    try:
        full = await asyncio.to_thread(
            export_endpoint,
            repo_path,
            lang="java",
            route=route,
            function=function,
            method=method,
            controller=controller,
            file_path=file_path,
            start_line=start_line,
            max_depth=8,
            csv_route_path=csv_route_path,
            vin_param=vin_param,
        )
        audit_ir = slim_for_audit(full)
    except EndpointNotFoundError as exc:
        log.warning("GitNexus API not found for %s %s: %s", method, route, exc)
        return empty_source_delivery(PREEXTRACT_NOT_FOUND, "api_not_found", str(exc))
    except EndpointAmbiguousError as exc:
        log.warning("GitNexus ambiguous match for %s %s: %s", method, route, exc)
        return empty_source_delivery(PREEXTRACT_AMBIGUOUS, "ambiguous_api_match", str(exc))
    except ValueError as exc:
        log.warning("GitNexus export_endpoint failed for %s %s: %s", method, route, exc)
        return empty_source_delivery(PREEXTRACT_ERROR, "gitnexus_export_error", str(exc))
    except Exception as exc:
        log.warning("GitNexus export_endpoint error for %s %s: %s", method, route, exc)
        return empty_source_delivery(PREEXTRACT_ERROR, "gitnexus_export_error", str(exc))

    content_blocks = audit_ir.get("content") or []
    if not content_blocks:
        log.warning("GitNexus returned no content blocks for %s %s", method, route)
        return empty_source_delivery(
            PREEXTRACT_EMPTY, "source_content_empty",
            f"No content blocks for {method} {route}",
        )

    handler_block = next(
        (b for b in content_blocks if b.get("kind") == "handler"),
        None,
    )
    if handler_block is None:
        log.warning("GitNexus could not identify handler for %s %s", method, route)
        return empty_source_delivery(
            PREEXTRACT_EMPTY, "handler_not_identified",
            f"No handler block in {len(content_blocks)} content blocks",
        )

    valid, reason = _handler_is_valid(handler_block, endpoint, repo_path)
    if not valid:
        status = PREEXTRACT_STALE if reason == "handler_source_misaligned" else PREEXTRACT_EMPTY
        log.warning(
            "GitNexus handler validation failed for %s %s: %s", method, route, reason
        )
        return empty_source_delivery(status, reason, f"Handler validation: {reason}")

    handler_source = handler_block.get("content", "")
    handler_file = handler_block.get("file", "")
    handler_start_line = handler_block.get("start_line")
    handler_end_line = handler_block.get("end_line")

    callee_sources: list[dict] = []
    direct_callees: list[str] = []
    for block in content_blocks:
        if block.get("kind") == "handler":
            continue
        name = block.get("name", "")
        source = block.get("content", "")
        block_file = block.get("file", "")
        block_start = block.get("start_line")
        block_end = block.get("end_line")
        callee_sources.append({
            "name": name,
            "source": source,
            "file_path": block_file,
            "start_line": block_start,
            "end_line": block_end,
        })
        if name:
            direct_callees.append(name)

    inputs = audit_ir.get("inputs") or []
    outputs = audit_ir.get("outputs")
    coverage = audit_ir.get("coverage") or {}
    edges = audit_ir.get("edges") or []

    manifest = build_source_manifest(content_blocks, repo_path)
    handler_source_id = source_id_for(
        manifest,
        kind="handler",
        file_path=normalize_repo_relative_path(repo_path, handler_file) or "",
        start_line=handler_start_line,
        end_line=handler_end_line,
    )

    log.info(
        "GitNexus preextract: %s %s -> %d blocks (handler + %d callees), coverage=%s",
        method, route, len(content_blocks), len(callee_sources),
        coverage.get("status", "unknown"),
    )

    return {
        "source_delivery_version": 1,
        "source_mode": SOURCE_MODE_GITNEXUS,
        "source_origin": "gitnexus",
        "preextract_status": PREEXTRACT_SUCCESS,
        "preextract_error_code": "",
        "preextract_error_message": "",
        "handler_source": handler_source,
        "handler_source_id": handler_source_id,
        "handler_file": handler_file,
        "handler_start_line": handler_start_line,
        "handler_end_line": handler_end_line,
        "callee_sources": callee_sources,
        "direct_callees": direct_callees,
        "inputs": inputs,
        "outputs": outputs,
        "source_manifest": manifest,
        "gitnexus_edges": edges,
        "coverage": coverage,
    }


# ---------------------------------------------------------------------------
# Audit-friendly formatting
# ---------------------------------------------------------------------------


def _dedent_source(src: str) -> str:
    """Remove common leading whitespace so code starts at column 0."""
    if not src:
        return ""
    return textwrap.dedent(src).strip()


def _format_with_line_numbers(src: str, start_line: int | None) -> str:
    """Add L{line} prefix to each line for reference in findings."""
    lines = src.split("\n")
    if not start_line or start_line <= 0:
        return "\n".join(lines)
    width = len(str(start_line + len(lines) - 1))
    out = []
    for i, line in enumerate(lines):
        ln = start_line + i
        out.append(f"L{ln:<{width}}  {line}")
    return "\n".join(out)


def _format_inputs(inputs: list) -> str:
    """Compact one-line-per-parameter format."""
    if not inputs:
        return "  (none)"
    lines = []
    for p in inputs:
        tags = []
        if p.get("sensitive"):
            tags.append("sensitive")
        if p.get("risk_hint"):
            tags.append(p["risk_hint"])
        tag_str = f" [{', '.join(tags)}]" if tags else ""
        binding = p.get("binding_annotation") or p.get("binding") or "?"
        if p.get("is_dto"):
            lines.append(f"  - {p['name']} ({p.get('type','?')}, @{binding}, DTO){tag_str}")
            for f in p.get("fields") or []:
                ftags = []
                if f.get("sensitive"):
                    ftags.append("sensitive")
                if f.get("risk_hint"):
                    ftags.append(f["risk_hint"])
                ftag_str = f" [{', '.join(ftags)}]" if ftags else ""
                lines.append(f"      .{f['name']} ({f.get('type','?')}){ftag_str}")
        else:
            lines.append(f"  - {p['name']} ({p.get('type','?')}, @{binding}){tag_str}")
    return "\n".join(lines)


def _format_outputs(outputs: dict | None) -> str:
    """Compact return-type summary."""
    if not outputs:
        return "  (unknown)"
    rt = outputs.get("return_type") or "?"
    fields = outputs.get("data_fields") or outputs.get("fields") or []
    if not fields:
        return f"  {rt}"
    field_str = ", ".join(f"{f['name']}:{f.get('type','?')}" for f in fields[:6])
    return f"  {rt} {{ {field_str} }}"


def format_for_audit(
    extraction: dict,
    endpoint: dict | None = None,
    *,
    include_callees: bool = True,
) -> str:
    """Format raw extraction result into a clean, compact audit document.

    When include_callees=True (vuln audit): full callee source with utility filtering.
    When include_callees=False (arch audit): callee names only, no source.
    """
    ep = endpoint or {}
    method = (ep.get("http_method") or ep.get("method") or "?").upper()
    path = ep.get("path") or "?"
    auth = ep.get("auth_status") or "unauth"

    handler = _dedent_source(extraction.get("handler_source", ""))
    callees = extraction.get("callee_sources") or []
    inputs = extraction.get("inputs") or []
    outputs = extraction.get("outputs")

    # Deduplicate callees by (name, file, start_line)
    seen = set()
    unique_callees = []
    for c in callees:
        key = (c.get("name"), c.get("file_path"), c.get("start_line"))
        if key in seen:
            continue
        seen.add(key)
        unique_callees.append(c)

    parts = []
    parts.append(f"## {method} {path}")
    parts.append(f"auth: {auth}")
    parts.append("")
    parts.append("### Inputs")
    parts.append(_format_inputs(inputs))
    parts.append("")
    parts.append("### Returns")
    parts.append(_format_outputs(outputs))
    parts.append("")

    # Handler source with line numbers - prefer extraction's start_line
    handler_start = extraction.get("handler_start_line") or ep.get("start_line")
    parts.append("### Handler")
    parts.append("```java")
    if handler:
        parts.append(_format_with_line_numbers(handler, handler_start))
    else:
        parts.append("(extraction failed)")
    parts.append("```")

    if not unique_callees:
        return "\n".join(parts)

    # Arch audit mode: list callee names only (no source)
    if not include_callees:
        names = [c.get("name", "?") for c in unique_callees]
        parts.append("")
        parts.append(f"### Callees ({len(names)})")
        parts.append(", ".join(names))
        return "\n".join(parts)

    # Full mode: include ALL callees (complete source for vuln audit)
    parts.append("")
    parts.append(f"### Callees ({len(unique_callees)})")
    parts.append("```java")
    for c in unique_callees:
        name = c.get("name", "?")
        fp = c.get("file_path", "")
        sl = c.get("start_line")
        fp_short = fp.rsplit("/", 1)[-1] if fp else "?"
        loc = f"{fp_short}:{sl}" if sl else fp_short
        src = _dedent_source(c.get("source", ""))
        parts.append(f"// --- {name} ({loc}) ---")
        if src:
            parts.append(_format_with_line_numbers(src, sl))
        else:
            parts.append("(empty)")
        parts.append("")
    if parts[-1] == "":
        parts.pop()
    parts.append("```")

    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Batch extraction -- extract ALL endpoints in parallel
# ---------------------------------------------------------------------------

async def batch_preextract(
    endpoints: list[dict],
    repo_path: str,
    max_concurrency: int = 8,
    *,
    csv_route_path: str = "",
    vin_param: str = "",
) -> dict[tuple[str, str], dict[str, Any]]:
    """Pre-extract source code for all endpoints in parallel.

    Returns a dict keyed by ``(http_method.upper(), path)`` -> extraction result.
    Endpoints that fail extraction are simply omitted from the result.
    """
    if not _gitnexus_available(repo_path):
        log.info("GitNexus index not found for %s, batch preextract skipped", repo_path)
        return {}

    if not gitnexus_audit_available():
        log.warning("GitNexus audit tools not importable, batch preextract skipped")
        return {}

    sem = asyncio.Semaphore(max_concurrency)
    results: dict[tuple[str, str], dict[str, Any]] = {}

    async def _extract_one(ep: dict) -> None:
        method = (ep.get("http_method") or ep.get("method") or "").upper()
        path = ep.get("path", "")
        key = (method, path)
        async with sem:
            try:
                result = await gitnexus_preextract(
                    ep, repo_path,
                    csv_route_path=csv_route_path,
                    vin_param=vin_param,
                )
                if result and result.get("handler_source"):
                    results[key] = result
            except Exception as exc:
                log.warning("batch_preextract error for %s %s: %s", method, path, exc)

    tasks = [asyncio.create_task(_extract_one(ep)) for ep in endpoints]
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)

    log.info(
        "batch_preextract: %d/%d endpoints extracted (repo=%s)",
        len(results), len(endpoints), repo_path,
    )
    return results
