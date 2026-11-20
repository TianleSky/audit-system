"""Export all Java HTTP interfaces from a GitNexus-indexed repo."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Any

from ..extract_api import _read_lines, extract_apis
from ..normalize import normalize_api

CSV_FIELDS = [
    "method",
    "path",
    "controller",
    "function",
    "file_path",
    "start_line",
    "end_line",
    "has_auth",
    "auth_methods",
    "parameters",
    "risk_tags",
    "service_calls",
    "dao_calls",
]
CSV_FIELDS_WITH_SOURCE = CSV_FIELDS + ["source"]


def export_java_apis(
    repo_path: str | Path,
    *,
    include_data_flow: bool = False,
    include_source: bool = False,
    route: str = "",
    function: str = "",
    method: str = "",
) -> list[dict[str, Any]]:
    """Extract and normalize all Spring MVC controller endpoints."""
    repo_path = Path(repo_path).resolve()
    raw_apis = extract_apis(
        repo_path,
        include_data_flow=include_data_flow,
        function=function,
        route=route,
        method=method,
    )

    rows: list[dict[str, Any]] = []
    for api in raw_apis:
        ir = normalize_api(api)
        ir["_file_path"] = api.get("file_path", "")
        ir["_start_line"] = api.get("start_line", "")
        ir["_end_line"] = api.get("end_line", "")

        # 新增：保留安全注解。
        ir["security_annotations"] = api.get("security_annotations") or []

        # 新增：继承路由保留接口定义位置。
        if api.get("mapping_source"):
            ir["mapping_source"] = api["mapping_source"]

        # 新增：标识该接口是否由本地源码兜底发现。
        if api.get("discovery_source"):
            ir["discovery_source"] = api["discovery_source"]

        if include_source:
            ir["source"] = _read_lines(
                repo_path,
                api["file_path"],
                int(api["start_line"]),
                int(api["end_line"]),
            )
        rows.append(ir)
    return rows


def _row_to_csv_dict(row: dict[str, Any], *, include_source: bool) -> dict[str, str]:
    api = row.get("api") or {}
    auth = row.get("auth") or {}
    data_flow = row.get("data_flow") or {}
    inputs = row.get("inputs") or []
    params = "; ".join(
        f"{p.get('name')}:{p.get('type', 'String')}({p.get('source', '')})"
        for p in inputs
    )
    out = {
        "method": api.get("method", ""),
        "path": api.get("path", ""),
        "controller": api.get("controller", ""),
        "function": api.get("function", ""),
        "file_path": row.get("_file_path", ""),
        "start_line": row.get("_start_line", ""),
        "end_line": row.get("_end_line", ""),
        "has_auth": auth.get("has_auth_check", False),
        "auth_methods": ";".join(auth.get("auth_methods") or []),
        "parameters": params,
        "risk_tags": ";".join(row.get("risk_tags") or []),
        "service_calls": ";".join(data_flow.get("service_calls") or []),
        "dao_calls": ";".join(data_flow.get("dao_calls") or []),
    }
    if include_source:
        out["source"] = row.get("source", "")
    return out


def write_apis_csv(
    rows: list[dict[str, Any]],
    output_path: Path,
    *,
    include_source: bool = False,
) -> Path:
    output_path = output_path if output_path.suffix.lower() == ".csv" else output_path.with_suffix(".csv")
    fields = CSV_FIELDS_WITH_SOURCE if include_source else CSV_FIELDS
    with output_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow(_row_to_csv_dict(row, include_source=include_source))
    return output_path


def write_apis_json(rows: list[dict[str, Any]], output_path: Path) -> Path:
    output_path = output_path if output_path.suffix.lower() == ".json" else output_path.with_suffix(".json")
    clean = [{k: v for k, v in row.items() if not k.startswith("_")} for row in rows]
    output_path.write_text(json.dumps(clean, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output_path


def route_slug(route: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", route.strip("/"))
    return slug.strip("_")[:80] or "endpoint"