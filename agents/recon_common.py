"""资产测绘 / 架构审计共享数据结构、解析与入库。"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from db.schemas import AuthEvidence, AuthMethod, FilterConclusion, ParamSpec, validate_jsonb

log = logging.getLogger("audit.recon")

_VALID_AUTH_STATUS = {"auth", "unauth"}


@dataclass
class EndpointData:
    """单个 HTTP 接口(资产测绘产出)。"""

    http_method: str
    path: str
    controller: str = ""
    function_name: str = ""
    file_path: str = ""
    start_line: int | None = None
    end_line: int | None = None
    auth_status: str = "unauth"
    auth_type: str = ""
    auth_methods: list = field(default_factory=list)
    auth_evidence: dict | None = None
    inputs: list = field(default_factory=list)
    outputs: dict | list | None = None
    description: str = ""
    security_annotations: list = field(default_factory=list)


@dataclass
class SecurityProfileData:
    """全局安全画像(架构审计产出)。"""

    auth_framework: str = ""
    auth_mechanism: str = ""
    tech_stack: list = field(default_factory=list)
    has_global_input_filter: bool = False
    has_global_output_filter: bool = False
    input_filter_conclusion: dict | None = None
    output_filter_conclusion: dict | None = None
    summary: str = ""
    auth_methods: dict = field(default_factory=dict)


def _extract_json(raw: Any) -> Any:
    """从字符串/已解析对象中提取首个 JSON 值(dict 或 list)。失败返回 None。"""
    if raw is None:
        return None
    if isinstance(raw, (dict, list)):
        return raw
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if s.startswith("```"):
        s = re.sub(r"^```(?:json)?\s*", "", s)
        s = re.sub(r"\s*```$", "", s).strip()
    try:
        return json.loads(s)
    except (json.JSONDecodeError, ValueError):
        pass
    arr_idx = s.find("[")
    obj_idx = s.find("{")
    if arr_idx != -1 and (obj_idx == -1 or arr_idx < obj_idx):
        sub = s[arr_idx : s.rfind("]") + 1]
        try:
            return json.loads(sub)
        except (json.JSONDecodeError, ValueError):
            pass
    if obj_idx != -1:
        sub = s[obj_idx : s.rfind("}") + 1]
        try:
            return json.loads(sub)
        except (json.JSONDecodeError, ValueError):
            pass
    return None


def _norm_auth_status(value: Any) -> str:
    s = str(value or "").strip().lower()
    return s if s in _VALID_AUTH_STATUS else "unauth"


def _first(item: dict, *keys, default: Any = None) -> Any:
    for k in keys:
        v = item.get(k)
        if v not in (None, ""):
            return v
    return default


def parse_endpoints_from_route_map(data: Any) -> list[EndpointData]:
    """解析 route_map 工具/GitNexus 的接口列表为 EndpointData。"""
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except (json.JSONDecodeError, ValueError):
            return []
    if not isinstance(data, list):
        return []

    eps: list[EndpointData] = []
    for item in data:
        if not isinstance(item, dict):
            continue

        # GitNexus Security IR 的接口身份位于 api 子对象。
        api = item.get("api") if isinstance(item.get("api"), dict) else {}

        # 扁平结构优先；没有时读取嵌套 api。
        path = _first(item, "path", "url") or _first(api, "path", "url")
        if not path:
            continue

        method = str(
            _first(item, "method", "http_method")
            or _first(api, "method", "http_method", default="GET")
        ).upper()

        # GitNexus 导出的源码位置使用下划线内部字段。
        start_line = _first(
            item, "start_line", "startLine", "line", "_start_line"
        )
        end_line = _first(item, "end_line", "endLine", "_end_line")

        eps.append(
            EndpointData(
                http_method=method,
                path=str(path),
                controller=str(
                    _first(item, "controller", "class", "controller_class")
                    or _first(
                        api,
                        "controller",
                        "class",
                        "controller_class",
                        default="",
                    )
                    or ""
                ),
                function_name=str(
                    _first(item, "function", "function_name", "method_name")
                    or _first(
                        api,
                        "function",
                        "function_name",
                        "method_name",
                        default="",
                    )
                    or ""
                ),
                file_path=str(
                    _first(
                        item,
                        "file_path",
                        "filePath",
                        "file",
                        "_file_path",
                        default="",
                    )
                    or ""
                ),
                start_line=(
                    int(start_line) if start_line not in (None, "") else None
                ),
                end_line=(
                    int(end_line) if end_line not in (None, "") else None
                ),
                inputs=item.get("inputs") or [],
                description=str(
                    _first(item, "description")
                    or _first(api, "description", default="")
                    or ""
                ),
                security_annotations=(
                    item.get("security_annotations") or []
                ),
            )
        )

    return eps


def parse_auth_results(output: Any) -> list[dict]:
    """解析 LLM 接口级鉴权判定为 dict 列表。auth_status 非法降级为 unauth。"""
    data = _extract_json(output)
    if data is None:
        return []
    if isinstance(data, dict):
        items = [data]
    elif isinstance(data, list):
        items = data
    else:
        return []
    results: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        item = dict(item)
        item["auth_status"] = _norm_auth_status(item.get("auth_status"))
        auth_description = str(
            item.get("auth_description") or item.get("auth_desc") or ""
        ).strip()
        if auth_description:
            evidence = item.get("auth_evidence")
            if not isinstance(evidence, dict):
                evidence = {}
            evidence["auth_description"] = auth_description[:160]
            item["auth_evidence"] = evidence
        results.append(item)
    return results


def merge_auth_into_endpoints(
    endpoints: list[EndpointData], auth_results: list[dict]
) -> list[EndpointData]:
    """把接口级鉴权判定合并回 endpoints(按 method+path 匹配)。无匹配保持 unauth。"""
    lookup: dict[tuple[str, str], dict] = {}
    for a in auth_results or []:
        if not isinstance(a, dict):
            continue
        m = str(a.get("method") or a.get("http_method") or "").upper()
        p = a.get("path") or a.get("url") or ""
        if m and p:
            lookup[(m, str(p))] = a
    for ep in endpoints:
        a = lookup.get((ep.http_method.upper(), ep.path))
        if not a:
            continue
        if a.get("auth_status"):
            ep.auth_status = _norm_auth_status(a["auth_status"])
        if a.get("auth_type") is not None:
            ep.auth_type = a.get("auth_type") or ""
        if a.get("auth_methods"):
            ep.auth_methods = a["auth_methods"]
        if a.get("auth_evidence"):
            ep.auth_evidence = a["auth_evidence"]
        auth_description = str(
            a.get("auth_description") or a.get("auth_desc") or ""
        ).strip()
        if auth_description:
            evidence = ep.auth_evidence if isinstance(ep.auth_evidence, dict) else {}
            evidence["auth_description"] = auth_description[:160]
            ep.auth_evidence = evidence
    return endpoints


def build_auth_inventory(scan: dict | None) -> dict:
    """从 phase2a 扫描结果提炼鉴权清单(供落库与后续 H5.4 消费)。缺字段兖底为空列表/False。"""
    scan = scan or {}
    return {
        "auth_methods_found": scan.get("auth_methods_found") or [],
        "auth_annotations": scan.get("auth_annotations") or [],
        "url_coverage": scan.get("url_coverage") or [],
        "method_security_enabled": bool(scan.get("method_security_enabled", False)),
        "auth_primitives": scan.get("auth_primitives") or [],
    }


# conclusion 存疑措辞:命中即不得 is_effective=true(P5)
_DOUBTFUL_RE = re.compile(r"无法确认|存疑|不确定|未能确认|无法判断|疑似|待确认")


def validate_auth_scan(scan: dict | None, task_id: str | None = None) -> dict | None:
    """结构化校验 phase2a 扫描结果,强制降级自相矛盾项(P5)。

    规则:
      1. auth_methods_found 中 conclusion/evidence 含存疑措辞但 is_effective=true → 强制 false;
      2. url_coverage 中 is_effective=true 但 protect_patterns 为空 → 强制 false。
    每次强制降级经 record_persistence_issue 留痕(stage=phase2a_validate)。
    就地修改并返回 scan;非 dict 原样返回。
    """
    if not isinstance(scan, dict):
        return scan
    from core.quality_issues import record_persistence_issue

    methods = scan.get("auth_methods_found")
    if isinstance(methods, list):
        for idx, m in enumerate(methods):
            if not isinstance(m, dict):
                continue
            if m.get("is_effective") is True and _DOUBTFUL_RE.search(
                str(m.get("conclusion") or "") + str(m.get("evidence") or "")
            ):
                m["is_effective"] = False
                m["ineffective_reason"] = (
                    str(m.get("ineffective_reason") or "").strip()
                    + " [phase2a_validate] conclusion 存疑,强制降级为未确认生效"
                ).strip()
                record_persistence_issue(
                    task_id,
                    "phase2a_validate",
                    f"auth_methods_found[{idx}]",
                    f"conclusion 存疑但 is_effective=true,已强制降级: {str(m.get('conclusion') or '')[:120]}",
                )

    coverage = scan.get("url_coverage")
    if isinstance(coverage, list):
        for idx, c in enumerate(coverage):
            if not isinstance(c, dict):
                continue
            if c.get("is_effective") is True and not (c.get("protect_patterns") or []):
                c["is_effective"] = False
                c["ineffective_reason"] = (
                    str(c.get("ineffective_reason") or "").strip()
                    + " [phase2a_validate] protect_patterns 为空,无法证明覆盖范围"
                ).strip()
                record_persistence_issue(
                    task_id,
                    "phase2a_validate",
                    f"url_coverage[{idx}]",
                    f"mechanism={c.get('mechanism')} is_effective=true 但 protect_patterns 为空,已强制降级",
                )
    return scan


def parse_security_profile(output: Any) -> SecurityProfileData | None:
    """解析 LLM 全局安全画像 JSON。非 dict 返回 None。"""
    data = _extract_json(output)
    if not isinstance(data, dict):
        return None
    tech_stack = data.get("tech_stack")
    if not isinstance(tech_stack, list):
        tech_stack = []
    ifc = data.get("input_filter_conclusion")
    ofc = data.get("output_filter_conclusion")
    return SecurityProfileData(
        auth_framework=str(data.get("auth_framework") or ""),
        auth_mechanism=str(data.get("auth_mechanism") or ""),
        tech_stack=tech_stack,
        has_global_input_filter=bool(data.get("has_global_input_filter", False)),
        has_global_output_filter=bool(data.get("has_global_output_filter", False)),
        input_filter_conclusion=ifc if isinstance(ifc, dict) else None,
        output_filter_conclusion=ofc if isinstance(ofc, dict) else None,
        summary=str(data.get("summary") or ""),
    )


def merge_endpoints(
    existing: list[EndpointData], new: list[EndpointData]
) -> list[EndpointData]:
    """按 (http_method.upper(), path) 去重合并接口列表。"""
    seen = {(ep.http_method.upper(), ep.path) for ep in existing}
    out = list(existing)
    for ep in new:
        key = (ep.http_method.upper(), ep.path)
        if key not in seen:
            out.append(ep)
            seen.add(key)
    return out


def dicts_to_endpoints(dicts: list[dict]) -> list[EndpointData]:
    """endpoints dict → EndpointData(续跑/调度层回填)。"""
    out: list[EndpointData] = []
    for ep in dicts:
        out.append(
            EndpointData(
                http_method=ep.get("http_method", ""),
                path=ep.get("path", ""),
                controller=ep.get("controller", ""),
                function_name=ep.get("function_name", ""),
                file_path=ep.get("file_path", ""),
                start_line=ep.get("start_line"),
                end_line=ep.get("end_line"),
                auth_status=_norm_auth_status(ep.get("auth_status")),
                auth_type=ep.get("auth_type", ""),
                auth_methods=ep.get("auth_methods") or [],
                auth_evidence=ep.get("auth_evidence"),
                inputs=ep.get("inputs") or [],
                outputs=ep.get("outputs"),
                description=ep.get("description", ""),
                security_annotations=ep.get("security_annotations") or [],
            )
        )
    return out


def _dump_auth_methods(raw: Any) -> str:
    if not raw:
        return "[]"
    out: list[dict] = []
    for item in raw:
        m = validate_jsonb(AuthMethod, item)
        if m is None:
            continue
        out.append(m.model_dump(exclude_defaults=True))
    return json.dumps(out, ensure_ascii=False)


def _dump_auth_evidence(raw: Any) -> str | None:
    if raw is None:
        return None
    m = validate_jsonb(AuthEvidence, raw)
    if m is None:
        return None
    return json.dumps(m.model_dump(exclude_defaults=True), ensure_ascii=False)


def _dump_inputs(raw: Any) -> str:
    if not raw:
        return "[]"
    out: list[dict] = []
    for item in raw:
        m = validate_jsonb(ParamSpec, item)
        if m is None:
            continue
        out.append(m.model_dump(exclude_defaults=True))
    return json.dumps(out, ensure_ascii=False)


def _dump_security_annotations(raw: Any) -> str:
    if not raw:
        return "[]"
    return json.dumps(raw, ensure_ascii=False)


def _dump_filter_conclusion(raw: Any) -> str | None:
    if raw is None:
        return None
    m = validate_jsonb(FilterConclusion, raw)
    if m is None:
        return None
    return json.dumps(m.model_dump(exclude_defaults=True), ensure_ascii=False)


def _dump_json(raw: Any) -> str | None:
    if raw is None:
        return None
    try:
        return json.dumps(raw, ensure_ascii=False)
    except (TypeError, ValueError):
        return None


def endpoint_to_params(task_id: str, ep: EndpointData) -> dict[str, Any]:
    """EndpointData → endpoints upsert 参数(jsonb 字段经 pydantic 校验后序列化)。"""
    return {
        "task_id": task_id,
        "http_method": ep.http_method,
        "path": ep.path,
        "controller": ep.controller or "",
        "function_name": ep.function_name or "",
        "file_path": ep.file_path or "",
        "start_line": ep.start_line,
        "end_line": ep.end_line,
        "auth_status": _norm_auth_status(ep.auth_status),
        "auth_type": ep.auth_type or "",
        "auth_methods": _dump_auth_methods(ep.auth_methods),
        "auth_evidence": _dump_auth_evidence(ep.auth_evidence),
        "inputs": _dump_inputs(ep.inputs),
        "outputs": _dump_json(ep.outputs),
        "description": ep.description or "",
        "security_annotations": _dump_security_annotations(ep.security_annotations),
    }


def endpoint_discovery_to_params(task_id: str, ep: EndpointData) -> dict[str, Any]:
    """资产测绘专用:仅发现字段,不写 auth_*。"""
    return {
        "task_id": task_id,
        "http_method": ep.http_method,
        "path": ep.path,
        "controller": ep.controller or "",
        "function_name": ep.function_name or "",
        "file_path": ep.file_path or "",
        "start_line": ep.start_line,
        "end_line": ep.end_line,
        "description": ep.description or "",
        "security_annotations": _dump_security_annotations(ep.security_annotations),
    }


def profile_to_params(task_id: str, sp: SecurityProfileData) -> dict[str, Any]:
    """SecurityProfileData → security_profile upsert 参数。"""
    return {
        "task_id": task_id,
        "auth_framework": sp.auth_framework or "",
        "auth_mechanism": sp.auth_mechanism or "",
        "tech_stack": json.dumps(sp.tech_stack or [], ensure_ascii=False),
        "has_global_input_filter": bool(sp.has_global_input_filter),
        "has_global_output_filter": bool(sp.has_global_output_filter),
        "input_filter_conclusion": _dump_filter_conclusion(sp.input_filter_conclusion),
        "output_filter_conclusion": _dump_filter_conclusion(sp.output_filter_conclusion),
        "summary": sp.summary or "",
        "auth_methods": json.dumps(sp.auth_methods or {}, ensure_ascii=False),
    }


def endpoint_upsert_sql() -> str:
    """endpoints 全量 upsert(含鉴权字段)。"""
    return """
    INSERT INTO endpoints (
        task_id, http_method, path, controller, function_name, file_path,
        start_line, end_line, auth_status, auth_type, auth_methods,
        auth_evidence, inputs, outputs, description, security_annotations
    ) VALUES (
        :task_id, :http_method, :path, :controller, :function_name, :file_path,
        :start_line, :end_line, :auth_status, :auth_type, :auth_methods,
        :auth_evidence, :inputs, :outputs, :description, :security_annotations
    )
    ON CONFLICT (task_id, http_method, path) DO UPDATE SET
        controller = EXCLUDED.controller,
        function_name = EXCLUDED.function_name,
        file_path = EXCLUDED.file_path,
        start_line = EXCLUDED.start_line,
        end_line = EXCLUDED.end_line,
        auth_status = EXCLUDED.auth_status,
        auth_type = EXCLUDED.auth_type,
        auth_methods = EXCLUDED.auth_methods,
        auth_evidence = EXCLUDED.auth_evidence,
        inputs = EXCLUDED.inputs,
        outputs = EXCLUDED.outputs,
        description = EXCLUDED.description,
        security_annotations = EXCLUDED.security_annotations
    RETURNING id
    """


def endpoint_discovery_upsert_sql() -> str:
    """资产测绘专用 upsert:仅更新发现字段,不覆盖 auth_*。"""
    return """
    INSERT INTO endpoints (
        task_id, http_method, path, controller, function_name, file_path,
        start_line, end_line, description, security_annotations
    ) VALUES (
        :task_id, :http_method, :path, :controller, :function_name, :file_path,
        :start_line, :end_line, :description, :security_annotations
    )
    ON CONFLICT (task_id, http_method, path) DO UPDATE SET
        controller = EXCLUDED.controller,
        function_name = EXCLUDED.function_name,
        file_path = EXCLUDED.file_path,
        start_line = EXCLUDED.start_line,
        end_line = EXCLUDED.end_line,
        description = EXCLUDED.description,
        security_annotations = EXCLUDED.security_annotations
    RETURNING id
    """


def security_profile_upsert_sql() -> str:
    """security_profile upsert SQL(UNIQUE(task_id) 去重)。"""
    return """
    INSERT INTO security_profile (
        task_id, auth_framework, auth_mechanism, tech_stack,
        has_global_input_filter, has_global_output_filter,
        input_filter_conclusion, output_filter_conclusion, summary, auth_methods
    ) VALUES (
        :task_id, :auth_framework, :auth_mechanism, :tech_stack,
        :has_global_input_filter, :has_global_output_filter,
        :input_filter_conclusion, :output_filter_conclusion, :summary, :auth_methods
    )
    ON CONFLICT (task_id) DO UPDATE SET
        auth_framework = EXCLUDED.auth_framework,
        auth_mechanism = EXCLUDED.auth_mechanism,
        tech_stack = EXCLUDED.tech_stack,
        has_global_input_filter = EXCLUDED.has_global_input_filter,
        has_global_output_filter = EXCLUDED.has_global_output_filter,
        input_filter_conclusion = EXCLUDED.input_filter_conclusion,
        output_filter_conclusion = EXCLUDED.output_filter_conclusion,
        summary = EXCLUDED.summary,
        auth_methods = EXCLUDED.auth_methods
    """


async def persist_discovery_endpoints(
    task_id: str, endpoints: list[EndpointData]
) -> dict[tuple[str, str], int]:
    """资产测绘批量 upsert(仅发现字段)。返回 (http_method_upper, path) -> DB id。"""
    id_map: dict[tuple[str, str], int] = {}
    if not endpoints:
        return id_map
    try:
        from db.session import session_scope
        from sqlalchemy import text

        sql = text(endpoint_discovery_upsert_sql())
        async with session_scope() as session:
            for ep in endpoints:
                params = endpoint_discovery_to_params(task_id, ep)
                row = (await session.execute(sql, params)).first()
                if row:
                    id_map[(ep.http_method.upper(), ep.path)] = row[0]
        log.info("endpoints 发现字段入库: %d 个 (task=%s)", len(endpoints), task_id)
    except Exception as exc:  # noqa: BLE001 — 非阻塞
        log.warning("endpoints 发现字段入库失败(非阻塞): %s", exc)
        from core.quality_issues import record_persistence_issue
        record_persistence_issue(
            task_id, "persist_discovery_endpoints", f"{len(endpoints)} endpoints", str(exc),
        )
    return id_map


async def persist_endpoints(
    task_id: str, endpoints: list[EndpointData]
) -> dict[tuple[str, str], int]:
    """endpoints 批量 upsert(含鉴权字段)。返回 (http_method_upper, path) -> DB id。"""
    id_map: dict[tuple[str, str], int] = {}
    if not endpoints:
        return id_map
    try:
        from db.session import session_scope
        from sqlalchemy import text

        sql = text(endpoint_upsert_sql())
        async with session_scope() as session:
            for ep in endpoints:
                params = endpoint_to_params(task_id, ep)
                row = (await session.execute(sql, params)).first()
                if row:
                    id_map[(ep.http_method.upper(), ep.path)] = row[0]
        log.info("endpoints 入库: %d 个 (task=%s)", len(endpoints), task_id)
    except Exception as exc:  # noqa: BLE001 — 非阻塞
        log.warning("endpoints 入库失败(非阻塞): %s", exc)
        from core.quality_issues import record_persistence_issue
        record_persistence_issue(
            task_id, "persist_endpoints", f"{len(endpoints)} endpoints", str(exc),
        )
    return id_map


async def persist_security_profile(task_id: str, sp: SecurityProfileData | None) -> None:
    """security_profile upsert。DB 不可用或失败时非阻塞。"""
    if sp is None:
        return
    try:
        from db.session import session_scope
        from sqlalchemy import text

        sql = text(security_profile_upsert_sql())
        params = profile_to_params(task_id, sp)
        async with session_scope() as session:
            await session.execute(sql, params)
        log.info("security_profile 入库 (task=%s)", task_id)
    except Exception as exc:  # noqa: BLE001 — 非阻塞
        log.warning("security_profile 入库失败(非阻塞): %s", exc)
        from core.quality_issues import record_persistence_issue
        record_persistence_issue(task_id, "persist_security_profile", f"task={task_id}", str(exc))
