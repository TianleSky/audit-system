"""GitNexus 鉴权调用向上追溯。

从 Phase2a 识别的 auth_primitives 出发，通过 CALLS 图向上查找所有
调用这些鉴权方法的 Controller handler。

多语言支持:
  - Java: 用 @RestController + Mapping 注解过滤
  - PHP: 用 filePath CONTAINS 'Controller' 过滤
  - 通用 fallback: 找所有调用者，与已知 endpoints 交叉匹配

依赖现有基础设施:
  - gitnexus_client.run_cypher(): CLI 封装
  - templates.py 中的图模型约定
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .callsite_verify import (
    NOT_CHECKED,
    SWALLOWS_EXCEPTION,
    VERIFIED_PROPAGATES,
    check_exception_propagation,
    extract_function_body,
    find_callsite,
    read_source_file,
)
from .gitnexus_client import run_cypher

log = logging.getLogger("audit.auth_trace")

# === 多跳 CALLS 链片段 (GitNexus 不支持 *1..3 变长路径语法) ===
# 每个规格: (跳数, MATCH 路径片段, RETURN 追加的中间节点列)
# 中间节点信息供异常传播核验(P1);单 MATCH + 展开写法保持 GitNexus 兼容。
_HOP_SPECS: list[tuple[int, str, str]] = [
    (1, "-[:CodeRelation {type: 'CALLS'}]->(auth:Method)", ""),
    (
        2,
        "-[:CodeRelation {type: 'CALLS'}]->(mid1:Method)-[:CodeRelation {type: 'CALLS'}]->(auth:Method)",
        ", mid1.name AS mid1_name, mid1.filePath AS mid1_file, mid1.startLine AS mid1_line",
    ),
    (
        3,
        "-[:CodeRelation {type: 'CALLS'}]->(mid1:Method)-[:CodeRelation {type: 'CALLS'}]->(mid2:Method)"
        "-[:CodeRelation {type: 'CALLS'}]->(auth:Method)",
        ", mid1.name AS mid1_name, mid1.filePath AS mid1_file, mid1.startLine AS mid1_line"
        ", mid2.name AS mid2_name, mid2.filePath AS mid2_file, mid2.startLine AS mid2_line",
    ),
]

# === Java: 用注解识别 Controller handler ===
TRACE_AUTH_CALLERS_JAVA = """
MATCH (c:Class)-[:CodeRelation {type: 'HAS_METHOD'}]->(caller:Method)%(hop)s
WHERE auth.name IN %(methods)s
  AND (c.content CONTAINS '@RestController' OR c.content CONTAINS '@Controller')
  AND (
    caller.content CONTAINS 'GetMapping'
    OR caller.content CONTAINS 'PostMapping'
    OR caller.content CONTAINS 'PutMapping'
    OR caller.content CONTAINS 'DeleteMapping'
    OR caller.content CONTAINS 'PatchMapping'
    OR caller.content CONTAINS 'RequestMapping'
  )
RETURN DISTINCT
  c.name AS controller,
  caller.name AS function,
  caller.filePath AS file_path,
  caller.startLine AS start_line,
  auth.name AS auth_method%(mid_returns)s
ORDER BY controller, start_line
"""

# === PHP: 用文件路径识别 Controller ===
TRACE_AUTH_CALLERS_PHP = """
MATCH (c:Class)-[:CodeRelation {type: 'HAS_METHOD'}]->(caller:Method)%(hop)s
WHERE auth.name IN %(methods)s
  AND caller.filePath CONTAINS 'Controller'
RETURN DISTINCT
  c.name AS controller,
  caller.name AS function,
  caller.filePath AS file_path,
  caller.startLine AS start_line,
  auth.name AS auth_method%(mid_returns)s
ORDER BY controller, start_line
"""

# === 通用 fallback: 找所有调用者（不过滤 Controller，由调用方交叉匹配 endpoints） ===
TRACE_AUTH_CALLERS_GENERIC = """
MATCH (caller:Method)%(hop)s
WHERE auth.name IN %(methods)s
RETURN DISTINCT
  caller.name AS function,
  caller.filePath AS file_path,
  caller.startLine AS start_line,
  auth.name AS auth_method%(mid_returns)s
LIMIT 500
"""

# === 精确查询: 有 class_name 时避免同名方法误命中 ===
TRACE_AUTH_CALLERS_WITH_CLASS = """
MATCH (ac:Class {name: '%(class_name)s'})-[:CodeRelation {type: 'HAS_METHOD'}]->(auth:Method {name: '%(method_name)s'}),
      (c:Class)-[:CodeRelation {type: 'HAS_METHOD'}]->(caller:Method)%(hop)s
WHERE (c.content CONTAINS '@RestController' OR c.content CONTAINS '@Controller')
  AND (
    caller.content CONTAINS 'GetMapping'
    OR caller.content CONTAINS 'PostMapping'
    OR caller.content CONTAINS 'PutMapping'
    OR caller.content CONTAINS 'DeleteMapping'
    OR caller.content CONTAINS 'PatchMapping'
    OR caller.content CONTAINS 'RequestMapping'
  )
RETURN DISTINCT
  c.name AS controller,
  caller.name AS function,
  caller.filePath AS file_path,
  caller.startLine AS start_line%(mid_returns)s
ORDER BY controller, start_line
"""

# vendor/framework 路径标记 — AI 可能误报 vendor 方法
_VENDOR_MARKERS = ("vendor/", "node_modules/", "site-packages/", "/framework/")


@dataclass
class AuthTraceHit:
    """一条追溯命中(含源码核验结论)。"""

    controller: str
    function: str
    file_path: str
    start_line: int | None
    auth_method: str
    auth_class: str
    is_mandatory: bool
    failure_behavior: str
    hops: int = 1
    call_chain: list[dict] = field(default_factory=list)
    callsite_verified: bool = False       # 1 跳调用点已在函数体内核实
    callsite_line: int | None = None
    intermediate_check: str = ""          # verified_propagates | swallows_exception | not_checked
    intermediate_methods: list[str] = field(default_factory=list)


def _run_multihop(template: str, params: dict, repo_path: str | Path) -> list[dict]:
    """对模板分别执行 1/2/3 跳查询并合并去重(保留跳数与中间节点信息)。

    若所有跳均失败（RuntimeError），向上抛出最后一次的异常，
    以便调用方触发 generic fallback。
    """
    seen: set[tuple] = set()
    merged: list[dict] = []
    last_exc: RuntimeError | None = None
    for hops, hop_fragment, mid_returns in _HOP_SPECS:
        query = template % {**params, "hop": hop_fragment, "mid_returns": mid_returns}
        try:
            rows = run_cypher(query, repo_path=repo_path)
        except RuntimeError as exc:
            last_exc = exc
            continue
        last_exc = None  # 至少有一跳成功
        for row in rows:
            key = (row.get("function"), row.get("file_path"), row.get("auth_method"))
            if key not in seen:
                seen.add(key)
                row["hops"] = hops
                merged.append(row)
    if last_exc is not None and not merged:
        raise last_exc
    return merged


def _escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("'", "\\'")


def _methods_literal(names: list[str]) -> str:
    return "[" + ", ".join(f"'{_escape(n)}'" for n in names) + "]"


def trace_auth_callers(
    repo_path: str | Path,
    auth_primitives: list[dict],
    *,
    lang: str = "java",
    known_endpoints: list[dict] | None = None,
) -> list[AuthTraceHit]:
    """主入口: 对 auth_primitives 执行向上追溯，返回所有命中。

    参数:
        repo_path: 仓库路径
        auth_primitives: Phase2a 输出的 auth_primitives 列表
        lang: 项目语言 ("java" | "php" | "python")，决定 Cypher 过滤策略
        known_endpoints: 已知接口列表（用于 generic fallback 交叉匹配）

    策略:
      1. 有 class_name + lang=java → 精确查询（避免同名误命中）
      2. 无 class_name → 按语言选模板批量查询
      3. 语言模板失败 → generic fallback + endpoints 交叉匹配
    """
    hits: list[AuthTraceHit] = []
    batch_methods: list[str] = []
    batch_prims: dict[str, dict] = {}

    # 过滤 vendor/framework 内置方法
    valid_prims: list[dict] = []
    for prim in auth_primitives:
        fp = str(prim.get("file_path") or "").replace("\\", "/")
        if any(marker in fp for marker in _VENDOR_MARKERS):
            log.info("auth_trace: 跳过 vendor 方法 %s (%s)", prim.get("method_name"), fp)
            continue
        valid_prims.append(prim)
    auth_primitives = valid_prims
    if not auth_primitives:
        return []

    # 选择批量查询模板
    batch_template = {
        "java": TRACE_AUTH_CALLERS_JAVA,
        "php": TRACE_AUTH_CALLERS_PHP,
    }.get(lang, TRACE_AUTH_CALLERS_GENERIC)

    for prim in auth_primitives:
        method_name = str(prim.get("method_name") or "").strip()
        class_name = str(prim.get("class_name") or "").strip()
        if not method_name:
            continue

        # Java 有 class_name 时优先精确查询
        if class_name and lang == "java":
            try:
                rows = _run_multihop(TRACE_AUTH_CALLERS_WITH_CLASS, {
                    "method_name": _escape(method_name),
                    "class_name": _escape(class_name),
                }, repo_path)
                if rows:
                    for row in rows:
                        hit = _make_hit(row, method_name, class_name, prim, repo_path, lang)
                        if hit is not None:
                            hits.append(hit)
                    continue
                # 精确查询无结果(类不在图中), fallback 到 batch
                log.debug("精确查询 %s.%s 返回 0 行, fallback batch", class_name, method_name)
            except RuntimeError as exc:
                log.debug("精确查询失败 %s.%s: %s, fallback batch", class_name, method_name, exc)

        batch_methods.append(method_name)
        batch_prims[method_name] = prim

    if batch_methods:
        methods_lit = _methods_literal(batch_methods)
        try:
            rows = _run_multihop(batch_template, {"methods": methods_lit}, repo_path)
            for row in rows:
                am = str(row.get("auth_method") or "")
                prim = batch_prims.get(am, {})
                hit = _make_hit(row, am, str(prim.get("class_name") or ""), prim, repo_path, lang)
                if hit is not None:
                    hits.append(hit)
        except RuntimeError as exc:
            log.warning("语言模板查询失败, 尝试 generic fallback: %s", exc)
            # generic fallback: 找所有调用者，与 endpoints 交叉匹配
            if known_endpoints and batch_template is not TRACE_AUTH_CALLERS_GENERIC:
                hits.extend(_generic_fallback(
                    repo_path, batch_methods, batch_prims, known_endpoints, lang
                ))

    log.info("auth_trace(%s): %d primitives → %d hits", lang, len(auth_primitives), len(hits))
    return hits


def _generic_fallback(
    repo_path: str | Path,
    methods: list[str],
    prims: dict[str, dict],
    known_endpoints: list[dict],
    lang: str = "java",
) -> list[AuthTraceHit]:
    """通用 fallback: 找所有调用者，与已知 endpoints 交叉匹配。"""
    hits: list[AuthTraceHit] = []
    try:
        rows = _run_multihop(TRACE_AUTH_CALLERS_GENERIC, {"methods": _methods_literal(methods)}, repo_path)
    except RuntimeError as exc:
        log.warning("generic 追溯也失败(非阻断): %s", exc)
        return []

    # 构建 endpoints 的 (file_path, function_name) 索引
    ep_index: dict[tuple[str, str], dict] = {}
    for ep in known_endpoints:
        fp = str(ep.get("file_path") or "").replace("\\", "/")
        fn = str(ep.get("function_name") or "")
        if fp and fn:
            ep_index[(fp, fn)] = ep

    for row in rows:
        fp = str(row.get("file_path") or "").replace("\\", "/")
        fn = str(row.get("function") or "")
        # 只保留在已知 endpoints 中的命中
        if (fp, fn) in ep_index:
            am = str(row.get("auth_method") or "")
            prim = prims.get(am, {})
            ep = ep_index[(fp, fn)]
            hit = AuthTraceHit(
                controller=str(ep.get("controller") or ""),
                function=fn,
                file_path=fp,
                start_line=row.get("start_line"),
                auth_method=am,
                auth_class=str(prim.get("class_name") or ""),
                is_mandatory=bool(prim.get("is_mandatory", True)),
                failure_behavior=str(prim.get("failure_behavior") or "throw"),
                hops=int(row.get("hops") or 1),
            )
            verified = _verify_hit(hit, row, repo_path, lang)
            if verified is not None:
                hits.append(verified)
    return hits


def _intermediates_from_row(row: dict) -> list[tuple[str, str, int | None]]:
    """从查询行提取中间方法 (name, file, line) 列表(按 caller→auth 顺序)。"""
    mids: list[tuple[str, str, int | None]] = []
    for i in (1, 2):
        name = str(row.get(f"mid{i}_name") or "")
        if not name:
            break
        mids.append((name, str(row.get(f"mid{i}_file") or ""), row.get(f"mid{i}_line")))
    return mids


def _verify_hit(
    row_hit: AuthTraceHit,
    row: dict,
    repo_path: str | Path,
    lang: str,
) -> AuthTraceHit | None:
    """对命中做确定性源码核验(P1/P4)。

    1 跳: 核实调用点在 handler 函数体内;不在则丢弃 hit(tokenInfo 案例)。
    2/3 跳: 核验中间方法异常传播;吞异常/无法核验 → is_mandatory=False。
    核验过程任何异常一律保守丢弃,不硬判。
    """
    hit = row_hit
    mids = _intermediates_from_row(row)
    hit.intermediate_methods = [m[0] for m in mids]
    chain = [{"function": hit.function, "file": hit.file_path, "line": hit.start_line}]
    chain.extend({"function": n, "file": f, "line": ln} for n, f, ln in mids)
    chain.append({"function": hit.auth_method, "file": "", "line": None})
    hit.call_chain = chain

    try:
        if hit.hops <= 1:
            source = read_source_file(repo_path, hit.file_path)
            if source is None or not hit.start_line:
                return None  # 无法核实 → 丢弃(不硬判)
            body = extract_function_body(source, int(hit.start_line), lang)
            if body is None:
                return None
            callsite = find_callsite(body[0], body[1], hit.auth_method)
            if callsite is None:
                log.info(
                    "auth_trace: 丢弃 hit %s.%s — %s 调用不在函数体内(同文件邻方法误关联)",
                    hit.controller, hit.function, hit.auth_method,
                )
                return None
            hit.callsite_verified = True
            hit.callsite_line = callsite
            chain[0]["callsite_line"] = callsite
            return hit

        # 间接命中: 从 auth 侧逐级向 caller 核验异常传播
        callee = hit.auth_method
        checks: list[str] = []
        for name, f, ln in reversed(mids):
            if not f or not ln:
                checks.append(NOT_CHECKED)
                continue
            msource = read_source_file(repo_path, f)
            if msource is None:
                checks.append(NOT_CHECKED)
                continue
            mbody = extract_function_body(msource, int(ln), lang)
            if mbody is None:
                checks.append(NOT_CHECKED)
                continue
            checks.append(check_exception_propagation(mbody[0], callee))
            callee = name

        if any(c == SWALLOWS_EXCEPTION for c in checks):
            hit.intermediate_check = SWALLOWS_EXCEPTION
        elif checks and all(c == VERIFIED_PROPAGATES for c in checks):
            hit.intermediate_check = VERIFIED_PROPAGATES
        else:
            hit.intermediate_check = NOT_CHECKED

        if hit.intermediate_check != VERIFIED_PROPAGATES:
            # 吞异常(getIfLogin 案例)或无法核验 → 降级,规则引擎不再判 auth
            hit.is_mandatory = False
        return hit
    except Exception as exc:  # noqa: BLE001 — 核验失败保守丢弃
        log.debug("auth_trace 核验异常(丢弃 hit): %s", exc)
        return None


def _make_hit(
    row: dict,
    method_name: str,
    class_name: str,
    prim: dict,
    repo_path: str | Path,
    lang: str,
) -> AuthTraceHit | None:
    hit = AuthTraceHit(
        controller=str(row.get("controller") or ""),
        function=str(row.get("function") or ""),
        file_path=str(row.get("file_path") or ""),
        start_line=row.get("start_line"),
        auth_method=method_name,
        auth_class=class_name,
        is_mandatory=bool(prim.get("is_mandatory", True)),
        failure_behavior=str(prim.get("failure_behavior") or "throw"),
        hops=int(row.get("hops") or 1),
    )
    return _verify_hit(hit, row, repo_path, lang)
