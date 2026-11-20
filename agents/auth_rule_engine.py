"""确定性鉴权规则引擎(H5.4):纯函数,无 DB/LLM 依赖。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_VALID_AUTH_STATUS = frozenset({"auth", "unauth"})


def ant_match(path: str, pattern: str) -> bool:
    """Ant 风格路径匹配:``?`` 单字符、``*`` 单段、``**`` 跨段。异常返回 False。"""
    try:
        if path is None or pattern is None:
            return False
        path = str(path)
        pattern = str(pattern)
        if path == pattern:
            return True
        regex = _ant_pattern_to_regex(pattern)
        return bool(re.fullmatch(regex, path))
    except Exception:
        return False


def _ant_pattern_to_regex(pattern: str) -> str:
    parts: list[str] = ["^"]
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*" and i + 1 < len(pattern) and pattern[i + 1] == "*":
            parts.append(".*")
            i += 2
        elif ch == "*":
            parts.append("[^/]*")
            i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        elif ch in ".+()[]{}^$|\\":
            parts.append("\\" + ch)
            i += 1
        else:
            parts.append(ch)
            i += 1
    parts.append("$")
    return "".join(parts)


# ── 模式归一化(Fix B)──


def _normalize_pattern(raw: Any) -> tuple[str, str] | None:
    """归一化 URL 模式 -> (method, path_pattern)。

    处理 phase2a LLM 吐出的脏格式:
    - "GET:/api/**"  -> ("GET", "/api/**")     拆 METHOD: 前缀
    - "POST:/files"  -> ("POST", "/files")
    - "fonts/**"     -> ("", "/fonts/**")       补前导 /
    - "/api/**"      -> ("", "/api/**")         无 METHOD 前缀,通配所有 method
    - {"method":"GET","path":"/api/**"} -> 同上  支持结构化格式

    返回 (method_upper_or_empty, path_with_leading_slash) 或 None(空值/无效)。
    """
    if raw is None:
        return None

    # 结构化格式 {"method": "...", "path": "..."}
    if isinstance(raw, dict):
        method = str(raw.get("method") or raw.get("http_method") or "").strip().upper()
        path = str(raw.get("path") or raw.get("pattern") or raw.get("url") or "").strip()
    else:
        s = str(raw).strip()
        if not s:
            return None
        # 拆 METHOD: 前缀 (GET:/path, POST:/path, etc.)
        method = ""
        m = re.match(r"^([A-Z]+)\s*:\s*(.*)$", s)
        if m:
            method = m.group(1).strip().upper()
            s = m.group(2).strip()
        path = s

    if not path:
        return None
    # 补前导 /
    if not path.startswith("/"):
        path = "/" + path
    return (method, path)


def _method_matches(endpoint_method: str, pattern_method: str) -> bool:
    """接口的 HTTP method 是否匹配模式的 method 约束。

    - pattern_method 为空 -> 通配所有 method -> True
    - 否则大小写不敏感比较
    """
    if not pattern_method:
        return True
    return endpoint_method.strip().upper() == pattern_method.strip().upper()


@dataclass
class AuthDecision:
    auth_status: str
    auth_type: str
    matched_by: str
    evidence: dict = field(default_factory=dict)
    fake_lock: bool = False
    fake_lock_reason: str = ""
    confident: bool = False
    source: str = ""                      # 判定来源(decision_source 落库)
    auth_methods: list = field(default_factory=list)  # 引擎直接给出的生效机制


def _build_annotation_indexes(
    inventory: dict,
) -> tuple[set[str], set[str], dict[str, str]]:
    """归纳有效/无效鉴权注解名及无效原因。"""
    effective: set[str] = set()
    ineffective: set[str] = set()
    ineffective_reasons: dict[str, str] = {}

    for entry in inventory.get("auth_annotations") or []:
        if not isinstance(entry, dict):
            continue
        names = entry.get("annotation_names") or []
        if not isinstance(names, list):
            continue
        is_effective = bool(entry.get("is_effective"))
        reason = str(entry.get("ineffective_reason") or "").strip()
        for raw_name in names:
            if not raw_name:
                continue
            name = str(raw_name)
            if is_effective:
                effective.add(name)
                ineffective.discard(name)
                ineffective_reasons.pop(name, None)
            else:
                if name not in effective:
                    ineffective.add(name)
                    if reason and name not in ineffective_reasons:
                        ineffective_reasons[name] = reason

    return effective, ineffective, ineffective_reasons


def _annotation_names_by_level(annotations: list, level: str) -> set[str]:
    names: set[str] = set()
    for ann in annotations or []:
        if not isinstance(ann, dict):
            continue
        if str(ann.get("level") or "") != level:
            continue
        name = ann.get("name")
        if name:
            names.add(str(name))
    return names


def _known_auth_names(method_names: set[str], class_names: set[str], known: set[str]) -> set[str]:
    return (method_names | class_names) & known


def _pick_effective_annotation(
    method_names: set[str],
    class_names: set[str],
    effective_names: set[str],
) -> tuple[str, str, dict] | None:
    """方法级优先于类级。返回 (name, level, evidence_fragment)。"""
    method_hits = sorted(method_names & effective_names)
    if method_hits:
        name = method_hits[0]
        return name, "method", {"annotation": name, "level": "method", "is_effective": True}
    class_hits = sorted(class_names & effective_names)
    if class_hits:
        name = class_hits[0]
        return name, "class", {"annotation": name, "level": "class", "is_effective": True}
    return None


def _pick_ineffective_annotation(
    method_names: set[str],
    class_names: set[str],
    ineffective_names: set[str],
    ineffective_reasons: dict[str, str],
) -> tuple[str, str, str, dict] | None:
    """方法级优先于类级。返回 (name, level, reason, evidence_fragment)。"""
    method_hits = sorted(method_names & ineffective_names)
    if method_hits:
        name = method_hits[0]
        reason = ineffective_reasons.get(name) or "鉴权注解未生效"
        return name, "method", reason, {"annotation": name, "level": "method", "is_effective": False}
    class_hits = sorted(class_names & ineffective_names)
    if class_hits:
        name = class_hits[0]
        reason = ineffective_reasons.get(name) or "鉴权注解未生效"
        return name, "class", reason, {"annotation": name, "level": "class", "is_effective": False}
    return None


def _specificity(pattern: str) -> tuple[int, int]:
    """计算 URL 模式的具体度。

    返回 (-has_double_star, non_wildcard_char_count),max() 取最大即最具体:
    - /registration  -> (0, 13)  最具体(无 ** ,字符多)
    - /css/**        -> (-1, 4)  有 ** 但有前缀
    - /**            -> (-1, 1)  最宽泛
    """
    has_double_star = 1 if "**" in pattern else 0
    non_wildcard = sum(1 for ch in pattern if ch not in "*?")
    return (-has_double_star, non_wildcard)


def _collect_url_signals(
    path: str, method: str, url_coverage: list,
) -> list[dict]:
    """收集所有生效机制对 (path, method) 的 URL 信号。

    每条信号: {"conclusion": "auth"|"unauth", "specificity": tuple,
               "mechanism": str, "pattern": str}

    同机制内白名单优先:若该机制白名单命中,不产出该机制的 auth 信号。
    """
    signals: list[dict] = []
    for entry in url_coverage or []:
        if not isinstance(entry, dict) or not entry.get("is_effective"):
            continue
        mechanism = str(entry.get("mechanism") or "unknown")
        protect_patterns = entry.get("protect_patterns") or []
        whitelist_patterns = entry.get("whitelist_patterns") or []
        if not isinstance(protect_patterns, list):
            protect_patterns = []
        if not isinstance(whitelist_patterns, list):
            whitelist_patterns = []

        # 同机制白名单匹配(归一化 + method 过滤)
        wl_matched = False
        for raw_wl in whitelist_patterns:
            norm = _normalize_pattern(raw_wl)
            if norm is None:
                continue
            wl_method, wl_pat = norm
            if _method_matches(method, wl_method) and ant_match(path, wl_pat):
                signals.append({
                    "conclusion": "unauth",
                    "specificity": _specificity(wl_pat),
                    "mechanism": mechanism,
                    "pattern": wl_pat,
                })
                wl_matched = True

        # 同机制 protect:仅当该机制白名单未命中时才产出 auth 信号
        if not wl_matched:
            for raw_pat in protect_patterns:
                norm = _normalize_pattern(raw_pat)
                if norm is None:
                    continue
                p_method, pat = norm
                if _method_matches(method, p_method) and ant_match(path, pat):
                    signals.append({
                        "conclusion": "auth",
                        "specificity": _specificity(pat),
                        "mechanism": mechanism,
                        "pattern": pat,
                    })

    return signals


def _decide_url_auth(
    path: str, method: str, url_coverage: list,
) -> AuthDecision | None:
    """按具体度排序裁决 URL 信号。

    返回:
    - None: 无 URL 规则命中(交后续注解逻辑)
    - AuthDecision(confident=True): 最具体信号一致 -> auth 或 unauth
    - AuthDecision(confident=False): 同具体度冲突 -> unauth(交 phase2b LLM)
    """
    signals = _collect_url_signals(path, method, url_coverage)
    if not signals:
        return None

    top_spec = max(sig["specificity"] for sig in signals)
    top_signals = [sig for sig in signals if sig["specificity"] == top_spec]
    top_conclusions = {sig["conclusion"] for sig in top_signals}

    if len(top_conclusions) == 1:
        conclusion = top_conclusions.pop()
        sig = top_signals[0]
        auth_type = "URL规则" if conclusion == "auth" else "无鉴权"
        return AuthDecision(
            auth_status=conclusion,
            auth_type=auth_type,
            matched_by=f"URL{conclusion}机制 {sig['mechanism']} 命中 {sig['pattern']}",
            evidence={
                "mechanism": sig["mechanism"],
                "pattern": sig["pattern"],
                "match_type": "protect" if conclusion == "auth" else "whitelist_unauth",
                "is_effective": True,
                "specificity": list(top_spec),
                "all_signals": len(signals),
            },
            confident=True,
            source="rule_engine_url",
        )

    # 同具体度冲突 -> unauth(保守判定)
    return AuthDecision(
        auth_status="unauth",
        auth_type="",
        matched_by=f"URL信号具体度冲突({len(top_signals)}条同具体度,结论={top_conclusions})",
        evidence={
            "path": path,
            "conflicting_signals": [
                {"conclusion": s["conclusion"], "mechanism": s["mechanism"],
                 "pattern": s["pattern"], "specificity": list(s["specificity"])}
                for s in top_signals
            ],
        },
        confident=False,
        source="rule_engine_url",
    )


def _method_has_known_auth(method_names: set[str], known_names: set[str]) -> bool:
    return bool(method_names & known_names)


def decide_endpoint_auth(endpoint: dict, inventory: dict, hit_index: dict | None = None) -> AuthDecision:
    """对单个接口做确定性鉴权判定。含糊一律 unauth,不乐观判 auth。"""
    inventory = inventory or {}
    path = str(endpoint.get("path") or "")
    method = str(endpoint.get("http_method") or "").strip().upper()
    annotations = endpoint.get("security_annotations") or []
    url_coverage = inventory.get("url_coverage") or []

    effective_names, ineffective_names, ineffective_reasons = _build_annotation_indexes(inventory)
    known_names = effective_names | ineffective_names

    method_names = _annotation_names_by_level(annotations, "method")
    class_names = _annotation_names_by_level(annotations, "class")

    # 1a) 有效鉴权注解 -> auth(方法级优先,且方法级已知注解覆盖类级)
    if _method_has_known_auth(method_names, known_names):
        effective_hit = _pick_effective_annotation(method_names, set(), effective_names)
        if effective_hit:
            name, level, evidence = effective_hit
            return AuthDecision(
                auth_status="auth",
                auth_type="注解",
                matched_by=f"{level}级有效鉴权注解 {name}",
                evidence=evidence,
                confident=True,
                source="rule_engine_annotation",
            )
    else:
        effective_hit = _pick_effective_annotation(set(), class_names, effective_names)
        if effective_hit:
            name, level, evidence = effective_hit
            return AuthDecision(
                auth_status="auth",
                auth_type="注解",
                matched_by=f"{level}级有效鉴权注解 {name}",
                evidence=evidence,
                confident=True,
                source="rule_engine_annotation",
            )

    url_decision = _decide_url_auth(path, method, url_coverage)
    if url_decision is not None:
        return url_decision

    # === GitNexus 调用图追溯匹配(分叉: 直接/间接/未核验) ===
    if hit_index:
        ctrl = str(endpoint.get("controller") or "")
        func = str(endpoint.get("function_name") or "")
        hit = hit_index.get((ctrl, func))
        if hit is not None:
            trace_evidence = {
                "source": "gitnexus_calls",
                "auth_method": hit.auth_method,
                "auth_class": hit.auth_class,
                "failure_behavior": hit.failure_behavior,
                "handler_file": hit.file_path,
                "handler_line": hit.start_line,
                "hops": getattr(hit, "hops", 1),
                "call_chain": list(getattr(hit, "call_chain", []) or []),
                "callsite_line": getattr(hit, "callsite_line", None),
                "intermediate_check": getattr(hit, "intermediate_check", "") or "",
            }
            callsite_verified = bool(getattr(hit, "callsite_verified", False))
            intermediate_check = str(getattr(hit, "intermediate_check", "") or "")
            location = hit.file_path + (f":{hit.callsite_line}" if getattr(hit, "callsite_line", None) else "")

            if hit.is_mandatory and callsite_verified:
                # 1 跳且调用点已在函数体内核实 → 直接判 auth
                return AuthDecision(
                    auth_status="auth",
                    auth_type="源码调用鉴权-直接",
                    matched_by=f"handler 直接调用强制鉴权方法 {hit.auth_class}.{hit.auth_method} (调用点已核实)",
                    evidence=trace_evidence,
                    confident=True,
                    source="rule_engine_trace_direct",
                    auth_methods=[{"type": "source_call", "location": location}],
                )
            if hit.is_mandatory and intermediate_check == "verified_propagates":
                # 间接链且中间方法异常传播已核实 → 判 auth
                return AuthDecision(
                    auth_status="auth",
                    auth_type="源码调用鉴权-间接",
                    matched_by=(
                        f"handler 经 {' -> '.join(getattr(hit, 'intermediate_methods', []) or [])} "
                        f"间接调用强制鉴权方法 {hit.auth_class}.{hit.auth_method} (异常传播已核实)"
                    ),
                    evidence=trace_evidence,
                    confident=True,
                    source="rule_engine_trace_indirect",
                    auth_methods=[{"type": "source_call_indirect", "location": location}],
                )
            if hit.is_mandatory:
                # 有追溯命中但未经源码核验(not_checked) → 不硬判 auth,
                # 降级 confident=False 交 phase2b LLM 复核(附 hit 上下文,默认 unauth 语义)
                return AuthDecision(
                    auth_status="unauth",
                    auth_type="",
                    matched_by=(
                        f"调用图命中 {hit.auth_class}.{hit.auth_method} 但源码未核验"
                        f"(hops={trace_evidence['hops']}, intermediate_check={intermediate_check or 'n/a'}),待 LLM 复核"
                    ),
                    evidence=trace_evidence,
                    confident=False,
                    source="rule_engine_trace_unverified",
                )
            # is_mandatory=False(吞异常降级等) → 保守不判 auth,附上下文交 LLM
            return AuthDecision(
                auth_status="unauth",
                auth_type="",
                matched_by=(
                    f"调用图命中 {hit.auth_class}.{hit.auth_method} 但非强制鉴权"
                    f"(intermediate_check={intermediate_check or 'n/a'})"
                ),
                evidence=trace_evidence,
                confident=False,
                source="rule_engine_trace_unverified",
            )

    # 2) 假锁 -> unauth + fake_lock(方法级已知注解同样覆盖类级)
    if _method_has_known_auth(method_names, known_names):
        ineffective_hit = _pick_ineffective_annotation(
            method_names, set(), ineffective_names, ineffective_reasons
        )
    else:
        ineffective_hit = _pick_ineffective_annotation(
            set(), class_names, ineffective_names, ineffective_reasons
        )
    if ineffective_hit:
        name, level, reason, evidence = ineffective_hit
        return AuthDecision(
            auth_status="unauth",
            auth_type="假锁",
            matched_by=f"{level}级无效鉴权注解 {name}",
            evidence=evidence,
            fake_lock=True,
            fake_lock_reason=reason,
            confident=True,
            source="rule_engine_annotation",
        )

    # 3) 其余 -> unauth(含 protect 但机制无效、未知注解等)
    evidence: dict[str, Any] = {"path": path}
    unknown_anns = _known_auth_names(method_names, class_names, known_names)
    if unknown_anns:
        evidence["unknown_annotations"] = sorted(unknown_anns)
    return AuthDecision(
        auth_status="unauth",
        auth_type="",
        matched_by="无确定性规则命中,默认无鉴权",
        evidence=evidence,
        confident=False,
    )


def classify_endpoints(
    endpoints: list[dict], inventory: dict, trace_hits: list | None = None,
) -> list[tuple[dict, AuthDecision]]:
    """批量判定接口鉴权,返回 (endpoint, decision) 配对。"""
    # 构建 (controller, function) → hit 索引
    hit_index: dict[tuple[str, str], Any] = {}
    for hit in (trace_hits or []):
        key = (hit.controller, hit.function)
        existing = hit_index.get(key)
        if existing is None or (hit.is_mandatory and not existing.is_mandatory):
            hit_index[key] = hit

    return [(ep, decide_endpoint_auth(ep, inventory, hit_index)) for ep in endpoints]


def apply_decision_to_endpoint(ep: Any, decision: AuthDecision) -> None:
    """将确定性判定写回 EndpointData(仅 confident=True 时)。供 H5.5 使用。

    证据平铺写入 AuthEvidence 顶层字段(decision_source/matched_by/trace 等),
    不再嵌套 rule_engine 键——嵌套结构会被 pydantic 校验剥离导致证据丢失(P2)。
    """
    if not decision.confident:
        return
    status = str(decision.auth_status or "unauth").lower()
    if status not in _VALID_AUTH_STATUS:
        status = "unauth"

    ep.auth_status = status
    ep.auth_type = decision.auth_type or ""

    existing = ep.auth_evidence if isinstance(getattr(ep, "auth_evidence", None), dict) else {}
    new_evidence = {
        **existing,
        "decision_source": decision.source,
        "matched_by": decision.matched_by,
        "fake_lock": decision.fake_lock,
        "fake_lock_reason": decision.fake_lock_reason,
        "confidence": "high",
    }
    evidence = decision.evidence if isinstance(decision.evidence, dict) else {}
    if evidence:
        new_evidence["trace"] = evidence
        intermediate_check = evidence.get("intermediate_check")
        if intermediate_check:
            new_evidence["intermediate_check"] = str(intermediate_check)
    ep.auth_evidence = new_evidence
    if decision.auth_methods:
        ep.auth_methods = list(decision.auth_methods)
