"""结构化推修 finding 确定性生成(方案 §十五)。纯函数,不调用 LLM。"""

from __future__ import annotations

import json
from typing import Any

_SEVERITY_SCORE = {"critical": 90, "high": 70, "medium": 40, "low": 15, "info": 5}
_SEVERITY_PRIORITY = {"critical": "P0", "high": "P1", "medium": "P2", "low": "P3", "info": "P3"}


def _reflection_suggestion(vuln: dict) -> str:
    """从 reflection_feedback 提取 suggestion,异常返回空串。"""
    raw = vuln.get("reflection_feedback")
    if not raw:
        return ""
    try:
        if isinstance(raw, str):
            raw = json.loads(raw)
        if isinstance(raw, dict):
            return str(raw.get("suggestion") or "")
    except Exception:
        pass
    return ""


def _normalize_evidence_refs(evidence: Any) -> list[dict]:
    if not isinstance(evidence, list):
        return []
    refs = []
    for e in evidence[:10]:
        if not isinstance(e, dict):
            continue
        refs.append({
            "sink": e.get("sink_key", ""),
            "file": e.get("file_path", ""),
            "line": e.get("line", ""),
            "flow": e.get("taint_flow", ""),
        })
    return refs


def _build_push_fix_reason(
    status: str,
    evidence_grade: str,
    recommended_fix: str,
    affected_business_scope: str,
    evidence_refs: list,
) -> tuple[bool, str]:
    missing: list[str] = []
    if status != "confirmed":
        missing.append("status=confirmed")
    if evidence_grade != "complete":
        missing.append("evidence_grade=complete")
    if not recommended_fix:
        missing.append("recommended_fix")
    if not affected_business_scope:
        missing.append("affected_business_scope")
    if not evidence_refs:
        missing.append("evidence_refs")
    if not missing:
        return True, "就绪：状态confirmed+证据complete+范围/修复/证据齐全"
    return False, "未就绪：缺 " + "、".join(missing)


def _repair_priority_from_score(score: int) -> str:
    if score >= 85:
        return "P0"
    if score >= 65:
        return "P1"
    if score >= 35:
        return "P2"
    return "P3"


def _compute_business_risk_score(
    business_risk_level: str,
    vuln: dict,
    endpoint: dict,
    catalog_entry,
    business_config: dict | None,
) -> int:
    """severity 基线 + 业务加权, clamp 到 [0, 100]。"""
    cfg = business_config or {}
    score = _SEVERITY_SCORE.get(business_risk_level, 40)  # 基线: severity 映射分

    # 敏感数据泄漏 +10
    if vuln.get("sensitive_data_impact"):
        score += 10

    # 公网暴露: True +10 / False -10 / None 0
    is_public = cfg.get("is_public")
    if is_public is True:
        score += 10
    elif is_public is False:
        score -= 10

    # 鉴权缺陷(任一命中加一次,不叠加)
    auth_effective = endpoint.get("auth_effective")
    auth_bypass_risk = endpoint.get("auth_bypass_risk")
    auth_status = endpoint.get("auth_status")
    if hasattr(auth_status, "value"):
        auth_status = auth_status.value
    auth_status = str(auth_status or "").lower()
    if (
        auth_effective is False
        or auth_bypass_risk is True
        or auth_status == "unauth"
    ):
        score += 15  # 鉴权缺陷 +15(任一命中,不叠加)
    # 网关鉴权: unauthenticated +5 / authenticated -5 / unknown 0
    gateway_auth = str(cfg.get("gateway_auth") or "unknown").lower()
    if gateway_auth == "unauthenticated":
        score += 5
    elif gateway_auth == "authenticated":
        score -= 5

    # 直接利用路径(证据 complete) +5
    evidence_grade = vuln.get("evidence_grade", "") or ""
    if hasattr(evidence_grade, "value"):
        evidence_grade = evidence_grade.value
    if str(evidence_grade).lower() == "complete":
        score += 5

    # 可批量利用(mass_exploitable) +10
    if catalog_entry is not None and getattr(catalog_entry, "mass_exploitable", False) is True:
        score += 10

    # 业务类型放大 ToC +5(可调项)
    project_type = str(cfg.get("project_type") or "tob").lower()
    if project_type == "toc":
        score += 5

    return max(0, min(score, 100))


def build_report_finding(
    vuln: dict,
    endpoint: dict,
    catalog_entry,
    business_config: dict | None = None,
) -> dict:
    """从一条 confirmed 漏洞 + 接口 + 目录条目,产出结构化推修 finding(方案 §十五)。纯函数。"""
    vuln_type = vuln.get("vuln_type", "")
    severity = (vuln.get("final_severity") or vuln.get("severity") or "medium")
    if hasattr(severity, "value"):
        severity = severity.value
    severity = str(severity).lower()

    business_risk_score = _compute_business_risk_score(
        severity, vuln, endpoint, catalog_entry, business_config
    )

    suggestion = _reflection_suggestion(vuln)
    vuln_desc = str(vuln.get("description") or "")
    catalog_desc = (catalog_entry.description if catalog_entry else "") or ""
    catalog_hints = (catalog_entry.check_hints if catalog_entry else []) or []

    business_impact_summary = suggestion or vuln_desc or catalog_desc or f"{vuln_type} 漏洞，严重度 {severity}"
    if vuln.get("sensitive_data_impact"):
        business_impact_summary += "，涉及敏感数据"

    audit_fix = str(vuln.get("fix_suggestion") or "")
    if audit_fix:
        recommended_fix = audit_fix
    elif suggestion:
        recommended_fix = suggestion
    elif catalog_hints:
        recommended_fix = "；".join(catalog_hints)
    elif catalog_desc:
        recommended_fix = catalog_desc
    else:
        recommended_fix = ""

    affected_business_scope = (
        f"{endpoint.get('http_method', '')} {endpoint.get('path', '')} "
        f"({endpoint.get('controller', '')}.{endpoint.get('function_name', '')})"
    ).strip()

    evidence_refs = _normalize_evidence_refs(vuln.get("evidence"))
    review_log_refs = vuln.get("review_log_refs", []) or []
    if not isinstance(review_log_refs, list):
        review_log_refs = []

    status = vuln.get("status", "")
    if hasattr(status, "value"):
        status = status.value
    evidence_grade = vuln.get("evidence_grade", "") or ""
    if hasattr(evidence_grade, "value"):
        evidence_grade = evidence_grade.value

    push_fix_ready, push_fix_reason = _build_push_fix_reason(
        str(status),
        str(evidence_grade).lower(),
        recommended_fix,
        affected_business_scope,
        evidence_refs,
    )

    return {
        "vulnerability_id": vuln.get("id"),
        "endpoint_id": vuln.get("endpoint_id"),
        "vuln_type": vuln_type,
        "business_risk_score": business_risk_score,
        "business_risk_level": severity,
        "repair_priority": _repair_priority_from_score(business_risk_score),
        "push_fix_ready": push_fix_ready,
        "push_fix_reason": push_fix_reason,
        "business_impact_summary": business_impact_summary,
        "affected_business_scope": affected_business_scope,
        "recommended_fix": recommended_fix,
        "evidence_refs": evidence_refs,
        "review_log_refs": review_log_refs,
    }
