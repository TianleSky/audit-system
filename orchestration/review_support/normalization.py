"""Review normalization and field derivation helpers."""

from __future__ import annotations

import json

from db.enums import EvidenceGrade, ReflectionStatus

def _normalize_review_status(conclusion: str) -> str:
    if conclusion == "agree":
        return "confirmed"
    if conclusion.startswith("disagree"):
        return "disagree"
    return "deferred"


def _normalize_evidence_grade(raw: str) -> str:
    grade = (raw or "").strip().lower()
    if grade in {g.value for g in EvidenceGrade}:
        return grade
    return EvidenceGrade.WEAK.value


def _derive_auth_effective(result) -> bool | None:
    conclusion = result.conclusion or ""
    fb = result.feedback or {}
    if fb.get("auth_effective") is False:
        return False
    if fb.get("auth_effective") is True:
        return True
    if conclusion == "agree":
        orig = (result.original_conclusion or {}).get("auth_status", "")
        if orig == "auth":
            return True
        if orig == "unauth":
            return False
        return True
    if conclusion.startswith("disagree"):
        txt = (result.suggestion or "").lower()
        if "未生效" in (result.suggestion or "") or "not effective" in txt or "无鉴权" in (result.suggestion or ""):
            return False
        return None
    return None


def _derive_filter_effective(result, security_profile: dict | None) -> bool | None:
    conclusion = result.conclusion or ""
    fb = result.feedback or {}
    if fb.get("filter_effective") is False:
        return False
    if fb.get("filter_effective") is True:
        return True
    if conclusion == "agree" and security_profile:
        return bool(
            security_profile.get("has_global_input_filter")
            or security_profile.get("has_global_output_filter")
        )
    if conclusion.startswith("disagree"):
        txt = (result.suggestion or "").lower()
        if "未生效" in (result.suggestion or "") or "not effective" in txt:
            return False
        return None
    return None


def _reflection_status_from_conclusion(conclusion: str) -> str:
    if conclusion.startswith("disagree"):
        return ReflectionStatus.DISPUTED.value
    return ReflectionStatus.CONFIRMED.value


def _jsonb_list(val) -> list:
    if val is None:
        return []
    if isinstance(val, str):
        try:
            val = json.loads(val)
        except json.JSONDecodeError:
            return []
    return list(val) if isinstance(val, list) else []

def _filter_conclusion_text(conclusion: dict | str | None) -> str:
    if not conclusion:
        return ""
    if isinstance(conclusion, str):
        return conclusion
    parts = [str(conclusion[k]) for k in ("component", "coverage", "evidence") if conclusion.get(k)]
    return "; ".join(parts) if parts else json.dumps(conclusion, ensure_ascii=False)


def _filter_scope_endpoint_ids(
    security_profile: dict | None,
    endpoints: list[dict],
    *,
    filter_key: str,
) -> list[int]:
    if not security_profile:
        return []
    global_key = "has_global_input_filter" if filter_key == "input" else "has_global_output_filter"
    if security_profile.get(global_key):
        ids: list[int] = []
        for ep in endpoints:
            eid = ep.get("id")
            if isinstance(eid, int):
                ids.append(eid)
        return ids
    conclusion = security_profile.get(f"{filter_key}_filter_conclusion")
    if isinstance(conclusion, dict):
        coverage = (conclusion.get("coverage") or "").lower()
        if coverage in ("global", "all", "全项目", "全局"):
            ids = []
            for ep in endpoints:
                eid = ep.get("id")
                if isinstance(eid, int):
                    ids.append(eid)
            return ids
        scoped = conclusion.get("scope_endpoint_ids") or conclusion.get("endpoint_ids")
        if isinstance(scoped, list):
            return [int(x) for x in scoped if isinstance(x, int) or str(x).isdigit()]
    return []

def _map_verdict(verdict: str) -> str:
    """ReviewDecision.verdict → vulnerabilities.reflection_verdict(受 ENUM 约束)。"""
    from db.enums import ReflectionVerdict

    if verdict in ("downgraded", "severity_adjusted"):
        return ReflectionVerdict.DISAGREE_MODIFY.value
    if verdict in ("deferred", "flagged_missed"):
        return ReflectionVerdict.DISAGREE_KEEP.value
    return ReflectionVerdict.AGREE.value
