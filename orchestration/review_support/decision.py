"""Pure vulnerability review decision helpers.

Second-stage reflection is the final quality gate for findings.  Its job is
to decide whether a finding is reportable.  If the finding cannot be proven
from independent source evidence, the automated result is false_positive
instead of a normal manual-review/deferred state.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from db.enums import EvidenceGrade, Severity

_SEVERITY_ORDER = {
    s.value: i
    for i, s in enumerate(
        [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    )
}

_TP_THRESHOLDS = {
    "sqli": 80,
    "sql_injection": 80,
    "rce": 80,
    "command_injection": 80,
    "file_write": 80,
    "xss": 78,
    "ssrf": 78,
    "path_traversal": 78,
    "deserialization": 78,
    "idor": 75,
    "auth_bypass": 75,
    "access_control": 75,
    "vertical_privilege_escalation": 75,
    "horizontal_privilege_escalation": 75,
    "info_leak": 70,
    "weak_crypto": 70,
    "misconfig": 70,
}


@dataclass
class ReviewDecision:
    """The final decision for one reflected finding."""

    verdict: str
    apply_change: bool
    new_status: str | None
    new_final_severity: str | None
    evidence_grade: str
    reason: str
    field_changed: str = ""
    original_value: str = ""
    revised_value: str = ""
    tp_confidence: int = 0
    fp_confidence: int = 0
    false_positive_reason: str = ""
    confidence_breakdown: dict | None = None


def _derive_evidence_grade(result) -> EvidenceGrade:
    """Conservatively derive the evidence grade from the reflection result."""
    declared = (getattr(result, "evidence_grade", "") or "").strip().lower()
    if not declared:
        raw = (getattr(result, "feedback", None) or {}).get("evidence_grade")
        declared = (raw or "").strip().lower() if isinstance(raw, str) else ""
    if declared in {g.value for g in EvidenceGrade}:
        return EvidenceGrade(declared)
    ev = getattr(result, "evidence", None) or []
    if not ev:
        return EvidenceGrade.WEAK
    return EvidenceGrade.PARTIAL


def _has_bypass_path(result) -> bool:
    """Whether reflection says a protection has a bypass path."""
    fb = getattr(result, "feedback", None) or {}
    if isinstance(fb, dict) and fb.get("has_bypass_path") is True:
        return True
    txt = (getattr(result, "suggestion", "") or "") + " " + json.dumps(
        fb, ensure_ascii=False
    )
    return "bypass" in txt.lower() or "绕过" in txt


def _clamp_score(value, default: int = 0) -> int:
    try:
        score = int(round(float(value)))
    except (TypeError, ValueError):
        return default
    return max(0, min(100, score))


def _threshold_for(vuln_type: str) -> int:
    return _TP_THRESHOLDS.get((vuln_type or "").strip().lower(), 75)


def _declared_verdict(result) -> str:
    verdict = (getattr(result, "review_verdict", "") or "").strip().lower()
    if verdict in {"confirmed", "false_positive", "severity_adjusted"}:
        return verdict
    fb = getattr(result, "feedback", None) or {}
    raw = ""
    if isinstance(fb, dict):
        raw = (fb.get("review_verdict") or fb.get("classification") or "").strip().lower()
    if raw in {"true_positive", "tp"}:
        return "confirmed"
    if raw in {"false_positive", "fp", "not_reportable"}:
        return "false_positive"
    if raw in {"confirmed", "false_positive", "severity_adjusted"}:
        return raw
    return ""


def _reason_from_result(result, fallback: str = "") -> str:
    reason = (getattr(result, "false_positive_reason", "") or "").strip().lower()
    if reason:
        return reason
    fb = getattr(result, "feedback", None) or {}
    if isinstance(fb, dict):
        raw = (fb.get("false_positive_reason") or fb.get("fp_reason") or "").strip().lower()
        if raw:
            return raw
    return fallback


def _confidence_breakdown(result, grade: EvidenceGrade) -> dict:
    fb = getattr(result, "feedback", None) or {}
    existing = getattr(result, "confidence_breakdown", None)
    breakdown = existing if isinstance(existing, dict) else {}
    if not breakdown:
        breakdown = {
            "metric_scores": fb.get("metric_scores", {}) if isinstance(fb, dict) else {},
            "core_gates": fb.get("core_gates", {}) if isinstance(fb, dict) else {},
        }
    breakdown = dict(breakdown)
    breakdown.setdefault("evidence_grade", grade.value)
    return breakdown


def _confidence_pair(result, conclusion: str, grade: EvidenceGrade) -> tuple[int, int]:
    fb = getattr(result, "feedback", None) or {}
    tp = _clamp_score(getattr(result, "tp_confidence", 0), 0)
    fp = _clamp_score(getattr(result, "fp_confidence", 0), 0)
    if isinstance(fb, dict):
        tp = tp or _clamp_score(fb.get("tp_confidence"), 0)
        fp = fp or _clamp_score(fb.get("fp_confidence"), 0)
    if tp or fp:
        return tp, fp
    if conclusion == "agree":
        return {
            EvidenceGrade.COMPLETE: (90, 10),
            EvidenceGrade.PARTIAL: (82, 18),
            EvidenceGrade.WEAK: (80, 20),
        }.get(grade, (80, 20))
    if conclusion == "disagree_severity":
        return (82, 18)
    if conclusion == "disagree_missed":
        return (82, 35)
    if conclusion == "disagree_false_positive":
        return (20, 90)
    if conclusion == "insufficient_evidence":
        return (25, 85)
    return (35, 75)


def _false_positive_decision(
    *,
    result,
    grade: EvidenceGrade,
    reason_code: str,
    reason: str,
    tp: int,
    fp: int,
    breakdown: dict,
) -> ReviewDecision:
    return ReviewDecision(
        verdict="downgraded",
        apply_change=True,
        new_status="false_positive",
        new_final_severity=None,
        evidence_grade=grade.value,
        reason=reason,
        field_changed="status",
        original_value=(getattr(result, "original_conclusion", None) or {}).get("status", ""),
        revised_value="false_positive",
        tp_confidence=tp,
        fp_confidence=fp or max(75, 100 - tp),
        false_positive_reason=reason_code,
        confidence_breakdown=breakdown,
    )


def decide_vuln_review(result, blackboard: list[dict]) -> ReviewDecision:
    """Decide the final reportability of one reflected vulnerability."""
    _ = blackboard  # Current-finding evidence is authoritative for FP decisions.
    conclusion = (getattr(result, "conclusion", "") or "").strip()
    oc = getattr(result, "original_conclusion", None) or {}
    vuln_type = oc.get("vuln_type", "")
    orig_severity = oc.get("severity", "")
    orig_status = oc.get("status", "")
    grade = _derive_evidence_grade(result)
    threshold = _threshold_for(vuln_type)
    declared = _declared_verdict(result)
    tp, fp = _confidence_pair(result, conclusion, grade)
    breakdown = _confidence_breakdown(result, grade)
    breakdown["threshold"] = threshold
    breakdown["declared_verdict"] = declared

    if declared == "false_positive" or conclusion in {
        "disagree_false_positive",
        "insufficient_evidence",
        "disagree",
    }:
        reason_code = _reason_from_result(
            result,
            "insufficient_evidence_to_report"
            if conclusion == "insufficient_evidence"
            else "dataflow_not_proven",
        )
        return _false_positive_decision(
            result=result,
            grade=grade,
            reason_code=reason_code,
            reason=f"finding is not reportable: {reason_code}",
            tp=tp,
            fp=fp,
            breakdown=breakdown,
        )

    if declared == "severity_adjusted" or conclusion == "disagree_severity":
        sug = (getattr(result, "suggested_severity", "") or "").strip().lower()
        if sug in _SEVERITY_ORDER:
            return ReviewDecision(
                verdict="severity_adjusted",
                apply_change=True,
                new_status="confirmed",
                new_final_severity=sug,
                evidence_grade=grade.value,
                reason=f"vulnerability is reportable; severity adjusted {orig_severity}->{sug}",
                field_changed="final_severity",
                original_value=orig_severity,
                revised_value=sug,
                tp_confidence=tp,
                fp_confidence=fp or max(0, 100 - tp),
                confidence_breakdown=breakdown,
            )

    if declared == "confirmed" or conclusion in {"agree", "disagree_missed"}:
        if tp < threshold:
            return _false_positive_decision(
                result=result,
                grade=grade,
                reason_code="insufficient_evidence_to_report",
                reason=f"tp_confidence {tp} below report threshold {threshold}",
                tp=tp,
                fp=fp or max(75, 100 - tp),
                breakdown=breakdown,
            )
        return ReviewDecision(
            verdict="confirmed_agree",
            apply_change=False,
            new_status=None,
            new_final_severity=None,
            evidence_grade=grade.value,
            reason=f"finding is reportable with tp_confidence={tp}",
            field_changed="",
            original_value=orig_severity,
            revised_value=orig_severity,
            tp_confidence=tp,
            fp_confidence=fp or max(0, 100 - tp),
            confidence_breakdown=breakdown,
        )

    return _false_positive_decision(
        result=result,
        grade=grade,
        reason_code="insufficient_evidence_to_report",
        reason="reflection did not produce a reportable true-positive verdict",
        tp=tp,
        fp=fp,
        breakdown=breakdown,
    )
