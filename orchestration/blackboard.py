"""黑板作用域校验 + 证据完整度门控(阶段2 两阶段复审使用)。

对应方案 §一 黑板机制修订 + §四 证据完整度 + §十二 黑板事实命中判断。

黑板事实以 dict 形式存放于 AuditState.blackboard(保证 checkpoint 可序列化),
每条结构:
    {
      "fact_id": str,
      "kind": "sanitizer" | "protection" | "global_input_filter" | "global_output_filter",
      "name": str,
      "written_by": "arch_audit" | "vuln_audit",
      "conclusion": str,
      "scope_endpoint_ids": [int, ...],
      "scope_param_names": [str, ...],
      "scope_vuln_types": [str, ...],
      "evidence_grade": "complete"|"partial"|"weak"|"conflict",
      "evidence_ref": [ {...}, ... ],
    }

核心不变量(消除漏报风险):
- 黑板防护事实只是“线索”,绝不能单独作为降级 / 判误报的充分条件。
- 只有当作用域覆盖“当前接口+参数+漏洞类型”、当前接口重验证据为 COMPLETE、
  且不存在绕过路径时,才允许据此降级。任一不满足 → 不降级,标“待确认”。
"""

from __future__ import annotations

from dataclasses import dataclass

from db.enums import EvidenceGrade

_PROTECTION_KINDS = frozenset(
    {"sanitizer", "protection", "global_input_filter", "global_output_filter"}
)


def make_fact(
    *,
    fact_id: str,
    kind: str,
    name: str,
    written_by: str,
    conclusion: str = "",
    scope_endpoint_ids: list[int] | None = None,
    scope_param_names: list[str] | None = None,
    scope_vuln_types: list[str] | None = None,
    evidence_grade: EvidenceGrade | str = EvidenceGrade.WEAK,
    evidence_ref: list[dict] | None = None,
) -> dict:
    """构造一条黑板事实(dict)。作用域为空视为“未知/不覆盖”。"""
    grade = (
        evidence_grade.value
        if isinstance(evidence_grade, EvidenceGrade)
        else str(evidence_grade or "").strip().lower()
    )
    if grade not in {g.value for g in EvidenceGrade}:
        grade = EvidenceGrade.WEAK.value
    return {
        "fact_id": fact_id,
        "kind": kind,
        "name": name,
        "written_by": written_by,
        "conclusion": conclusion,
        "scope_endpoint_ids": list(scope_endpoint_ids or []),
        "scope_param_names": list(scope_param_names or []),
        "scope_vuln_types": list(scope_vuln_types or []),
        "evidence_grade": grade,
        "evidence_ref": list(evidence_ref or []),
    }


@dataclass
class HitCheck:
    can_downgrade: bool
    matched_fact_id: str | None
    reason: str


def fact_in_scope(fact: dict, endpoint_id: int, param_name: str | None, vuln_type: str) -> bool:
    """防护事实作用域是否覆盖当前(接口, 参数, 漏洞类型)。空作用域一律不覆盖。"""
    scope_eps = fact.get("scope_endpoint_ids") or []
    if endpoint_id not in scope_eps:
        return False
    scope_vt = fact.get("scope_vuln_types") or []
    if scope_vt and vuln_type not in scope_vt:
        return False
    scope_params = fact.get("scope_param_names") or []
    if scope_params:
        if param_name is None or param_name not in scope_params:
            return False
    return True


def evaluate_downgrade(
    facts: list[dict],
    *,
    endpoint_id: int,
    param_name: str | None,
    vuln_type: str,
    has_bypass_path: bool,
    per_endpoint_evidence_grade: EvidenceGrade,
) -> HitCheck:
    """复审 Agent 降级前置门控。全部条件满足才允许降级。

    per_endpoint_evidence_grade 必须是复审对“当前接口”重新验证得到的命中证据完整度,
    不是黑板事实自带的等级。
    """
    if has_bypass_path:
        return HitCheck(False, None, "存在绕过路径,防护不成立,不降级")

    if per_endpoint_evidence_grade != EvidenceGrade.COMPLETE:
        return HitCheck(
            False, None,
            f"当前接口命中证据完整度={per_endpoint_evidence_grade.value},未达 COMPLETE,不降级",
        )

    for fact in facts:
        if fact.get("kind") not in _PROTECTION_KINDS:
            continue
        if fact_in_scope(fact, endpoint_id, param_name, vuln_type):
            return HitCheck(
                True, fact.get("fact_id"),
                f"防护事实 {fact.get('name')} 作用域覆盖当前接口且当前接口重验证据 COMPLETE,允许降级",
            )

    return HitCheck(False, None, "无作用域覆盖当前接口/参数/漏洞类型的防护事实,不降级")


def can_mark_valid(evidence_grade: EvidenceGrade, has_full_call_chain: bool) -> bool:
    """判“漏洞有效”门控:要求完整调用链且证据完整度 COMPLETE。"""
    return has_full_call_chain and evidence_grade == EvidenceGrade.COMPLETE


def must_defer(evidence_grade: EvidenceGrade) -> bool:
    """证据为 PARTIAL/WEAK/CONFLICT 一律标“待确认”。"""
    return evidence_grade in (EvidenceGrade.PARTIAL, EvidenceGrade.WEAK, EvidenceGrade.CONFLICT)
