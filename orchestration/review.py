"""两阶段复审的落库 —— 黑板门控 + review_log(append-only)+ 证据完整度。

对应方案 §四(证据完整度)/§九(架构后复审)/§十二(漏洞后终审)。

核心不变量(消除漏报):
- 复审得出"误报 / 降级严重度"时,**不直接改判**。必须过 blackboard.evaluate_downgrade
  门控:要求当前接口重验证据达 COMPLETE、无绕过路径、且有作用域覆盖的防护事实。
- 门控不通过 → 保留原结论,把漏洞标 deferred(待人工确认),而不是判误报。
- 每一次复审(无论改判或维持)都写一条 review_log(append-only,DB 触发器禁 UPDATE/DELETE)。

证据完整度(evidence_grade)当前由复审证据保守推断(见 _derive_evidence_grade):
自动流程难以在无完整重放的情况下证明 COMPLETE,因此默认 PARTIAL/WEAK,
天然使降级走 deferred 分支——这正是反漏报设计意图。后续接入真实重放验证后可产出 COMPLETE。
"""

from __future__ import annotations

import json
import logging
from uuid import uuid4

from sqlalchemy import text

from db.enums import EvidenceGrade, ReviewStage, ReviewTargetType
from db.session import session_scope
from orchestration.blackboard import make_fact

log = logging.getLogger("audit.review")

# 复审结论 → 是否属于"降级/判误报"这类需要门控的改判
from orchestration.review_support.decision import (
    _SEVERITY_ORDER,
    ReviewDecision,
    _derive_evidence_grade,
    _has_bypass_path,
    decide_vuln_review,
)

_REVIEW_LOG_INSERT = text("""
INSERT INTO review_log
    (id, task_id, stage, target_type, target_id, endpoint_id,
     field_changed, original_value, revised_value, verdict, reason,
     evidence_ref, evidence_grade, created_at)
VALUES
    (:id, :task_id, :stage, :target_type, :target_id, :endpoint_id,
     :field_changed, :original_value, :revised_value, :verdict, :reason,
     CAST(:evidence_ref AS JSONB), :evidence_grade, NOW())
""")

_BLACKBOARD_INSERT = text("""
INSERT INTO blackboard_facts
    (id, task_id, kind, name, written_by, conclusion,
     scope_endpoint_ids, scope_param_names, scope_vuln_types,
     evidence_grade, evidence_ref, created_at)
VALUES
    (:id, :task_id, :kind, :name, :written_by, :conclusion,
     CAST(:scope_endpoint_ids AS JSONB), CAST(:scope_param_names AS JSONB),
     CAST(:scope_vuln_types AS JSONB), :evidence_grade,
     CAST(:evidence_ref AS JSONB), NOW())
""")


from orchestration.review_support.normalization import (
    _derive_auth_effective,
    _derive_filter_effective,
    _filter_conclusion_text,
    _filter_scope_endpoint_ids,
    _jsonb_list,
    _map_verdict,
    _normalize_evidence_grade,
    _normalize_review_status,
    _reflection_status_from_conclusion,
)

async def _load_blackboard(session, task_id: str) -> list[dict]:
    """从库加载 task 的黑板防护事实;失败回退空列表(门控从严)。"""
    try:
        rows = (await session.execute(text(
            "SELECT id, kind, name, written_by, conclusion, "
            "scope_endpoint_ids, scope_param_names, scope_vuln_types, "
            "evidence_grade, evidence_ref "
            "FROM blackboard_facts WHERE task_id = :t"
        ), {"t": task_id})).mappings().all()
    except Exception as exc:  # noqa: BLE001
        log.warning("加载黑板事实失败(回退空列表) task=%s: %s", task_id, exc)
        return []
    facts: list[dict] = []
    for row in rows:
        facts.append({
            "fact_id": row["id"],
            "kind": row["kind"],
            "name": row["name"] or "",
            "written_by": row["written_by"] or "",
            "conclusion": row["conclusion"] or "",
            "scope_endpoint_ids": _jsonb_list(row["scope_endpoint_ids"]),
            "scope_param_names": _jsonb_list(row["scope_param_names"]),
            "scope_vuln_types": _jsonb_list(row["scope_vuln_types"]),
            "evidence_grade": row["evidence_grade"] or EvidenceGrade.WEAK.value,
            "evidence_ref": _jsonb_list(row["evidence_ref"]),
        })
    return facts


async def persist_filter_blackboard_facts(
    task_id: str,
    security_profile: dict | None,
    endpoints: list[dict],
    reflection_results: list | None = None,
) -> None:
    """把全局输入/输出过滤结论写入 blackboard_facts(防护事实,供终审门控)。"""
    if not security_profile:
        return

    filter_reflection = None
    for r in reflection_results or []:
        if getattr(r, "target_type", "") == "filter":
            filter_reflection = r
            break
    ref_grade = _normalize_evidence_grade(getattr(filter_reflection, "evidence_grade", "") if filter_reflection else "")

    specs = (
        ("global_input_filter", "input", security_profile.get("has_global_input_filter")),
        ("global_output_filter", "output", security_profile.get("has_global_output_filter")),
    )
    async with session_scope() as session:
        for kind, filter_key, has_global in specs:
            conclusion_dict = security_profile.get(f"{filter_key}_filter_conclusion")
            if not has_global and not conclusion_dict:
                continue
            name = ""
            if isinstance(conclusion_dict, dict):
                name = conclusion_dict.get("component") or conclusion_dict.get("file_path") or kind
            fact = make_fact(
                fact_id=str(uuid4()),
                kind=kind,
                name=name or kind,
                written_by="arch_audit",
                conclusion=_filter_conclusion_text(conclusion_dict),
                scope_endpoint_ids=_filter_scope_endpoint_ids(
                    security_profile, endpoints, filter_key=filter_key,
                ),
                evidence_grade=ref_grade,
                evidence_ref=list(getattr(filter_reflection, "evidence", []) or []) if filter_reflection else [],
            )
            try:
                await session.execute(_BLACKBOARD_INSERT, {
                    "id": fact["fact_id"],
                    "task_id": task_id,
                    "kind": fact["kind"],
                    "name": fact["name"],
                    "written_by": fact["written_by"],
                    "conclusion": fact["conclusion"],
                    "scope_endpoint_ids": json.dumps(fact["scope_endpoint_ids"], ensure_ascii=False),
                    "scope_param_names": json.dumps(fact["scope_param_names"], ensure_ascii=False),
                    "scope_vuln_types": json.dumps(fact["scope_vuln_types"], ensure_ascii=False),
                    "evidence_grade": fact["evidence_grade"],
                    "evidence_ref": json.dumps(fact["evidence_ref"], ensure_ascii=False),
                })
            except Exception as exc:  # noqa: BLE001
                log.warning("黑板事实写入失败(非阻断) task=%s kind=%s: %s", task_id, kind, exc)
                from core.quality_issues import record_persistence_issue
                record_persistence_issue(
                    task_id, "persist_filter_blackboard_facts", f"kind={kind}", str(exc),
                )


async def persist_protection_clues(
    task_id: str, clues: list[dict], endpoints: list[dict],
) -> None:
    """方案 §七:把漏洞审计识别的通用防护线索写入 blackboard_facts(带作用域,仅作线索)。

    clue: {name, vuln_types, description, evidence}
    scope: 全部接口(通用工具类);evidence_grade 保守取 WEAK(降级门控以复审重验为准)。
    """
    if not clues:
        return
    all_ep_ids = [ep.get("id") for ep in endpoints if isinstance(ep.get("id"), int)]
    async with session_scope() as session:
        for clue in clues:
            fact = make_fact(
                fact_id=str(uuid4()),
                kind="sanitizer",
                name=clue.get("name", ""),
                written_by="vuln_audit",
                conclusion=clue.get("description", ""),
                scope_endpoint_ids=all_ep_ids,
                scope_vuln_types=clue.get("vuln_types") or [],
                evidence_grade=EvidenceGrade.WEAK,
                evidence_ref=[{"evidence": clue.get("evidence", "")}] if clue.get("evidence") else [],
            )
            try:
                await session.execute(_BLACKBOARD_INSERT, {
                    "id": fact["fact_id"],
                    "task_id": task_id,
                    "kind": fact["kind"],
                    "name": fact["name"],
                    "written_by": fact["written_by"],
                    "conclusion": fact["conclusion"],
                    "scope_endpoint_ids": json.dumps(fact["scope_endpoint_ids"], ensure_ascii=False),
                    "scope_param_names": json.dumps(fact["scope_param_names"], ensure_ascii=False),
                    "scope_vuln_types": json.dumps(fact["scope_vuln_types"], ensure_ascii=False),
                    "evidence_grade": fact["evidence_grade"],
                    "evidence_ref": json.dumps(fact["evidence_ref"], ensure_ascii=False),
                })
            except Exception as exc:  # noqa: BLE001
                log.warning("防护线索写黑板失败(非阻断) task=%s name=%s: %s", task_id, clue.get("name"), exc)
                from core.quality_issues import record_persistence_issue
                record_persistence_issue(
                    task_id, "persist_protection_clues", str(clue.get("name")), str(exc),
                )
async def persist_arch_reviews(task_id: str, results: list) -> dict:
    """架构后复审落库:endpoints/security_profile + review_log(stage=arch_review)。"""
    from agents.reflection_agent import build_reflection_feedback

    stats: dict[str, int] = {}
    async with session_scope() as session:
        for r in results:
            target_type = getattr(r, "target_type", "")
            conclusion = getattr(r, "conclusion", "") or ""
            stats[target_type] = stats.get(target_type, 0) + 1
            review_status = _normalize_review_status(conclusion)
            grade = _normalize_evidence_grade(getattr(r, "evidence_grade", ""))
            bypass = _has_bypass_path(r)
            oc = getattr(r, "original_conclusion", None) or {}

            if target_type == "auth":
                endpoint_id = r.endpoint_id if isinstance(r.endpoint_id, int) else None
                if endpoint_id is None:
                    # 全局鉴权结论复审(无 endpoint_id):写 review_log 即可
                    try:
                        await session.execute(_REVIEW_LOG_INSERT, {
                            "id": str(uuid4()),
                            "task_id": task_id,
                            "stage": ReviewStage.ARCH_REVIEW.value,
                            "target_type": ReviewTargetType.AUTH.value,
                            "target_id": "global_auth",
                            "endpoint_id": None,
                            "field_changed": "auth_review_status",
                            "original_value": json.dumps({
                                "auth_framework": oc.get("auth_framework", ""),
                                "auth_mechanism": oc.get("auth_mechanism", ""),
                            }, ensure_ascii=False),
                            "revised_value": review_status,
                            "verdict": conclusion,
                            "reason": r.suggestion or "",
                            "evidence_ref": json.dumps(r.evidence or [], ensure_ascii=False),
                            "evidence_grade": grade,
                        })
                    except Exception as exc:  # noqa: BLE001
                        log.warning("全局 auth review_log 写入失败(非阻断): %s", exc)
                        from core.quality_issues import record_persistence_issue
                        record_persistence_issue(
                            task_id, "review_log:global_auth", f"task={task_id}", str(exc),
                        )
                    continue
                # 逐接口鉴权复审(争议复验路径,reproof_auth)
                auth_effective = _derive_auth_effective(r)
                feedback = build_reflection_feedback(r, oc)
                try:
                    await session.execute(text("""
                        UPDATE endpoints SET
                            auth_review_status = :status,
                            auth_effective = :effective,
                            auth_bypass_risk = :bypass,
                            auth_review_reason = :reason,
                            auth_review_evidence = CAST(:evidence AS JSONB),
                            auth_review_evidence_grade = :grade,
                            auth_reflection_status = :ref_status,
                            auth_reflection_feedback = CAST(:ref_feedback AS JSONB),
                            has_quality_issue = COALESCE(has_quality_issue, FALSE) OR :arch_qi
                        WHERE id = :eid AND task_id = :tid
                    """), {
                        "status": review_status,
                        "effective": auth_effective,
                        "bypass": bypass,
                        "reason": r.suggestion or "",
                        "evidence": json.dumps(r.evidence or [], ensure_ascii=False),
                        "grade": grade,
                        "ref_status": _reflection_status_from_conclusion(conclusion),
                        "ref_feedback": json.dumps(feedback, ensure_ascii=False),
                        "arch_qi": grade != EvidenceGrade.COMPLETE.value,
                        "eid": endpoint_id,
                        "tid": task_id,
                    })
                except Exception as exc:  # noqa: BLE001
                    log.warning("auth 复审落库失败(非阻断) endpoint=%s: %s", endpoint_id, exc)
                    from core.quality_issues import record_persistence_issue
                    record_persistence_issue(
                        task_id, "persist_arch_reviews:auth", f"endpoint={endpoint_id}", str(exc),
                    )

                try:
                    await session.execute(_REVIEW_LOG_INSERT, {
                        "id": str(uuid4()),
                        "task_id": task_id,
                        "stage": ReviewStage.ARCH_REVIEW.value,
                        "target_type": ReviewTargetType.AUTH.value,
                        "target_id": str(endpoint_id),
                        "endpoint_id": endpoint_id,
                        "field_changed": "auth_review_status",
                        "original_value": str(oc.get("auth_status", "")),
                        "revised_value": review_status,
                        "verdict": conclusion,
                        "reason": r.suggestion or "",
                        "evidence_ref": json.dumps(r.evidence or [], ensure_ascii=False),
                        "evidence_grade": grade,
                    })
                except Exception as exc:  # noqa: BLE001
                    log.warning("auth review_log 写入失败(非阻断) endpoint=%s: %s", endpoint_id, exc)
                    from core.quality_issues import record_persistence_issue
                    record_persistence_issue(
                        task_id, "review_log:auth", f"endpoint={endpoint_id}", str(exc),
                    )

            elif target_type == "filter":
                filter_effective = _derive_filter_effective(r, oc)
                feedback = build_reflection_feedback(r, oc)
                filter_scope = {
                    "has_global_input_filter": oc.get("has_global_input_filter"),
                    "has_global_output_filter": oc.get("has_global_output_filter"),
                    "input_filter_conclusion": oc.get("input_filter_conclusion"),
                    "output_filter_conclusion": oc.get("output_filter_conclusion"),
                }
                try:
                    await session.execute(text("""
                        UPDATE security_profile SET
                            filter_review_status = :status,
                            filter_effective = :effective,
                            filter_scope = CAST(:scope AS JSONB),
                            filter_review_reason = :reason,
                            filter_review_evidence = CAST(:evidence AS JSONB),
                            filter_review_evidence_grade = :grade,
                            reflection_status = :ref_status,
                            reflection_feedback = CAST(:ref_feedback AS JSONB)
                        WHERE task_id = :tid
                    """), {
                        "status": review_status,
                        "effective": filter_effective,
                        "scope": json.dumps(filter_scope, ensure_ascii=False),
                        "reason": r.suggestion or "",
                        "evidence": json.dumps(r.evidence or [], ensure_ascii=False),
                        "grade": grade,
                        "ref_status": _reflection_status_from_conclusion(conclusion),
                        "ref_feedback": json.dumps(feedback, ensure_ascii=False),
                        "tid": task_id,
                    })
                except Exception as exc:  # noqa: BLE001
                    log.warning("filter 复审落库失败(非阻断) task=%s: %s", task_id, exc)
                    from core.quality_issues import record_persistence_issue
                    record_persistence_issue(
                        task_id, "persist_arch_reviews:filter", f"task={task_id}", str(exc),
                    )

                try:
                    await session.execute(_REVIEW_LOG_INSERT, {
                        "id": str(uuid4()),
                        "task_id": task_id,
                        "stage": ReviewStage.ARCH_REVIEW.value,
                        "target_type": ReviewTargetType.FILTER.value,
                        "target_id": "security_profile",
                        "endpoint_id": None,
                        "field_changed": "filter_review_status",
                        "original_value": json.dumps({
                            "has_global_input_filter": oc.get("has_global_input_filter"),
                            "has_global_output_filter": oc.get("has_global_output_filter"),
                        }, ensure_ascii=False),
                        "revised_value": review_status,
                        "verdict": conclusion,
                        "reason": r.suggestion or "",
                        "evidence_ref": json.dumps(r.evidence or [], ensure_ascii=False),
                        "evidence_grade": grade,
                    })
                except Exception as exc:  # noqa: BLE001
                    log.warning("filter review_log 写入失败(非阻断) task=%s: %s", task_id, exc)
                    from core.quality_issues import record_persistence_issue
                    record_persistence_issue(
                        task_id, "review_log:filter", f"task={task_id}", str(exc),
                    )

    log.info("架构复审落库 task=%s: %s", task_id, stats)
    return stats


async def persist_vuln_reviews(task_id: str, results: list) -> dict:
    """把漏洞复审结果落库:review_log(append-only)+ 门控后的漏洞改判。

    返回统计 {verdict: count}。任一条失败不阻断其余(best-effort)。
    """
    stats: dict[str, int] = {}
    access_control_eps: set[int] = set()
    async with session_scope() as session:
        blackboard = await _load_blackboard(session, task_id)
        for r in results:
            if getattr(r, "target_type", "") != "vuln":
                continue
            decision = decide_vuln_review(r, blackboard)
            stats[decision.verdict] = stats.get(decision.verdict, 0) + 1
            endpoint_id = r.endpoint_id if isinstance(r.endpoint_id, int) else None
            vuln_type = (r.original_conclusion or {}).get("vuln_type", "")

            # 定位漏洞行(task_id + endpoint_id + vuln_type 唯一)
            vuln_id = None
            vuln_row = None
            if endpoint_id is not None and vuln_type:
                vuln_row = (await session.execute(text(
                    "SELECT id, severity, final_severity, boundary_status "
                    "FROM vulnerabilities WHERE task_id = :t AND endpoint_id = :e "
                    "AND vuln_type = :v"
                ), {"t": task_id, "e": endpoint_id, "v": vuln_type})).first()
                if vuln_row:
                    vuln_id = vuln_row[0]

            # 写 review_log(append-only)
            try:
                await session.execute(_REVIEW_LOG_INSERT, {
                    "id": str(uuid4()),
                    "task_id": task_id,
                    "stage": ReviewStage.FINAL_REVIEW.value,
                    "target_type": ReviewTargetType.VULNERABILITY.value,
                    "target_id": str(vuln_id) if vuln_id else str(r.target_id),
                    "endpoint_id": endpoint_id,
                    "field_changed": decision.field_changed,
                    "original_value": decision.original_value,
                    "revised_value": decision.revised_value,
                    "verdict": decision.verdict,
                    "reason": decision.reason,
                    "evidence_ref": json.dumps(r.evidence or [], ensure_ascii=False),
                    "evidence_grade": decision.evidence_grade,
                })
            except Exception as exc:  # noqa: BLE001
                log.warning("review_log 写入失败(非阻断) task=%s: %s", task_id, exc)
                from core.quality_issues import record_persistence_issue
                _rl_target = f"vuln={vuln_id}" if vuln_id else f"task={task_id}"
                record_persistence_issue(
                    task_id, "persist_vuln_reviews:review_log", _rl_target, str(exc),
                )

            # 应用改判到 vulnerabilities(仅门控通过或标待确认)
            # All vulns with vuln_id get final-state writeback (doc section 12)
            if vuln_id is not None:
                is_quality = False
                sets = [
                    "evidence_grade = :grade",
                    "reflection_status = 'confirmed'",
                    "reflection_verdict = :verdict",
                    "risk_adjustment_evidence = CAST(:adj_evidence AS JSONB)",
                    "risk_adjustment_reason = :risk_reason",
                    "tp_confidence = :tp_confidence",
                    "fp_confidence = :fp_confidence",
                    "false_positive_reason = :fp_reason",
                    "confidence_breakdown = CAST(:confidence_breakdown AS JSONB)",
                    "quality_issue_flag = :qi_flag",
                    "quality_issue_reason = :qi_reason",
                ]
                params: dict = {
                    "grade": decision.evidence_grade,
                    "verdict": _map_verdict(decision.verdict),
                    "adj_evidence": json.dumps(r.evidence or [], ensure_ascii=False),
                    "risk_reason": decision.reason,
                    "tp_confidence": decision.tp_confidence,
                    "fp_confidence": decision.fp_confidence,
                    "fp_reason": decision.false_positive_reason,
                    "confidence_breakdown": json.dumps(
                        decision.confidence_breakdown or {}, ensure_ascii=False
                    ),
                    "qi_flag": is_quality,
                    "qi_reason": decision.reason if is_quality else "",
                    "id": vuln_id,
                }
                if decision.verdict == "confirmed_agree":
                    sets.append("status = :status")
                    params["status"] = "confirmed"
                    orig_sev = (r.original_conclusion or {}).get("severity", "")
                    if orig_sev:
                        sets.append("original_severity = :osev")
                        params["osev"] = orig_sev
                        sets.append("final_severity = :fsev")
                        params["fsev"] = orig_sev
                elif decision.apply_change:
                    if decision.new_status is not None:
                        sets.append("status = :status")
                        params["status"] = decision.new_status
                    if decision.new_final_severity is not None:
                        sets.append("final_severity = :fsev")
                        params["fsev"] = decision.new_final_severity

                # 跨服务边界硬折算(最后一道闸,确定性规则不经 LLM):
                # 授权类漏洞 ∧ boundary_status=unknown ∧ 严重度 critical/high → medium。
                try:
                    from core.cross_service import AUTHZ_VULN_TYPES
                    _boundary = (vuln_row[3] if vuln_row and len(vuln_row) > 3 else "") or ""
                    _effective = str(params.get("fsev") or "")
                    if not _effective and vuln_row:
                        _effective = str(vuln_row[2] or vuln_row[1] or "")
                    if (
                        vuln_type in AUTHZ_VULN_TYPES
                        and _boundary == "unknown"
                        and _effective in ("critical", "high")
                    ):
                        if "final_severity = :fsev" not in sets:
                            sets.append("final_severity = :fsev")
                        params["fsev"] = "medium"
                        params["risk_reason"] = (
                            str(params.get("risk_reason") or "")
                            + " [边界未验证自动降级] 下游契约未取证，待人工/补充扫描验证"
                        ).strip()
                        log.info(
                            "cross-service hard downgrade: task=%s vuln=%s %s->medium (boundary=unknown)",
                            task_id, vuln_id, _effective,
                        )
                except Exception as exc:  # noqa: BLE001
                    log.warning("cross-service 硬折算异常(非阻断) vuln=%s: %s", vuln_id, exc)

                try:
                    await session.execute(text(
                        f"UPDATE vulnerabilities SET {', '.join(sets)} WHERE id = :id"
                    ), params)
                except Exception as exc:  # noqa: BLE001
                    log.warning("vuln final-state writeback failed (non-blocking) id=%s: %s", vuln_id, exc)
                    from core.quality_issues import record_persistence_issue
                    record_persistence_issue(
                        task_id, "persist_vuln_final_state", f"vuln={vuln_id}", str(exc),
                    )

            # Access-control risk review: collect at-risk endpoints (doc section 12)
            if vuln_type == "access_control" and endpoint_id is not None:
                if decision.verdict != "downgraded":
                    access_control_eps.add(endpoint_id)

        # Endpoint final-state aggregation (doc section 12)
        await _persist_endpoint_final_state(session, task_id, access_control_eps)
    log.info("vuln review persist task=%s: %s", task_id, stats)
    return stats



_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


async def _persist_endpoint_final_state(
    session, task_id: str, access_control_eps: set[int],
) -> None:
    """Aggregate per-endpoint final state from vulnerabilities + write back (doc section 12).

    For each endpoint in this task:
    - max_final_risk_level: highest final_severity (fallback to severity) across vulns
    - has_confirmed_vulnerability: any vuln with status='confirmed'
    - has_sensitive_data_leak: any vuln with sensitive_data_impact=true
    - has_access_control_risk: from access_control review targets
    - has_quality_issue: any vuln with quality_issue_flag=true
    - final_review_status: 'completed' / 'partial' / 'pending'
    - final_review_summary: short text summary
    """
    rows = (await session.execute(text(
        "SELECT endpoint_id, status, severity, original_severity, final_severity, "
        "sensitive_data_impact, quality_issue_flag, reflection_status "
        "FROM vulnerabilities WHERE task_id = :t"
    ), {"t": task_id})).fetchall()

    by_ep: dict[int, list] = {}
    for row in rows:
        by_ep.setdefault(row[0], []).append(row)

    for ep_id, vulns in by_ep.items():
        max_sev = ""
        max_rank = -1
        has_confirmed = False
        has_leak = False
        has_qi = False
        all_reviewed = True
        for v in vulns:
            sev = v[3] or v[2] or ""  # final_severity or original_severity or severity
            if v[4]:  # final_severity takes precedence
                sev = v[4]
            rank = _SEVERITY_RANK.get(sev, -1)
            if rank > max_rank:
                max_rank = rank
                max_sev = sev
            if v[1] == "confirmed":
                has_confirmed = True
            if v[5]:
                has_leak = True
            if v[6]:
                has_qi = True
            if v[7] is None:
                all_reviewed = False

        parts = []
        if has_confirmed:
            parts.append(f"confirmed vulns (max={max_sev})")
        if ep_id in access_control_eps:
            parts.append("access-control risk")
        if has_leak:
            parts.append("sensitive data leak")
        if has_qi:
            parts.append("quality issues")
        if not parts:
            parts.append("no confirmed risk")

        try:
            await session.execute(text("""
                UPDATE endpoints SET
                    max_final_risk_level = :mrl,
                    has_confirmed_vulnerability = :hcv,
                    has_sensitive_data_leak = :hsdl,
                    has_access_control_risk = COALESCE(has_access_control_risk, FALSE) OR :hacr,
                    has_quality_issue = COALESCE(has_quality_issue, FALSE) OR :hqi,
                    final_review_status = :frs,
                    final_review_summary = :fsum
                WHERE id = :eid AND task_id = :tid
            """), {
                "mrl": max_sev or None,
                "hcv": has_confirmed,
                "hsdl": has_leak,
                "hacr": ep_id in access_control_eps,
                "hqi": has_qi,
                "frs": "completed" if all_reviewed else "partial",
                "fsum": "; ".join(parts),
                "eid": ep_id,
                "tid": task_id,
            })
        except Exception as exc:  # noqa: BLE001
            log.warning("endpoint final-state writeback failed (non-blocking) ep=%s: %s", ep_id, exc)
            from core.quality_issues import record_persistence_issue
            record_persistence_issue(
                task_id, "persist_endpoint_final_state", f"endpoint={ep_id}", str(exc),
            )

    # Endpoints with access-control risk but no vuln rows still need flagging
    for ep_id in access_control_eps:
        if ep_id not in by_ep:
            try:
                await session.execute(text("""
                    UPDATE endpoints SET
                        has_access_control_risk = TRUE,
                        final_review_status = COALESCE(final_review_status, 'completed'),
                        final_review_summary = COALESCE(NULLIF(final_review_summary, ''), 'access-control risk')
                    WHERE id = :eid AND task_id = :tid
                """), {"eid": ep_id, "tid": task_id})
            except Exception as exc:  # noqa: BLE001
                log.warning("access-control endpoint flag failed (non-blocking) ep=%s: %s", ep_id, exc)
                from core.quality_issues import record_persistence_issue
                record_persistence_issue(
                    task_id, "persist_access_control_flag", f"endpoint={ep_id}", str(exc),
                )


