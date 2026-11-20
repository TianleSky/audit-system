# -*- coding: utf-8 -*-
"""鉴权矛盾仲裁(改造 7,修 P7)— 全部确定性,零 LLM。

场景:漏洞描述声称「未登录/匿名/无需鉴权可直接访问」,但关联 endpoint
的 auth_status='auth'。两类结论自相矛盾,此前无任何仲裁环节。

处理流程:
  1. 读本任务 vulnerabilities + endpoints,筛出矛盾候选;
  2. 用 callsite_verify 对 handler 源码确定性复核:
     - 确有强制鉴权调用点(verified_propagates) → 保留原判,给漏洞打
       auth_status_confirmed 标记;
     - 无强制鉴权调用点 / 仅吞异常变体 → UPDATE endpoints 为 unauth,
       auth_evidence.decision_source='arbitration',原结论留痕;
     - 源码不可读/截取失败 → 保守保留原判,不硬判;
  3. 所有动作 record_persistence_issue(stage=auth_arbiter) 留痕;
  4. 修正后若漏洞定级依赖「未授权」前提 → 经 dispute 通道建争议单(非阻断)。
"""

from __future__ import annotations

import json
import logging
import re
from types import SimpleNamespace

from sqlalchemy import text

from core.quality_issues import record_persistence_issue
from tools.gitnexus_audit.callsite_verify import (
    VERIFIED_PROPAGATES,
    check_exception_propagation,
    extract_function_body,
    find_callsite,
    read_source_file,
)

log = logging.getLogger("audit.auth_arbiter")

# 漏洞描述中出现这些措辞,即声称接口可无鉴权访问
_CONTRADICTION_RE = re.compile(
    r"未登录|匿名|无需鉴权可直接访问|无需鉴权|拦截器无效|不受保护|未做鉴权|无鉴权|未鉴权|绕过鉴权|未经鉴权"
)
# 漏洞定级依赖「未授权」前提的类型/措辞
_UNAUTH_PREMISE_RE = re.compile(r"未授权|越权|unauthorized|unauth", re.I)

_LOAD_ROWS = text(
    """
SELECT v.id AS vuln_id, v.vuln_type, v.description AS vuln_description,
       v.business_description,
       e.id AS endpoint_id, e.http_method, e.path, e.controller, e.function_name,
       e.file_path, e.start_line, e.auth_status, e.auth_type, e.auth_evidence
FROM vulnerabilities v
JOIN endpoints e ON v.endpoint_id = e.id
WHERE v.task_id = :task_id
"""
)

_UPDATE_ENDPOINT = text(
    """
UPDATE endpoints
SET auth_status = 'unauth',
    auth_type = '无',
    auth_evidence = COALESCE(auth_evidence, '{}'::jsonb) || CAST(:evidence AS jsonb),
    description = COALESCE(description, '') || :note,
    updated_at = NOW()
WHERE id = :endpoint_id AND task_id = :task_id
"""
)

_MARK_VULN_CONFIRMED = text(
    """
UPDATE vulnerabilities
SET reflection_feedback = COALESCE(reflection_feedback, '{}'::jsonb)
        || '{"auth_status_confirmed": true}'::jsonb,
    updated_at = NOW()
WHERE id = :vuln_id AND task_id = :task_id
"""
)

_PRIMITIVES_QUERY = text(
    """
SELECT auth_methods FROM security_profile WHERE task_id = :task_id LIMIT 1
"""
)


def _is_contradiction(vuln_description: str, business_description: str) -> bool:
    return bool(_CONTRADICTION_RE.search(vuln_description + " " + business_description))


def _candidate_auth_methods(row: dict, primitives: list[dict]) -> list[str]:
    """汇总候选鉴权方法名:接口证据 trace + 任务级 auth_primitives。"""
    names: list[str] = []
    ev = row.get("auth_evidence") or {}
    if isinstance(ev, dict):
        trace = ev.get("trace") or {}
        if isinstance(trace, dict) and trace.get("auth_method"):
            names.append(str(trace["auth_method"]))
        # 兼容旧嵌套结构
        nested = (ev.get("rule_engine") or {}).get("evidence") if isinstance(ev.get("rule_engine"), dict) else None
        if isinstance(nested, dict) and nested.get("auth_method"):
            names.append(str(nested["auth_method"]))
    for p in primitives:
        mn = str((p or {}).get("method_name") or "").strip()
        if mn:
            names.append(mn)
    # 去重保序
    seen: set[str] = set()
    out: list[str] = []
    for n in names:
        if n and n not in seen:
            seen.add(n)
            out.append(n)
    return out


def _reverify_handler(row: dict, repo_path: str, methods: list[str]) -> str:
    """对 handler 源码确定性复核。

    返回:
      "confirmed"   — 确有强制鉴权调用点(verified_propagates)
      "correct"     — 无强制鉴权调用点或仅吞异常变体 → 应修正为 unauth
      "not_checked" — 源码不可读/截取失败/无候选方法 → 保守保留原判
    """
    file_path = str(row.get("file_path") or "")
    start_line = row.get("start_line")
    if not repo_path or not file_path or not methods:
        return "not_checked"
    source = read_source_file(repo_path, file_path)
    if not source:
        return "not_checked"
    if not start_line:
        # 尝试按函数名定位定义行
        fn = str(row.get("function_name") or "")
        if not fn:
            return "not_checked"
        m = re.search(
            r"^\s*(?:[^\n]*(?:function|def)\s+" + re.escape(fn) + r"|[^\n]*\b" + re.escape(fn) + r"\s*\([^)\n]*\)\s*\{)",
            source,
            re.M,
        )
        if not m:
            return "not_checked"
        start_line = source.count("\n", 0, m.start()) + 1
    lang = "php" if file_path.lower().endswith(".php") else ("python" if file_path.lower().endswith(".py") else "java")
    extracted = extract_function_body(source, int(start_line), lang)
    if not extracted:
        return "not_checked"
    body, body_start = extracted

    for method in methods:
        if find_callsite(body, body_start, method) is None:
            continue
        if check_exception_propagation(body, method) == VERIFIED_PROPAGATES:
            return "confirmed"
    # 无调用点或仅吞异常/无法确认传播的变体 → 矛盾成立,应修正为 unauth
    return "correct"


async def arbitrate_auth_contradictions(task_id: str, repo_path: str = "") -> dict:
    """仲裁「漏洞声称未授权 vs endpoint auth_status=auth」矛盾。非阻断。"""
    from db.session import session_scope

    summary = {"candidates": 0, "corrected": 0, "confirmed": 0, "disputes": 0}

    async with session_scope() as session:
        rows = (await session.execute(_LOAD_ROWS, {"task_id": task_id})).mappings().all()
        sp_row = (await session.execute(_PRIMITIVES_QUERY, {"task_id": task_id})).first()

    primitives: list[dict] = []
    if sp_row and isinstance(sp_row[0], dict):
        primitives = sp_row[0].get("auth_primitives") or []
        if not isinstance(primitives, list):
            primitives = []

    dispute_inputs: list = []
    async with session_scope() as session:
        for row in rows:
            row = dict(row)
            status = str(row.get("auth_status") or "")
            if status != "auth":
                continue
            if not _is_contradiction(
                str(row.get("vuln_description") or ""),
                str(row.get("business_description") or ""),
            ):
                continue
            summary["candidates"] += 1
            ep_id = row.get("endpoint_id")
            methods = _candidate_auth_methods(row, primitives)
            verdict = _reverify_handler(row, repo_path, methods)

            if verdict == "confirmed":
                summary["confirmed"] += 1
                await session.execute(
                    _MARK_VULN_CONFIRMED,
                    {"vuln_id": row.get("vuln_id"), "task_id": task_id},
                )
                record_persistence_issue(
                    task_id, "auth_arbiter", f"endpoint={ep_id}",
                    f"复核确认强制鉴权调用点存在,保留 auth 原判 (vuln={row.get('vuln_id')})",
                )
                continue

            if verdict != "correct":
                record_persistence_issue(
                    task_id, "auth_arbiter", f"endpoint={ep_id}",
                    "源码不可读或无法核验,保守保留原判",
                )
                continue

            # 修正为 unauth
            summary["corrected"] += 1
            original = {
                "auth_status": status,
                "auth_type": str(row.get("auth_type") or ""),
            }
            evidence_patch = {
                "decision_source": "arbitration",
                "matched_by": "auth_arbiter:handler_reverify",
                "confidence": "high",
                "pre_arbitration": original,
            }
            note = (
                f"\n[auth_arbiter 复审修正] 原判定 {original['auth_type'] or 'auth'},"
                "经 handler 源码复核未发现强制鉴权调用点(或仅吞异常变体调用),修正为无鉴权。"
            )
            await session.execute(
                _UPDATE_ENDPOINT,
                {
                    "endpoint_id": ep_id,
                    "task_id": task_id,
                    "evidence": json.dumps(evidence_patch, ensure_ascii=False),
                    "note": note,
                },
            )
            record_persistence_issue(
                task_id, "auth_arbiter", f"endpoint={ep_id}",
                f"矛盾仲裁修正 auth→unauth (vuln={row.get('vuln_id')}, "
                f"原 auth_type={original['auth_type']})",
            )
            # 定级依赖「未授权」前提 → 建争议单复核等级(非阻断)
            vuln_text = str(row.get("vuln_description") or "") + str(row.get("vuln_type") or "")
            if _UNAUTH_PREMISE_RE.search(vuln_text):
                dispute_inputs.append(
                    SimpleNamespace(
                        requires_dispute_case=True,
                        target_type="vulnerability",
                        target_id=str(row.get("vuln_id") or ""),
                        endpoint_id=ep_id,
                        conflict_type="auth_status_corrected",
                        missing_evidence=["endpoint auth_status corrected to unauth by arbiter"],
                        required_action="missing_auth_evidence",
                        original_conclusion=original,
                        feedback={"arbitration": "auth->unauth", "reason": "handler reverify"},
                    )
                )

    if dispute_inputs:
        try:
            from orchestration.dispute import create_dispute_cases

            cases = await create_dispute_cases(task_id, dispute_inputs)
            summary["disputes"] = len(cases)
        except Exception as exc:  # noqa: BLE001 — 非阻断
            log.warning("auth_arbiter 争议单创建失败(非阻断): %s", exc)

    if summary["candidates"]:
        log.info("auth_arbiter 仲裁完成 (task=%s): %s", task_id, summary)
    return summary
