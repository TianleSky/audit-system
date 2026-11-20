"""集中式查询(H2)。所有按 task_id 读 endpoints/security_profile/blackboard 的 SQL 收敛于此。

新增: endpoint_audit_task 原子领取 / 状态标记 / 过期回收(方案 §7.2)。
V2: endpoint_auth_decisions 同事务原子持久化 + endpoints 摘要投影(§5.3)。
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import text

from db.session import session_scope


def _maybe_json(v: Any) -> Any:
    if isinstance(v, str):
        try:
            return json.loads(v)
        except (json.JSONDecodeError, TypeError):
            return v
    return v


def _coerce_auth_status(v: Any) -> str:
    s = str(v or "").strip().lower()
    return s if s in {"auth", "unauth"} else "unauth"


async def load_endpoints(task_id: str) -> list[dict]:
    async with session_scope() as session:
        rows = (await session.execute(text(
            "SELECT id, http_method, path, controller, function_name, file_path, "
            "start_line, end_line, auth_status, auth_type, auth_methods, auth_evidence, "
            "inputs, outputs, description, security_annotations, "
            "auth_analysis_state, auth_mode, auth_reason_code, auth_evidence_grade, "
            "auth_decision_source, auth_decision_id, auth_analyzer_version, "
            "auth_source_commit, auth_analyzed_at "
            "FROM endpoints WHERE task_id = :tid ORDER BY id"
        ), {"tid": task_id})).fetchall()
    out: list[dict] = []
    for r in rows:
        ep = {
            "id": r[0], "http_method": r[1], "path": r[2], "controller": r[3],
            "function_name": r[4], "file_path": r[5], "start_line": r[6], "end_line": r[7],
            "auth_status": _coerce_auth_status(r[8]), "auth_type": r[9],
            "auth_methods": r[10] or [], "auth_evidence": r[11],
            "inputs": r[12] or [], "outputs": r[13], "description": r[14] or "",
            "security_annotations": r[15] or [],
            # ── V2 鉴权决策摘要(§5.2)──
            "auth_analysis_state": r[16] or "incomplete",
            "auth_mode": r[17] or "none",
            "auth_reason_code": r[18] or "analysis_not_completed",
            "auth_evidence_grade": r[19] or "none",
            "auth_decision_source": r[20] or "default_unauth",
            "auth_decision_id": str(r[21]) if r[21] is not None else None,
            "auth_analyzer_version": r[22] or "",
            "auth_source_commit": r[23] or "",
            "auth_analyzed_at": r[24],
        }
        for k in ("auth_methods", "auth_evidence", "inputs", "outputs", "security_annotations"):
            ep[k] = _maybe_json(ep[k])
        out.append(ep)
    return out


async def load_security_profile(task_id: str) -> dict | None:
    async with session_scope() as session:
        row = (await session.execute(text(
            "SELECT auth_framework, auth_mechanism, tech_stack, has_global_input_filter, "
            "has_global_output_filter, input_filter_conclusion, output_filter_conclusion, "
            "summary, auth_methods FROM security_profile WHERE task_id = :tid"
        ), {"tid": task_id})).first()
    if not row:
        return None
    sp = {
        "auth_framework": row[0] or "", "auth_mechanism": row[1] or "",
        "tech_stack": row[2] or [], "has_global_input_filter": row[3],
        "has_global_output_filter": row[4], "input_filter_conclusion": row[5],
        "output_filter_conclusion": row[6], "summary": row[7] or "",
        "auth_methods": row[8] or {},
    }
    for k in ("tech_stack", "input_filter_conclusion", "output_filter_conclusion", "auth_methods"):
        sp[k] = _maybe_json(sp[k])
    return sp


async def load_blackboard_facts(task_id: str) -> list[dict]:
    async with session_scope() as session:
        rows = (await session.execute(text(
            "SELECT id, kind, name, written_by, conclusion, "
            "scope_endpoint_ids, scope_vuln_types, evidence_grade "
            "FROM blackboard_facts WHERE task_id = :tid"
        ), {"tid": task_id})).mappings().all()
    out: list[dict] = []
    for row in rows:
        out.append({
            "fact_id": row["id"], "kind": row["kind"], "name": row["name"] or "",
            "written_by": row["written_by"] or "", "conclusion": row["conclusion"] or "",
            "scope_endpoint_ids": row["scope_endpoint_ids"] or [],
            "scope_vuln_types": row["scope_vuln_types"] or [],
            "evidence_grade": row["evidence_grade"] or "weak",
        })
    return out


# ─────────────────────────────────────────────────────────────────────────────
# Endpoint Worker Pool: 原子领取 / 状态标记 / 过期回收 (方案 §7.2)
# ─────────────────────────────────────────────────────────────────────────────

_CLAIM_SQL = text("""\
WITH next_item AS (
    SELECT id FROM endpoint_audit_task
    WHERE task_id = :task_id
      AND status IN ('pending', 'retrying')
      AND attempts < :max_attempts
      AND (next_retry_at IS NULL OR next_retry_at <= NOW())
    ORDER BY endpoint_id
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE endpoint_audit_task t
SET status = 'running', attempts = attempts + 1,
    worker_id = :worker_id, started_at = NOW(), finished_at = NULL, error = '',
    lease_expires_at = NOW() + (:lease_seconds * INTERVAL '1 second'), updated_at = NOW()
FROM next_item WHERE t.id = next_item.id
RETURNING t.id, t.endpoint_id, t.attempts
""")


async def claim_next_endpoint(
    task_id: str,
    worker_id: str,
    *,
    max_attempts: int = 2,
    lease_seconds: int = 900,
) -> dict | None:
    """原子领取下一个待处理 endpoint。返回 {id, endpoint_id, attempts} 或 None。"""
    async with session_scope() as session:
        row = (await session.execute(_CLAIM_SQL, {
            "task_id": task_id,
            "worker_id": worker_id,
            "max_attempts": max_attempts,
            "lease_seconds": lease_seconds,
        })).first()
    if row is None:
        return None
    return {"id": row[0], "endpoint_id": row[1], "attempts": row[2]}


async def mark_endpoint_success(
    task_id: str,
    endpoint_id: int,
    *,
    source_status: str = "done",
    source_block_count: int = 0,
    source_char_count: int = 0,
    selected_types: list | None = None,
) -> None:
    """标记 endpoint 审计成功。"""
    async with session_scope() as session:
        await session.execute(text(
            "UPDATE endpoint_audit_task SET "
            "status = 'success', finished_at = NOW(), error = '', "
            "source_status = :ss, source_block_count = :sbc, "
            "source_char_count = :scc, selected_types = :st, "
            "lease_expires_at = NULL, updated_at = NOW() "
            "WHERE task_id = :t AND endpoint_id = :e"
        ), {
            "t": task_id, "e": endpoint_id,
            "ss": source_status, "sbc": source_block_count,
            "scc": source_char_count,
            "st": json.dumps(selected_types or []),
        })


async def mark_endpoint_retrying(
    task_id: str,
    endpoint_id: int,
    *,
    error: str = "",
    retry_delay_seconds: float = 10.0,
) -> None:
    """标记 endpoint 为 retrying，设置 next_retry_at 退避。"""
    async with session_scope() as session:
        await session.execute(text(
            "UPDATE endpoint_audit_task SET "
            "status = 'retrying', error = :err, "
            "next_retry_at = NOW() + (:delay * INTERVAL '1 second'), "
            "lease_expires_at = NULL, updated_at = NOW() "
            "WHERE task_id = :t AND endpoint_id = :e"
        ), {
            "t": task_id, "e": endpoint_id,
            "err": error, "delay": retry_delay_seconds,
        })


async def mark_endpoint_failed(
    task_id: str,
    endpoint_id: int,
    *,
    error: str = "",
) -> None:
    """标记 endpoint 为永久失败。"""
    async with session_scope() as session:
        await session.execute(text(
            "UPDATE endpoint_audit_task SET "
            "status = 'failed', finished_at = NOW(), error = :err, "
            "lease_expires_at = NULL, updated_at = NOW() "
            "WHERE task_id = :t AND endpoint_id = :e"
        ), {"t": task_id, "e": endpoint_id, "err": error})


async def recover_stale_leases(task_id: str) -> int:
    """回收租约过期的 running 行 → retrying。返回回收数量。"""
    async with session_scope() as session:
        result = await session.execute(text(
            "UPDATE endpoint_audit_task SET "
            "status = 'retrying', lease_expires_at = NULL, "
            "error = 'lease expired (worker crash/timeout)', updated_at = NOW() "
            "WHERE task_id = :t AND status = 'running' "
            "AND lease_expires_at IS NOT NULL AND lease_expires_at < NOW()"
        ), {"t": task_id})
        return result.rowcount  # type: ignore[return-value]


async def ensure_endpoint_tasks(task_id: str, endpoint_ids: list[int]) -> None:
    """确保 endpoint_audit_task 中存在对应行(幂等 INSERT ON CONFLICT DO NOTHING)。"""
    if not endpoint_ids:
        return
    async with session_scope() as session:
        for eid in endpoint_ids:
            await session.execute(text(
                "INSERT INTO endpoint_audit_task (task_id, endpoint_id, status) "
                "VALUES (:t, :e, 'pending') ON CONFLICT (task_id, endpoint_id) DO NOTHING"
            ), {"t": task_id, "e": eid})


# ─────────────────────────────────────────────────────────────────────────────
# V2 鉴权决策原子持久化(§5.3):同事务插入不可变 decision + 严格投影更新摘要
# ─────────────────────────────────────────────────────────────────────────────


async def persist_auth_decision_atomic(
    *,
    task_id: str,
    endpoint_id: int,
    auth_status: str,
    analysis_state: str,
    auth_mode: str,
    reason_code: str,
    decision_source: str,
    evidence_grade: str,
    evidence_version: str,
    evidence_bundle: dict,
    source_commit: str = "",
    analyzer_version: str = "",
    config_snapshot_hash: str = "",
):
    """同一事务完成(§5.3 写入流程):

    1. 插入新的不可变 decision(supersedes 指向同 endpoint 上一决策)。
    2. 使用严格投影结果更新 endpoints.auth_* 摘要与 auth_decision_id。
    3. 新决策落地后旧复审字段自动失效(§5.7)。
    4. 事务提交后才允许下游消费(session_scope 自动 commit)。

    返回 PersistedAuthDecision 实例。若 DB CHECK ck_endpoint_auth_proof 拒绝
    非法 auth 写入,异常会向上传播并回滚,绝不静默成功。
    """
    from agents.auth_decision_service import PersistedAuthDecision

    if auth_status not in {"auth", "unauth"}:
        raise ValueError(f"auth_status must be two-state, got {auth_status!r}")

    decision_id = uuid.uuid4()
    async with session_scope() as session:
        prev = (await session.execute(text(
            "SELECT id FROM endpoint_auth_decisions "
            "WHERE task_id = :t AND endpoint_id = :e "
            "ORDER BY created_at DESC, id DESC LIMIT 1"
        ), {"t": task_id, "e": endpoint_id})).first()
        supersedes_id = prev[0] if prev else None

        await session.execute(text(
            "INSERT INTO endpoint_auth_decisions "
            "(id, task_id, endpoint_id, supersedes_id, auth_status, analysis_state, "
            " auth_mode, reason_code, decision_source, evidence_grade, evidence_version, "
            " evidence_bundle, source_commit, analyzer_version, config_snapshot_hash) "
            "VALUES (:id, :t, :e, :sup, :st::auth_status_enum, :astate, "
            " :amode, :rcode, :dsource, :egrade, :ever, "
            " :ebundle::jsonb, :scommit, :aver, :chash)"
        ), {
            "id": decision_id, "t": task_id, "e": endpoint_id, "sup": supersedes_id,
            "st": auth_status, "astate": analysis_state, "amode": auth_mode,
            "rcode": reason_code, "dsource": decision_source, "egrade": evidence_grade,
            "ever": evidence_version, "ebundle": json.dumps(evidence_bundle, ensure_ascii=False),
            "scommit": source_commit, "aver": analyzer_version, "chash": config_snapshot_hash,
        })

        prev_ep = (await session.execute(text(
            "SELECT auth_status::text, auth_decision_id FROM endpoints WHERE id = :e"
        ), {"e": endpoint_id})).first()
        if prev_ep is None:
            raise ValueError(f"endpoint {endpoint_id} not found")

        upd = await session.execute(text(
            "UPDATE endpoints SET "
            "auth_status = :st::auth_status_enum, "
            "auth_analysis_state = :astate, auth_mode = :amode, "
            "auth_reason_code = :rcode, auth_evidence_grade = :egrade, "
            "auth_decision_source = :dsource, auth_decision_id = :did, "
            "auth_analyzer_version = :aver, auth_source_commit = :scommit, "
            "auth_analyzed_at = NOW(), auth_evidence = :ebundle::jsonb, "
            "updated_at = NOW() "
            "WHERE id = :e"
        ), {
            "st": auth_status, "astate": analysis_state, "amode": auth_mode,
            "rcode": reason_code, "egrade": evidence_grade, "dsource": decision_source,
            "did": decision_id, "aver": analyzer_version, "scommit": source_commit,
            "ebundle": json.dumps(evidence_bundle, ensure_ascii=False), "e": endpoint_id,
        })
        if upd.rowcount != 1:  # type: ignore[union-attr]
            raise ValueError(f"endpoint {endpoint_id} summary update failed")

        # §5.7:新决策落地后旧复审必须自动失效,不能新决策配旧复审字段
        if prev_ep[0] != auth_status or prev_ep[1] is not None:
            await session.execute(text(
                "UPDATE endpoints SET auth_review_status = NULL, auth_effective = NULL, "
                "auth_review_reason = 'invalidated_by_new_auth_decision' "
                "WHERE id = :e"
            ), {"e": endpoint_id})

        created_at = (await session.execute(text(
            "SELECT created_at FROM endpoint_auth_decisions WHERE id = :id"
        ), {"id": decision_id})).scalar()

    return PersistedAuthDecision(
        decision_id=str(decision_id),
        task_id=task_id,
        endpoint_id=endpoint_id,
        supersedes_id=str(supersedes_id) if supersedes_id else None,
        auth_status=auth_status,
        analysis_state=analysis_state,
        auth_mode=auth_mode,
        reason_code=reason_code,
        decision_source=decision_source,
        evidence_grade=evidence_grade,
        evidence_version=evidence_version,
        evidence_bundle=evidence_bundle,
        source_commit=source_commit,
        analyzer_version=analyzer_version,
        config_snapshot_hash=config_snapshot_hash,
        created_at=created_at,
    )


async def load_latest_auth_decision(task_id: str, endpoint_id: int) -> dict | None:
    """读取某 endpoint 最新不可变决策(按 created_at DESC)。"""
    async with session_scope() as session:
        row = (await session.execute(text(
            "SELECT id, supersedes_id, auth_status::text, analysis_state, auth_mode, "
            "reason_code, decision_source, evidence_grade, evidence_version, "
            "evidence_bundle, source_commit, analyzer_version, config_snapshot_hash, created_at "
            "FROM endpoint_auth_decisions "
            "WHERE task_id = :t AND endpoint_id = :e "
            "ORDER BY created_at DESC, id DESC LIMIT 1"
        ), {"t": task_id, "e": endpoint_id})).first()
    if row is None:
        return None
    return {
        "id": str(row[0]), "supersedes_id": str(row[1]) if row[1] else None,
        "auth_status": _coerce_auth_status(row[2]), "analysis_state": row[3],
        "auth_mode": row[4], "reason_code": row[5], "decision_source": row[6],
        "evidence_grade": row[7], "evidence_version": row[8],
        "evidence_bundle": _maybe_json(row[9]) or {},
        "source_commit": row[10] or "", "analyzer_version": row[11] or "",
        "config_snapshot_hash": row[12] or "", "created_at": row[13],
    }
