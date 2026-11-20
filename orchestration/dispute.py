"""争议补证模块(M3a 契约层 + 数据层,暂不接入图)。

对应方案 §十二:复审证据不足或结论冲突时建争议单,规划补证回边。
"""

from __future__ import annotations

import json
import logging
from uuid import uuid4

from sqlalchemy import text

from db.enums import DisputeStatus

log = logging.getLogger("audit.dispute")

_REPROOF_TARGETS = {
    "missing_call_chain": "reproof_audit",
    "missing_auth_evidence": "reproof_auth",
}

_DISPUTE_INSERT = text("""
INSERT INTO dispute_case
    (dispute_id, task_id, target_type, target_id, endpoint_id,
     source_agent, challenged_agent, original_conclusion, review_conclusion,
     conflict_type, missing_evidence, required_action, status, created_at, updated_at)
VALUES
    (:dispute_id, :task_id, :target_type, :target_id, :endpoint_id,
     :source_agent, :challenged_agent,
     CAST(:original_conclusion AS JSONB), CAST(:review_conclusion AS JSONB),
     :conflict_type, CAST(:missing_evidence AS JSONB), :required_action,
     :status, NOW(), NOW())
""")

_STATUS_UPDATE = text("""
UPDATE dispute_case
SET status = :status, updated_at = NOW()
WHERE dispute_id = :dispute_id AND task_id = :task_id
""")

_RESOLVING_UPDATE = text("""
UPDATE dispute_case
SET status = :status, retry_count = retry_count + 1, updated_at = NOW()
WHERE dispute_id = :dispute_id AND task_id = :task_id
""")


def plan_reproof(dispute: dict) -> str | None:
    """required_action → 回边目标节点名;无法映射返回 None(转人工)。"""
    return _REPROOF_TARGETS.get(dispute.get("required_action", ""))


async def create_dispute_cases(task_id: str, review_results: list) -> list[dict]:
    """把 requires_dispute_case=True 的复审结果写入 dispute_case(status='open'),返回争议摘要列表。"""
    summaries: list[dict] = []
    rows: list[dict] = []

    for r in review_results:
        if not getattr(r, "requires_dispute_case", False):
            continue
        dispute_id = str(uuid4())
        target_type = getattr(r, "target_type", "") or ""
        target_id = str(getattr(r, "target_id", "") or "")
        endpoint_id = getattr(r, "endpoint_id", None)
        conflict_type = getattr(r, "conflict_type", "") or ""
        missing_evidence = getattr(r, "missing_evidence", None) or []
        if not isinstance(missing_evidence, list):
            missing_evidence = []
        required_action = getattr(r, "required_action", "") or ""
        original_conclusion = getattr(r, "original_conclusion", None) or {}
        if not isinstance(original_conclusion, dict):
            original_conclusion = {}
        feedback = getattr(r, "feedback", None) or {}
        if not isinstance(feedback, dict):
            feedback = {}

        rows.append({
            "dispute_id": dispute_id,
            "task_id": task_id,
            "target_type": target_type,
            "target_id": target_id,
            "endpoint_id": endpoint_id,
            "source_agent": "reflection",
            "challenged_agent": "",
            "original_conclusion": json.dumps(original_conclusion, ensure_ascii=False),
            "review_conclusion": json.dumps(feedback, ensure_ascii=False),
            "conflict_type": conflict_type,
            "missing_evidence": json.dumps(missing_evidence, ensure_ascii=False),
            "required_action": required_action,
            "status": DisputeStatus.OPEN.value,
        })
        summaries.append({
            "dispute_id": dispute_id,
            "endpoint_id": endpoint_id,
            "required_action": required_action,
            "conflict_type": conflict_type,
            "target_type": target_type,
            "target_id": target_id,
        })

    if not rows:
        return summaries

    try:
        from db.session import session_scope

        async with session_scope() as session:
            for params in rows:
                await session.execute(_DISPUTE_INSERT, params)
        log.info("争议单入库: %d 条 (task=%s)", len(rows), task_id)
    except Exception as exc:  # noqa: BLE001 — 非阻塞
        log.warning("争议单入库失败(非阻塞): %s", exc)

    return summaries


async def resolve_or_escalate(
    task_id: str,
    disputes: list[dict],
    round_: int,
    max_round: int,
) -> dict:
    """分流可补证争议与转人工争议,更新 dispute_case 状态。"""
    open_disputes: list[dict] = []
    manual: list[str] = []
    targets: set[str] = set()

    for dispute in disputes:
        dispute_id = dispute.get("dispute_id")
        if not dispute_id:
            continue
        target = plan_reproof(dispute)
        if round_ + 1 >= max_round or target is None:
            manual.append(dispute_id)
            try:
                from db.session import session_scope

                async with session_scope() as session:
                    await session.execute(_STATUS_UPDATE, {
                        "dispute_id": dispute_id,
                        "task_id": task_id,
                        "status": DisputeStatus.MANUAL_REVIEW.value,
                    })
            except Exception as exc:  # noqa: BLE001 — 非阻塞
                log.warning("争议单转人工更新失败(非阻塞): %s", exc)
        else:
            open_disputes.append(dispute)
            targets.add(target)
            try:
                from db.session import session_scope

                async with session_scope() as session:
                    await session.execute(_RESOLVING_UPDATE, {
                        "dispute_id": dispute_id,
                        "task_id": task_id,
                        "status": DisputeStatus.RESOLVING.value,
                    })
            except Exception as exc:  # noqa: BLE001 — 非阻塞
                log.warning("争议单补证更新失败(非阻塞): %s", exc)

    return {"open": open_disputes, "manual": manual, "targets": targets}


_CLOSE_UPDATE = text("""
UPDATE dispute_case
SET status = 'resolved', final_resolution = :resolution, updated_at = NOW()
WHERE dispute_id = :dispute_id AND task_id = :task_id
""")


async def close_dispute(task_id: str, dispute_id: str, resolution: str) -> None:
    """补证复验通过后关闭争议：status='resolved', final_resolution=resolution。落库非阻塞。"""
    try:
        from db.session import session_scope

        async with session_scope() as session:
            await session.execute(_CLOSE_UPDATE, {
                "dispute_id": dispute_id,
                "task_id": task_id,
                "resolution": resolution,
            })
    except Exception as exc:  # noqa: BLE001 — 非阻塞
        log.warning("争议单关闭更新失败(非阻塞): %s", exc)
