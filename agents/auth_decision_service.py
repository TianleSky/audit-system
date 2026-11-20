"""AuthDecisionService(V2 §11.1):全仓库唯一可以写最终 auth_status 的入口。

核心规则:
- 所有规则引擎、LLM、Trace、Reflection 都只能提交候选证据。
- 只有 ``AuthDecisionService.finalize()`` 可以写最终状态。
- 严格二态投影:auth 必须同时满足 analysis_state=proved + auth_mode=mandatory
  + evidence_grade=complete + 有效 AuthEvidenceBundleV2 + reason_code=proved_mandatory_auth。
- 禁止任何代码直接执行 ``ep.auth_status = "auth"``(由 lint/AST 测试保证,见 t29)。
- 任何阶段失败均记录内部失败原因,但最终安全投影为 unauth。
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from db.enums import AuthAnalysisState, AuthEvidenceGrade, AuthMode, AuthStatus
from db.schemas import (
    AUTH_EVIDENCE_VERSION,
    AUTH_REASON_CODES,
    AuthEvidenceBundleV2,
    parse_auth_evidence_bundle,
)

logger = logging.getLogger(__name__)

ANALYZER_VERSION = "auth_pipeline_v2.0"

# 唯一可以产生 auth 最终状态的原因码
_AUTH_GRANTING_REASON = "proved_mandatory_auth"


# ─────────────────────────────────────────────────────────────────────────────
# 持久化结果
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class PersistedAuthDecision:
    """finalize() 返回的已持久化不可变决策快照。"""

    decision_id: str
    task_id: str
    endpoint_id: int
    supersedes_id: str | None
    auth_status: str
    analysis_state: str
    auth_mode: str
    reason_code: str
    decision_source: str
    evidence_grade: str
    evidence_version: str
    evidence_bundle: dict = field(default_factory=dict)
    source_commit: str = ""
    analyzer_version: str = ANALYZER_VERSION
    config_snapshot_hash: str = ""
    created_at: datetime | None = None


# ─────────────────────────────────────────────────────────────────────────────
# 严格二态投影器(§4 目标架构 L 节点 / §5.2 CHECK 语义)
# ─────────────────────────────────────────────────────────────────────────────


def derive_evidence_grade(
    analysis_state: AuthAnalysisState,
    evidence: AuthEvidenceBundleV2 | None,
) -> AuthEvidenceGrade:
    """从内部状态与证据包推导证据完整度。

    AuthEvidenceBundleV2 实例本身已通过 model_validator 硬门禁,
    因此非空实例即 complete;解析失败在调用侧处理为 None → none。
    """
    if analysis_state == AuthAnalysisState.CONFLICTED:
        return AuthEvidenceGrade.CONFLICT
    if evidence is None:
        return AuthEvidenceGrade.NONE
    if analysis_state == AuthAnalysisState.FAILED:
        return AuthEvidenceGrade.PARTIAL
    if analysis_state == AuthAnalysisState.INCOMPLETE:
        return AuthEvidenceGrade.PARTIAL
    return AuthEvidenceGrade.COMPLETE


def project(
    analysis_state: AuthAnalysisState,
    auth_mode: AuthMode,
    evidence_grade: AuthEvidenceGrade,
    evidence: AuthEvidenceBundleV2 | None,
    reason_code: str,
) -> AuthStatus:
    """严格二态投影器:auth 必须被完整证明,否则一律 unauth。

    与 DB CHECK ``ck_endpoint_auth_proof`` 语义一致:
    auth ⇔ proved + mandatory + complete + 有效证据 + proved_mandatory_auth。
    """
    if (
        analysis_state == AuthAnalysisState.PROVED
        and auth_mode == AuthMode.MANDATORY
        and evidence_grade == AuthEvidenceGrade.COMPLETE
        and evidence is not None
        and reason_code == _AUTH_GRANTING_REASON
    ):
        return AuthStatus.AUTH
    return AuthStatus.UNAUTH


def coerce_reason_code(reason_code: str) -> str:
    """原因码必须结构化(§5.5):未知原因码不允许产生 auth,统一归位默认码。"""
    if reason_code in AUTH_REASON_CODES:
        return reason_code
    logger.warning("unknown auth reason_code %r, coerced to analysis_not_completed", reason_code)
    return "analysis_not_completed"


def coerce_analysis_state(value: Any) -> AuthAnalysisState:
    try:
        return AuthAnalysisState(str(value).strip().lower())
    except ValueError:
        return AuthAnalysisState.INCOMPLETE


def coerce_auth_mode(value: Any) -> AuthMode:
    try:
        return AuthMode(str(value).strip().lower())
    except ValueError:
        return AuthMode.NONE


# ─────────────────────────────────────────────────────────────────────────────
# AuthDecisionService
# ─────────────────────────────────────────────────────────────────────────────


class AuthDecisionService:
    """唯一写入入口。所有候选证据必须经 finalize() 才能落地为最终决策。"""

    def __init__(self, repository: Any | None = None):
        # repository 注入便于测试;默认使用 db.repository 的持久化函数
        self._repository = repository

    async def finalize(
        self,
        endpoint: Any,
        evidence: AuthEvidenceBundleV2 | dict | None,
        analysis_state: AuthAnalysisState | str,
        auth_mode: AuthMode | str,
        reason_code: str,
        decision_source: str,
    ) -> PersistedAuthDecision:
        """投影并原子持久化最终鉴权决策。

        endpoint 必须携带 task_id 与数据库 id(EndpointData / dict 均可)。
        证据不满足硬门禁时绝不“丢弃字段后继续写 auth”,
        而是生成 unauth + evidence_schema_rejected 决策并记录原始校验错误。
        """
        task_id = self._attr(endpoint, "task_id")
        endpoint_id = self._attr(endpoint, "endpoint_id") or self._attr(endpoint, "id")
        if not task_id or endpoint_id is None:
            raise ValueError(
                "AuthDecisionService.finalize requires endpoint.task_id and endpoint.id"
            )
        endpoint_id = int(endpoint_id)
        endpoint_key = self._attr(endpoint, "endpoint_key") or ""

        state = coerce_analysis_state(analysis_state)
        mode = coerce_auth_mode(auth_mode)
        code = coerce_reason_code(reason_code)

        # ── 证据硬门禁:解析失败 → unauth + evidence_schema_rejected ──
        schema_errors: list[str] = []
        bundle: AuthEvidenceBundleV2 | None = None
        raw_bundle: dict | None = None
        if isinstance(evidence, AuthEvidenceBundleV2):
            bundle = evidence
            raw_bundle = evidence.model_dump(mode="json")
        elif evidence is not None:
            raw_bundle = evidence if isinstance(evidence, dict) else {"raw": str(evidence)}
            bundle, schema_errors = parse_auth_evidence_bundle(raw_bundle)
        if bundle is None and evidence is not None:
            # 证据未过硬门禁:绝不丢弃字段后继续写 auth,安全投影为 unauth
            code = "evidence_schema_rejected"
        if bundle is None and code == _AUTH_GRANTING_REASON:
            # 无任何有效证据却声称可授权:记录原因并安全降级
            code = "evidence_schema_rejected"
            state = AuthAnalysisState.INCOMPLETE
        if code != _AUTH_GRANTING_REASON and state == AuthAnalysisState.PROVED:
            # 未给出可授权原因码却声称 proved:安全降级
            state = AuthAnalysisState.INCOMPLETE

        grade = derive_evidence_grade(state, bundle)
        status = project(state, mode, grade, bundle, code)

        # auth 决策必须附带真实证据包;unauth 也持久化已获得的证据/错误以便审计
        persisted_bundle: dict[str, Any]
        if raw_bundle is not None:
            persisted_bundle = dict(raw_bundle)
        elif bundle is not None:
            persisted_bundle = bundle.model_dump(mode="json")
        else:
            persisted_bundle = {"version": AUTH_EVIDENCE_VERSION, "endpoint_key": endpoint_key}
        if schema_errors:
            persisted_bundle["schema_errors"] = list(schema_errors)
        persisted_bundle.setdefault("version", AUTH_EVIDENCE_VERSION)

        source_commit = ""
        analyzer_version = ANALYZER_VERSION
        if bundle is not None:
            source_commit = bundle.source_commit or source_commit
            analyzer_version = bundle.analyzer_version or analyzer_version
        config_snapshot_hash = self._attr(endpoint, "config_snapshot_hash") or ""

        from db import repository as repo

        repo_obj = self._repository or repo
        persisted = await repo_obj.persist_auth_decision_atomic(
            task_id=str(task_id),
            endpoint_id=endpoint_id,
            auth_status=status.value,
            analysis_state=state.value,
            auth_mode=mode.value,
            reason_code=code,
            decision_source=decision_source,
            evidence_grade=grade.value,
            evidence_version=AUTH_EVIDENCE_VERSION,
            evidence_bundle=persisted_bundle,
            source_commit=source_commit,
            analyzer_version=analyzer_version,
            config_snapshot_hash=config_snapshot_hash,
        )
        return persisted

    async def finalize_default_unauth(
        self,
        endpoint: Any,
        *,
        reason_code: str = "analysis_not_completed",
        decision_source: str = "default_unauth",
    ) -> PersistedAuthDecision:
        """为尚未完成分析的接口写默认 unauth 决策(§5.2:不允许出现 unknown)。"""
        return await self.finalize(
            endpoint,
            None,
            AuthAnalysisState.INCOMPLETE,
            AuthMode.NONE,
            reason_code,
            decision_source,
        )

    @staticmethod
    def _attr(obj: Any, name: str) -> Any:
        if isinstance(obj, dict):
            return obj.get(name)
        return getattr(obj, name, None)


# 单例:全仓库所有最终 auth_status 写入必须经过该实例
auth_decision_service = AuthDecisionService()
