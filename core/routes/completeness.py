"""路由完整性门禁(方案 §6.4)。

complete 必须同时满足:
1. raw_mapping_annotation_count == parsed_registration_count
2. unconsumed_annotation_locations == []
3. unique_endpoint_count == persisted_endpoint_count
4. 每个接口都有 handler file/signature/source hash

若门禁不是 complete:
- 已发现接口仍以 unauth 初始状态入库并继续审计;
- 任务不得被标记为"全量扫描完成";
- agent_artifacts 必须记录缺口和未消费注解位置;
- 允许自动重试其他 Provider,但不得用 LLM 的"看起来完整"替代门禁。

检测到某框架依赖/配置却没有启用对应 Provider → status 必须为 partial。
"""
from __future__ import annotations

import hashlib
from typing import Literal

from pydantic import BaseModel, Field

from core.routes.models import RouteCandidate


class RouteCompletenessReport(BaseModel):
    status: Literal["complete", "partial", "failed"]
    raw_mapping_annotation_count: int
    parsed_registration_count: int
    unique_endpoint_count: int
    persisted_endpoint_count: int
    unconsumed_annotation_locations: list[dict] = Field(default_factory=list)
    ast_only_keys: list[str] = Field(default_factory=list)
    graph_only_keys: list[str] = Field(default_factory=list)
    duplicate_registrations: list[dict] = Field(default_factory=list)
    source_manifest_hash: str
    # 扩展证据(§6.5): 框架覆盖缺口
    detected_frameworks: list[str] = Field(default_factory=list)
    enabled_frameworks: list[str] = Field(default_factory=list)
    disabled_detected_frameworks: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)

    @property
    def is_complete(self) -> bool:
        return self.status == "complete"


def compute_source_manifest_hash(candidates: list[RouteCandidate]) -> str:
    """对全部候选的稳定指纹(排序后 sha256),作为 source_manifest_hash。"""
    payload = sorted(
        f"{c.endpoint_key}:{c.source_sha256}" for c in candidates
    )
    return hashlib.sha256("\n".join(payload).encode("utf-8")).hexdigest()


def build_completeness_report(
    *,
    candidates: list[RouteCandidate],
    raw_mapping_annotation_count: int,
    unconsumed_annotation_locations: list[dict] | None = None,
    persisted_endpoint_count: int = 0,
    ast_only_keys: list[str] | None = None,
    graph_only_keys: list[str] | None = None,
    duplicate_registrations: list[dict] | None = None,
    detected_frameworks: list[str] | None = None,
    enabled_frameworks: list[str] | None = None,
) -> RouteCompletenessReport:
    """按 §6.4 四条件评估路由完整性门禁。"""
    unconsumed = list(unconsumed_annotation_locations or [])
    ast_only = list(ast_only_keys or [])
    graph_only = list(graph_only_keys or [])
    duplicates = list(duplicate_registrations or [])
    detected = list(detected_frameworks or [])
    enabled = list(enabled_frameworks or [])
    disabled = sorted(set(detected) - set(enabled))

    parsed = len(candidates)
    unique_keys = {c.endpoint_key for c in candidates}
    unique_count = len(unique_keys)

    reasons: list[str] = []

    # 条件1: 原始注册注解数 == 已解析注册数
    if raw_mapping_annotation_count != parsed:
        reasons.append(
            f"raw({raw_mapping_annotation_count}) != parsed({parsed})"
        )
    # 条件2: 无未消费注解
    if unconsumed:
        reasons.append(f"unconsumed_annotations={len(unconsumed)}")
    # 条件3: 唯一接口数 == 已持久化数
    if unique_count != persisted_endpoint_count:
        reasons.append(
            f"unique({unique_count}) != persisted({persisted_endpoint_count})"
        )
    # 条件4: 每个接口都有 handler file/signature/source hash
    incomplete = [
        c.endpoint_key for c in candidates
        if not c.file_path or not c.signature or not c.source_sha256
    ]
    if incomplete:
        reasons.append(f"handler_evidence_missing={len(incomplete)}")
    # §6.5: 检测到框架却没启用 Provider
    if disabled:
        reasons.append(f"provider_not_enabled:{','.join(disabled)}")
    # 双 Provider 图侧缺口也降级(交叉验证不一致)
    if graph_only:
        reasons.append(f"graph_only_unresolved={len(graph_only)}")

    if parsed == 0 and raw_mapping_annotation_count > 0:
        status: Literal["complete", "partial", "failed"] = "failed"
        reasons.insert(0, "no_candidate_parsed_but_annotations_present")
    elif reasons:
        status = "partial"
    else:
        status = "complete"

    return RouteCompletenessReport(
        status=status,
        raw_mapping_annotation_count=raw_mapping_annotation_count,
        parsed_registration_count=parsed,
        unique_endpoint_count=unique_count,
        persisted_endpoint_count=persisted_endpoint_count,
        unconsumed_annotation_locations=unconsumed,
        ast_only_keys=ast_only,
        graph_only_keys=graph_only,
        duplicate_registrations=duplicates,
        source_manifest_hash=compute_source_manifest_hash(candidates),
        detected_frameworks=sorted(detected),
        enabled_frameworks=sorted(enabled),
        disabled_detected_frameworks=disabled,
        reasons=reasons,
    )
