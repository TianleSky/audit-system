"""JSONB 字段 pydantic 校验模型。

对应文档 §5「JSONB 字段校验层 (D6)」。所有由 LLM 产出并入库的 jsonb 字段,必须经过
pydantic 模型校验才能写入,禁止直接把 LLM 输出的 JSON 字符串塞进数据库。

校验流程:LLM 产出 JSON 文本 → json.loads → pydantic 校验 → 通过则 upsert,失败则丢弃。
LLMClient 不负责校验,校验在 Agent 层(写入 DB 前)。
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from db.enums import AuthStatus, ReflectionStatus, ReflectionVerdict, Severity, VulnStatus


# ── tasks.audit_plan ──


class SkippedType(BaseModel):
    type: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1)


class AuditPlan(BaseModel):
    """tasks.audit_plan jsonb。"""

    selected_types: list[str] = Field(..., min_length=1)
    skipped_types: list[SkippedType] = Field(default_factory=list)
    per_endpoint_hints: dict[str, Any] | None = None
    rationale: str = ""


# ── endpoints.auth_methods / auth_evidence / inputs / outputs ──


class AuthMethod(BaseModel):
    type: str = Field(..., min_length=1)
    location: str = ""


class AuthEvidence(BaseModel):
    auth_description: str = ""
    description: str = ""
    rule: str = ""
    annotation: str = ""
    file_path: str = ""
    line: int | None = None
    # —— 确定性判定溯源(规则引擎/追溯/仲裁平铺写入)——
    decision_source: str = ""      # rule_engine_trace_direct | rule_engine_trace_indirect
                                   # | rule_engine_url | rule_engine_annotation | llm_phase2b | arbitration
    matched_by: str = ""           # 规则引擎 matched_by 原文
    trace: dict | None = None      # {auth_class, auth_method, failure_behavior, hops,
                                   #  call_chain:[{function,file,line}], callsite_line}
    intermediate_check: str = ""   # verified_propagates | swallows_exception | not_checked
    confidence: str = ""           # high | medium | low
    fake_lock: bool = False
    fake_lock_reason: str = ""


# ── V2 决策原因码(§5.5):结构化原因码,禁止只靠自然语言 ──

AUTH_REASON_CODES: frozenset[str] = frozenset(
    {
        "proved_mandatory_auth",
        "route_unverified",
        "route_inventory_incomplete",
        "no_auth_mechanism",
        "optional_auth",
        "conditional_auth",
        "config_unverified",
        "config_bypass_enabled",
        "alternative_unauth_path",
        "early_success_return",
        "exception_swallowed",
        "callsite_unverified",
        "receiver_owner_mismatch",
        "signature_mismatch",
        "call_chain_incomplete",
        "unsupported_control_flow",
        "llm_parse_failed",
        "llm_output_missing_endpoint",
        "tool_failed",
        "analysis_timeout",
        "evidence_schema_rejected",
        "reflection_failed",
        "reflection_disagreed",
        "legacy_unverified",
        "dependency_version_unverified",  # §13.2 第三方依赖精确版本证明
        "analysis_not_completed",  # §5.2 接口创建时的默认原因码
    }
)

AUTH_EVIDENCE_VERSION = "auth_evidence_v2"


# ── V2 完整鉴权证据模型(§5.4)──
# 不再使用只有少量平铺字段的 AuthEvidence 作为最终证据模型。


class SymbolRef(BaseModel):
    """确定性符号引用:language + normalized file path + owner FQN + method + signature。"""

    language: str = Field(..., min_length=1)
    file_path: str = Field(..., min_length=1)
    owner_fqn: str = Field(..., min_length=1)
    method_name: str = Field(..., min_length=1)
    signature: str
    start_line: int
    end_line: int | None = None
    source_sha256: str = Field(..., min_length=8)


class RouteRegistrationEvidence(BaseModel):
    endpoint_key: str = Field(..., min_length=1)
    http_method: str = Field(..., min_length=1)
    normalized_path: str = Field(..., min_length=1)
    handler: SymbolRef
    annotation_file: str
    annotation_line: int
    annotation_text: str
    parser_sources: list[str] = Field(default_factory=list)
    provider_agreement: bool
    registration_verified: bool


class CallEdgeEvidence(BaseModel):
    caller: SymbolRef
    callee: SymbolRef
    callsite_line: int
    callsite_column: int | None = None
    receiver_expression: str
    receiver_static_type: str
    owner_verified: bool
    signature_verified: bool
    source_callsite_verified: bool
    exception_propagation: str


class ControlFlowEvidence(BaseModel):
    guard_node: str
    normal_return_lines: list[int] = Field(default_factory=list)
    pre_guard_return_lines: list[int] = Field(default_factory=list)
    business_effect_lines: list[int] = Field(default_factory=list)
    guard_dominates_all_success_paths: bool
    failure_always_terminates: bool
    unsupported_constructs: list[str] = Field(default_factory=list)


class ConfigEvidence(BaseModel):
    key: str = Field(..., min_length=1)
    declared_default: str | None = None
    deployment_value: str | None = None
    source: str = Field(..., min_length=1)
    precedence: int
    source_sha256: str = ""
    proven: bool
    bypass_when: str = ""


class AuthEvidenceBundleV2(BaseModel):
    """V2 完整鉴权证据包。

    model_validator(mode="after") 执行 auth 硬门禁:模型不满足时不能“丢弃字段后
    继续写 auth”,调用方(AuthDecisionService)应捕获 ValidationError 并生成
    unauth + evidence_schema_rejected 决策,同时记录原始校验错误。
    """

    version: Literal["auth_evidence_v2"]
    endpoint_key: str = Field(..., min_length=1)
    route: RouteRegistrationEvidence
    mechanism_kind: str = Field(..., min_length=1)
    primitive: SymbolRef | None = None
    call_chain: list[CallEdgeEvidence] = Field(default_factory=list)
    control_flow: ControlFlowEvidence
    config: list[ConfigEvidence] = Field(default_factory=list)
    has_alternative_unauth_path: bool
    has_bypass: bool
    bypass_reasons: list[str] = Field(default_factory=list)
    evidence_refs: list[dict] = Field(default_factory=list)
    quality_flags: list[str] = Field(default_factory=list)
    source_commit: str = ""
    analyzer_version: str = ""

    @model_validator(mode="after")
    def _auth_hard_gate(self) -> "AuthEvidenceBundleV2":
        """auth 硬门禁:任何一项不满足即拒绝该证据包支撑 auth 结论。"""
        errors: list[str] = []
        if not self.route.registration_verified:
            errors.append("route_unverified")
        if not self.route.provider_agreement:
            errors.append("route_provider_disagreement")
        if not self.route.parser_sources:
            errors.append("route_parser_sources_missing")
        if self.has_alternative_unauth_path:
            errors.append("alternative_unauth_path")
        if self.has_bypass:
            errors.append(
                "bypass_present:" + ",".join(self.bypass_reasons)
                if self.bypass_reasons
                else "bypass_present"
            )
        if not self.call_chain:
            errors.append("call_chain_incomplete")
        for i, edge in enumerate(self.call_chain):
            if not edge.owner_verified:
                errors.append(f"call_chain[{i}].receiver_owner_mismatch")
            if not edge.signature_verified:
                errors.append(f"call_chain[{i}].signature_mismatch")
            if not edge.source_callsite_verified:
                errors.append(f"call_chain[{i}].callsite_unverified")
        if not self.control_flow.guard_dominates_all_success_paths:
            errors.append("early_success_return")
        if not self.control_flow.failure_always_terminates:
            errors.append("exception_swallowed")
        if self.control_flow.unsupported_constructs:
            errors.append("unsupported_control_flow:" + ",".join(self.control_flow.unsupported_constructs))
        for c in self.config:
            if not c.proven:
                errors.append(f"config_unverified:{c.key}")
        if errors:
            raise ValueError("auth evidence hard gate failed: " + "; ".join(errors))
        return self


def parse_auth_evidence_bundle(raw: Any) -> tuple[AuthEvidenceBundleV2 | None, list[str]]:
    """安全解析 V2 证据包。返回 (bundle|None, 校验错误列表)。

    失败时调用方必须生成 unauth + evidence_schema_rejected 决策,
    并把 errors 记入 decision 的 evidence_bundle,禁止降级成部分字段写 auth。
    """
    if raw is None:
        return None, ["evidence_bundle_missing"]
    if isinstance(raw, str):
        import json

        try:
            raw = json.loads(raw)
        except (json.JSONDecodeError, ValueError) as exc:
            return None, [f"evidence_bundle_not_json: {exc}"]
    try:
        return AuthEvidenceBundleV2.model_validate(raw), []
    except Exception as exc:  # pydantic ValidationError 及硬门禁 ValueError
        return None, [str(exc)]


# ── V2 鉴权机制清单契约(§5.6):修复 auth_methods dict/list 漂移 ──


class AuthMechanism(BaseModel):
    """单个鉴权机制候选(Filter/Interceptor/AOP/自定义 primitive 容器等)。"""

    mechanism_kind: str = Field(..., min_length=1)
    name: str = ""
    owner_fqn: str = ""
    file_path: str = ""
    line: int | None = None
    scope: str = ""  # 作用域描述(module / url pattern / pointcut)
    registration_evidence_id: str = ""
    evidence: str = ""


class AuthAnnotationMechanism(BaseModel):
    """注解型鉴权机制:必须携带 args 与作用域,禁止只按名称归并(§11.4)。"""

    annotation_name: str = Field(..., min_length=1)
    args: str = ""
    target_kind: str = ""  # class | method
    owner_fqn: str = ""
    method_name: str = ""
    file_path: str = ""
    line: int | None = None
    module: str = ""
    application_context: str = ""
    method_security_enabled: bool = False
    processor_registered: bool = False
    evidence: str = ""


class ScopedAuthRule(BaseModel):
    """作用域化 URL 鉴权规则(§11.4):保留框架真实语义,禁止通用 specificity 简化。"""

    rule_id: str = Field(..., min_length=1)
    framework: str
    module: str
    application_context: str
    declaration_order: int
    http_method: str
    path_pattern: str
    expression: str
    action: Literal["protect", "permit", "deny"]
    registration_evidence_id: str
    effective: bool


class AuthPrimitiveCandidate(BaseModel):
    """Phase2a 鉴权 primitive 候选(§7.1):只是候选,必须经确定性验证器核验。"""

    language: str
    method_name: str = Field(..., min_length=1)
    class_name: str = Field(..., min_length=1)
    owner_fqn: str = ""
    signature: str = ""
    file_path: str
    line: int
    claimed_failure_behavior: str
    claimed_mandatory: bool | None = None
    evidence: str
    source: Literal["llm", "framework_parser", "manual_rule"]


class AuthInventoryV2(BaseModel):
    """security_profile.auth_methods 统一契约(§5.6):明确 JSON object,默认 {}。

    所有读写点只能通过本模型校验,禁止同一字段有时 dict、有时 list。
    """

    mechanisms: list[AuthMechanism] = Field(default_factory=list)
    annotations: list[AuthAnnotationMechanism] = Field(default_factory=list)
    url_rules: list[ScopedAuthRule] = Field(default_factory=list)
    primitive_candidates: list[AuthPrimitiveCandidate] = Field(default_factory=list)


# ── V2 持久化结构化结果(§5.7):失败不能继续报告成功 ──


class PersistenceOutcome(BaseModel):
    success: bool
    expected: int
    persisted: int
    failed_keys: list[str] = Field(default_factory=list)
    error_kind: str = ""


class ParamSpec(BaseModel):
    name: str = Field(..., min_length=1)
    type: str = ""


# ── security_profile input/output_filter_conclusion ──


class FilterConclusion(BaseModel):
    component: str = ""
    file_path: str = ""
    coverage: str = ""
    evidence: str = ""


# ── vulnerabilities.evidence ──


def compute_evidence_hash(
    task_id: str,
    endpoint_id: int | str,
    vuln_type: str,
    file_path: str,
    line: int | str,
    sink_key: str,
    code_snippet: str,
) -> str:
    """evidence_hash = sha256(task_id + endpoint_id + vuln_type + file_path + line + sink_key + code_snippet_normalized)。"""
    normalized = re.sub(r"\s+", " ", (code_snippet or "")).strip()
    raw = f"{task_id}|{endpoint_id}|{vuln_type}|{file_path}|{line}|{sink_key}|{normalized}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class EvidenceItem(BaseModel):
    evidence_hash: str = Field(..., min_length=8)
    sink_key: str = ""
    code_snippet: str = ""
    file_path: str = ""
    line: int | None = None
    taint_flow: str = ""
    # 结构化污点证据(方案 §四/§十一:source→sink 完整链路 + 证据完整度)
    source: str = ""                          # 污点来源:请求参数名/请求体字段/header 等
    call_chain: list[dict] = Field(default_factory=list)  # [{function, file, line}] 有序调用链
    evidence_grade: str = ""                  # COMPLETE / PARTIAL / WEAK / CONFLICT(见 EvidenceGrade)
    exploit_conditions: str = ""              # 初步利用条件 / 前置条件

    @field_validator("evidence_hash")
    @classmethod
    def _check_hash(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError("evidence_hash 太短")
        return v


# ── report_templates.variables_schema ──


class VariableDef(BaseModel):
    name: str = Field(..., min_length=1)
    description: str = ""
    required: bool = False


class VariablesSchema(BaseModel):
    variables: list[VariableDef] = Field(default_factory=list)


# ── reflection_feedback(§6.6)──


class ReflectionEvidence(BaseModel):
    tool: str = ""
    query: str = ""
    finding: str = ""


class ReflectionFeedback(BaseModel):
    """endpoints/vulnerabilities/security_profile 的 reflection_feedback jsonb。"""

    reflection_run_id: int | str | None = None
    target_type: str = ""
    target_id: int | str | None = None
    original_conclusion: dict[str, Any] = Field(default_factory=dict)
    reflection_conclusion: str = ""
    evidence: list[ReflectionEvidence] = Field(default_factory=list)
    suggestion: str = ""
    reflected_at: str = ""


# ── project_overview / interface_summary ──


class ProjectOverviewSchema(BaseModel):
    """project_overview 行校验。"""

    project_type_desc: str = ""
    main_modules: list[str] = Field(default_factory=list)
    tech_frameworks: list[str] = Field(default_factory=list)
    business_domain: str = ""
    summary: str = ""


class InterfaceSummarySchema(BaseModel):
    """interface_summary 行校验。"""

    function_tag: str = Field(..., min_length=1)
    module_tag: str = ""
    endpoint_ids: list[int] = Field(default_factory=list)
    description: str = ""


# ── dispute_case ──


class DisputeCaseSchema(BaseModel):
    """dispute_case 行校验。"""

    dispute_id: str = Field(..., min_length=1)
    task_id: str = Field(..., min_length=1)
    target_type: str = ""
    target_id: str = ""
    endpoint_id: int | None = None
    source_agent: str = ""
    challenged_agent: str = ""
    original_conclusion: dict[str, Any] | None = None
    review_conclusion: dict[str, Any] | None = None
    conflict_type: str = ""
    missing_evidence: list[Any] = Field(default_factory=list)
    required_action: str = ""
    retry_count: int = 0
    status: str = "open"
    final_resolution: str = ""


# ── report_finding ──


class ReportFindingSchema(BaseModel):
    """report_finding 行校验。"""

    task_id: str = Field(..., min_length=1)
    vulnerability_id: str | None = None
    endpoint_id: int | None = None
    vuln_type: str = ""
    business_risk_score: int = 0
    business_risk_level: str = ""
    repair_priority: str = ""
    push_fix_ready: bool = False
    push_fix_reason: str = ""
    business_impact_summary: str = ""
    affected_business_scope: str = ""
    recommended_fix: str = ""
    evidence_refs: list[Any] = Field(default_factory=list)
    review_log_refs: list[Any] = Field(default_factory=list)


# ── endpoint_audit_task ──


class EndpointAuditTaskSchema(BaseModel):
    """endpoint_audit_task 行校验。"""

    task_id: str = Field(..., min_length=1)
    endpoint_id: int
    status: str = "pending"
    attempts: int = 0
    error: str = ""
    started_at: datetime | None = None
    finished_at: datetime | None = None


# ── 校验入口 ──


def validate_jsonb(model_cls: type[BaseModel], raw: Any) -> BaseModel | None:
    """校验 LLM 产出的 JSON,返回模型实例;失败返回 None(调用方记 error 并丢弃)。

    raw 可以是 dict 或 JSON 字符串。
    """
    if raw is None:
        return None
    if isinstance(raw, str):
        import json
        try:
            raw = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            return None
    try:
        return model_cls.model_validate(raw)
    except Exception:
        return None
