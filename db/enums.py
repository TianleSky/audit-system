"""数据库 ENUM 定义。

对应文档 §5「ENUM 强制约束 (D5)」。PostgreSQL 层用 CREATE TYPE,应用层用 Python Enum +
pydantic 双重校验,禁止 LLM 产出非法值入库。

每个 Enum 的值与 DB ENUM 完全一致,迁移脚本据此生成 CREATE TYPE。
"""

from __future__ import annotations

from enum import Enum


class AuthStatus(str, Enum):
    AUTH = "auth"
    UNAUTH = "unauth"


class AuthAnalysisState(str, Enum):
    """鉴权分析内部状态(V2 §5.1)。仅用于解释为何投影为 unauth,不改变二态约束。"""

    PROVED = "proved"
    INCOMPLETE = "incomplete"
    FAILED = "failed"
    CONFLICTED = "conflicted"


class AuthMode(str, Enum):
    """鉴权机制强度(V2 §5.1)。只有 mandatory 才可能投影 auth。"""

    MANDATORY = "mandatory"
    OPTIONAL = "optional"
    CONDITIONAL = "conditional"
    BYPASSABLE = "bypassable"
    NONE = "none"


class AuthEvidenceGrade(str, Enum):
    """鉴权证据完整度(V2 §5.1)。只有 complete 才可能投影 auth。"""

    COMPLETE = "complete"
    PARTIAL = "partial"
    NONE = "none"
    CONFLICT = "conflict"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnStatus(str, Enum):
    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    FIXED = "fixed"
    DEFERRED = "deferred"   # ???(?? ???:???????,??????)


class TaskStatus(str, Enum):
    PENDING = "pending"
    PREPARING = "preparing"
    RECON_RUNNING = "recon_running"
    AUDIT_RUNNING = "audit_running"
    REPORT_RUNNING = "report_running"
    COMPLETED = "completed"
    DEGRADED = "degraded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    STUCK = "stuck"
    AWAITING_REVIEW = "awaiting_review"  # 阶段间人工暂停(如资产测绘后),待续跑


class AgentRunStatus(str, Enum):
    CREATED = "created"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    WAITING = "waiting"
    STOPPING = "stopping"
    STOPPED = "stopped"
    STALE = "stale"


class AgentRole(str, Enum):
    MAIN = "main"
    RECON = "recon"
    ASSET_MAPPING = "asset_mapping"
    ARCH_AUDIT = "arch_audit"
    AUDIT = "audit"
    REPORT = "report"
    ENDPOINT_AUDITOR = "endpoint_auditor"
    REFLECTION = "reflection"
    SUMMARY = "summary"


class AuditMode(str, Enum):
    FULL_PROJECT = "full_project"
    INTERFACE = "interface"


class GatewayAuthStatus(str, Enum):
    AUTHENTICATED = "authenticated"
    UNAUTHENTICATED = "unauthenticated"
    UNKNOWN = "unknown"


class RepoType(str, Enum):
    LOCAL = "local"
    GIT = "git"


class ReportFormat(str, Enum):
    MARKDOWN = "markdown"
    HTML = "html"
    JSON = "json"


class ReflectionStatus(str, Enum):
    PENDING = "pending"
    CONFIRMED = "confirmed"
    DISPUTED = "disputed"


class ReflectionVerdict(str, Enum):
    AGREE = "agree"
    DISAGREE_MODIFY = "disagree_modify"
    DISAGREE_KEEP = "disagree_keep"


class AgentName(str, Enum):
    MAIN = "main"
    RECON = "recon"
    ASSET_MAPPING = "asset_mapping"
    ARCH_AUDIT = "arch_audit"
    AUDIT = "audit"
    REFLECTION = "reflection"
    SUMMARY = "summary"
    REPORT = "report"
    ENDPOINT_AUDITOR = "endpoint_auditor"


class Phase(str, Enum):
    RECON = "recon"
    AUDIT = "audit"
    REPORT = "report"


class ReflectionTargetType(str, Enum):
    AUTH = "auth"
    FILTER = "filter"
    VULN = "vuln"


class EvidenceGrade(str, Enum):
    """证据完整度等级(替代模糊数值置信度)。

    对应方案 §四。降级 / 误报 / 判有效必须绑定 COMPLETE;
    其余一律标待确认。
    """

    COMPLETE = "complete"   # 完整调用链 + 明确 source + 明确 sink + 无未处理绕过
    PARTIAL = "partial"     # 部分证据,调用链断裂或 source/sink 之一不明确
    WEAK = "weak"           # 仅规则命中,无调用链证据
    CONFLICT = "conflict"   # 证据相互矛盾


class ReviewStage(str, Enum):
    """复审阶段。对应方案 §九(架构后复审)/§十二(漏洞后终审)。"""

    ARCH_REVIEW = "arch_review"
    FINAL_REVIEW = "final_review"


class ReviewTargetType(str, Enum):
    """review_log 的复审对象类型。"""

    INTERFACE = "interface"
    AUTH = "auth"
    FILTER = "filter"
    VULNERABILITY = "vulnerability"


class VulnMaturity(str, Enum):
    """漏洞检测类型成熟度。experimental(业务逻辑/竞态)结果单独标注。"""

    STABLE = "stable"
    EXPERIMENTAL = "experimental"


class DisputeStatus(str, Enum):
    OPEN = "open"
    RESOLVING = "resolving"
    RESOLVED = "resolved"
    MANUAL_REVIEW = "manual_review"


class DisputeRequiredAction(str, Enum):
    MISSING_CALL_CHAIN = "missing_call_chain"
    MISSING_AUTH_EVIDENCE = "missing_auth_evidence"
    PROTECTION_CONFLICT = "protection_conflict"
    BUSINESS_IMPACT_UNCLEAR = "business_impact_unclear"


class EndpointAuditStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"
    RETRYING = "retrying"


class AuditModeStage(str, Enum):
    """LangGraph 图节点阶段(状态机)。对应方案 §一 编排与状态。"""

    LOAD_REPO = "load_repo"
    INDEX = "index"
    RECON = "recon"
    ARCH_AUDIT = "arch_audit"
    ARCH_REVIEW = "arch_review"
    VULN_AUDIT = "vuln_audit"
    FINAL_REVIEW = "final_review"
    REPORT = "report"


# 运行态:可断点续跑的状态
RUNNING_STATUSES = frozenset({
    TaskStatus.PREPARING, TaskStatus.RECON_RUNNING,
    TaskStatus.AUDIT_RUNNING, TaskStatus.REPORT_RUNNING,
})

# 终结事件类型(SSE 收到即断开)
TERMINAL_TASK_STATUSES = frozenset({
    TaskStatus.COMPLETED, TaskStatus.DEGRADED, TaskStatus.FAILED,
    TaskStatus.CANCELLED, TaskStatus.STUCK,
})

# 阶段 → 子 Agent / 产出表
PHASE_AGENT_MAP = {
    Phase.RECON: AgentRole.RECON,
    Phase.AUDIT: AgentRole.AUDIT,
    Phase.REPORT: AgentRole.REPORT,
}

# ENUM → PostgreSQL TYPE 名(迁移用)
ENUM_TYPE_MAP = {
    AuthStatus: "auth_status_enum",
    AuthAnalysisState: "auth_analysis_state_enum",
    AuthMode: "auth_mode_enum",
    AuthEvidenceGrade: "auth_evidence_grade_enum",
    Severity: "severity_enum",
    VulnStatus: "vuln_status_enum",
    TaskStatus: "task_status_enum",
    AgentRunStatus: "agent_run_status_enum",
    AgentRole: "agent_role_enum",
    AuditMode: "audit_mode_enum",
    RepoType: "repo_type_enum",
    ReportFormat: "report_format_enum",
    ReflectionStatus: "reflection_status_enum",
    ReflectionVerdict: "reflection_verdict_enum",
    AgentName: "agent_name_enum",
    Phase: "phase_enum",
    ReflectionTargetType: "reflection_target_type_enum",
    EvidenceGrade: "evidence_grade_enum",
    ReviewStage: "review_stage_enum",
    ReviewTargetType: "review_target_type_enum",
    VulnMaturity: "vuln_maturity_enum",
    GatewayAuthStatus: "gateway_auth_status",
}


def coerce_enum(value, enum_cls):
    """把任意值(字符串/enum)安全转成指定 enum,非法值返回 None。"""
    if value is None:
        return None
    if isinstance(value, enum_cls):
        return value
    try:
        return enum_cls(value)
    except (ValueError, KeyError):
        return None
