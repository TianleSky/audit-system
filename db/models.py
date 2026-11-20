"""SQLAlchemy 2.0 ORM 模型。

对应文档 §5 数据库设计。9 张核心表 + 全部 ENUM + 约束。
PostgreSQL ENUM 用 SQLAlchemy Enum(pg_enum_name=...),与 CREATE TYPE 对齐。
所有 LLM 产出的 jsonb 字段入库前须过 db/schemas.py 的 pydantic 校验(D6)。
"""

from __future__ import annotations

from datetime import datetime
from uuid import uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Enum as SAEnum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from db.enums import (
    AgentName,
    AgentRole,
    AgentRunStatus,
    AuditMode,
    AuthStatus,
    EvidenceGrade,
    Phase,
    ReflectionStatus,
    ReflectionTargetType,
    ReflectionVerdict,
    GatewayAuthStatus,
    RepoType,
    ReportFormat,
    ReviewStage,
    ReviewTargetType,
    Severity,
    TaskStatus,
    VulnMaturity,
    VulnStatus,
)


class Base(DeclarativeBase):
    """所有 ORM 模型的基类。"""


def _enum(enum_cls, **kw):
    """PostgreSQL ENUM 列,create_type=True 由迁移统一建。"""
    return SAEnum(enum_cls, name=_enum_type_name(enum_cls), create_type=False, values_callable=lambda e: [m.value for m in e], **kw)


def _enum_type_name(enum_cls) -> str:
    """枚举 → PostgreSQL TYPE 名,与 ENUM_TYPE_MAP 对齐。"""
    from db.enums import ENUM_TYPE_MAP
    return ENUM_TYPE_MAP[enum_cls]


# ── 1. tasks ──


class Task(Base):
    __tablename__ = "tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    repo_path: Mapped[str] = mapped_column(Text, nullable=False)
    repo_type: Mapped[RepoType] = mapped_column(_enum(RepoType), nullable=False)
    audit_mode: Mapped[AuditMode] = mapped_column(_enum(AuditMode), nullable=False)
    project_type: Mapped[str] = mapped_column(String(10), nullable=False, default="toc")
    is_public: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    has_auth: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    target_interfaces: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    vuln_types: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    gateway_auth: Mapped[GatewayAuthStatus] = mapped_column(
        _enum(GatewayAuthStatus), nullable=False, default=GatewayAuthStatus.UNKNOWN
    )
    audit_plan: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    report_template_id: Mapped[int | None] = mapped_column(
        ForeignKey("report_templates.id", ondelete="SET NULL"), nullable=True
    )
    # 预算与超时
    max_iterations: Mapped[int] = mapped_column(Integer, nullable=False, default=2000)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=1800)
    hard_deadline_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=7200)
    max_endpoints: Mapped[int] = mapped_column(Integer, nullable=False, default=1000)
    max_llm_calls: Mapped[int] = mapped_column(Integer, nullable=False, default=100_000)
    max_tool_calls: Mapped[int] = mapped_column(Integer, nullable=False, default=100_000)
    max_tool_calls_per_endpoint: Mapped[int] = mapped_column(Integer, nullable=False, default=500)
    max_cost_cents: Mapped[int] = mapped_column(Integer, nullable=False, default=100_000)
    # 状态机
    status: Mapped[TaskStatus] = mapped_column(_enum(TaskStatus), nullable=False, default=TaskStatus.PENDING)
    current_phase: Mapped[str | None] = mapped_column(String(20), nullable=True)
    failed_phase: Mapped[str | None] = mapped_column(String(20), nullable=True)
    last_successful_phase: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # 租约
    lease_owner: Mapped[str | None] = mapped_column(String(100), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    worker_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    event_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    # 自动退避重试(7x24 自愈)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_retries: Mapped[int] = mapped_column(Integer, nullable=False, default=2)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # 任务级执行租约 fencing(V2 §17):claim 原子增 epoch,旧 worker 写入被 WHERE epoch 拒绝
    execution_epoch: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    lease_token: Mapped[str | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    cancel_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    hard_deadline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    endpoints: Mapped[list["Endpoint"]] = relationship(back_populates="task", cascade="all, delete-orphan")
    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(back_populates="task", cascade="all, delete-orphan")
    reports: Mapped[list["Report"]] = relationship(back_populates="task", cascade="all, delete-orphan")
    agent_runs: Mapped[list["AgentRun"]] = relationship(back_populates="task", cascade="all, delete-orphan")


# ── 2. endpoints ──


class Endpoint(Base):
    __tablename__ = "endpoints"
    __table_args__ = (
        UniqueConstraint("task_id", "http_method", "path", name="uq_endpoint_task_method_path"),
        Index("idx_endpoints_task", "task_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    http_method: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    controller: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    function_name: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    file_path: Mapped[str] = mapped_column(Text, nullable=False, default="")
    start_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    security_annotations: Mapped[list | None] = mapped_column(JSONB, nullable=True, default=list)
    # 鉴权
    auth_status: Mapped[AuthStatus] = mapped_column(_enum(AuthStatus), nullable=False, default=AuthStatus.UNAUTH)
    auth_type: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    auth_methods: Mapped[list | None] = mapped_column(JSONB, nullable=True, default=list)
    auth_evidence: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    # 输入输出(轻量 jsonb)
    inputs: Mapped[list | None] = mapped_column(JSONB, nullable=True, default=list)
    outputs: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    # 反思
    auth_reflection_status: Mapped[ReflectionStatus | None] = mapped_column(_enum(ReflectionStatus), nullable=True)
    auth_reflection_feedback: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    auth_review_status: Mapped[str | None] = mapped_column(String(30), nullable=True)
    auth_effective: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    auth_bypass_risk: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    auth_review_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    auth_review_evidence: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    auth_review_evidence_grade: Mapped[str | None] = mapped_column(String(20), nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    function_tag: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    module_tag: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    asset_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    max_final_risk_level: Mapped[str | None] = mapped_column(String(20), nullable=True)
    has_confirmed_vulnerability: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_sensitive_data_leak: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_access_control_risk: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_quality_issue: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    final_review_status: Mapped[str | None] = mapped_column(String(30), nullable=True)
    final_review_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # ── V2 鉴权决策摘要(§5.2):唯一由 AuthDecisionService 写入,受 ck_endpoint_auth_proof 硬约束 ──
    auth_analysis_state: Mapped[str] = mapped_column(String(20), nullable=False, default="incomplete")
    auth_mode: Mapped[str] = mapped_column(String(20), nullable=False, default="none")
    auth_reason_code: Mapped[str] = mapped_column(String(64), nullable=False, default="analysis_not_completed")
    auth_evidence_grade: Mapped[str] = mapped_column(String(20), nullable=False, default="none")
    auth_decision_source: Mapped[str] = mapped_column(String(40), nullable=False, default="default_unauth")
    auth_decision_id: Mapped[str | None] = mapped_column(
        ForeignKey("endpoint_auth_decisions.id", ondelete="SET NULL"), nullable=True
    )
    auth_analyzer_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    auth_source_commit: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    auth_analyzed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    task: Mapped[Task] = relationship(back_populates="endpoints")
    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(back_populates="endpoint", cascade="all, delete-orphan")


# ── 3. security_profile ──


class SecurityProfile(Base):
    __tablename__ = "security_profile"
    __table_args__ = (UniqueConstraint("task_id", name="uq_security_profile_task"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    auth_framework: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    auth_mechanism: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    auth_methods: Mapped[list | None] = mapped_column(JSONB, nullable=True, default=list)
    tech_stack: Mapped[list | None] = mapped_column(JSONB, nullable=True, default=list)
    has_global_input_filter: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_global_output_filter: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    input_filter_conclusion: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    output_filter_conclusion: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    reflection_status: Mapped[ReflectionStatus | None] = mapped_column(_enum(ReflectionStatus), nullable=True)
    reflection_feedback: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    filter_review_status: Mapped[str | None] = mapped_column(String(30), nullable=True)
    filter_effective: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    filter_scope: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    filter_review_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    filter_review_evidence: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    filter_review_evidence_grade: Mapped[str | None] = mapped_column(String(20), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())


# ── 5. report_templates ──


class ReportTemplate(Base):
    __tablename__ = "report_templates"
    __table_args__ = (UniqueConstraint("template_key", name="uq_template_key"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    template_key: Mapped[str] = mapped_column(String(100), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    format: Mapped[ReportFormat] = mapped_column(_enum(ReportFormat), nullable=False, default=ReportFormat.MARKDOWN)
    engine: Mapped[str] = mapped_column(String(50), nullable=False, default="jinja2")
    body: Mapped[str] = mapped_column(Text, nullable=False, default="")
    variables_schema: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    is_default: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())


# ── 6. vulnerabilities ──


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("task_id", "endpoint_id", "vuln_type", name="uq_vuln_task_endpoint_type"),
        Index("idx_vuln_task", "task_id"),
        Index("idx_vuln_endpoint", "endpoint_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False)
    vuln_type: Mapped[str] = mapped_column(String(100), nullable=False)
    vuln_name: Mapped[str] = mapped_column(Text, nullable=False, default="")
    maturity: Mapped[VulnMaturity] = mapped_column(_enum(VulnMaturity), nullable=False, default=VulnMaturity.STABLE)
    severity: Mapped[Severity] = mapped_column(_enum(Severity), nullable=False, default=Severity.MEDIUM)
    business_description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    proof: Mapped[list | None] = mapped_column(JSONB, nullable=True, default=list)
    exploit_conditions: Mapped[str] = mapped_column(Text, nullable=False, default="")
    poc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    fix_suggestion: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence: Mapped[list | None] = mapped_column(JSONB, nullable=True, default=list)
    status: Mapped[VulnStatus] = mapped_column(_enum(VulnStatus), nullable=False, default=VulnStatus.OPEN)
    reflection_status: Mapped[ReflectionStatus | None] = mapped_column(_enum(ReflectionStatus), nullable=True)
    reflection_feedback: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    reflection_verdict: Mapped[ReflectionVerdict | None] = mapped_column(_enum(ReflectionVerdict), nullable=True)
    # ── 终审最终态(方案 §十二,过程留痕见 review_log)──
    original_severity: Mapped[Severity | None] = mapped_column(_enum(Severity), nullable=True)
    final_severity: Mapped[Severity | None] = mapped_column(_enum(Severity), nullable=True)
    evidence_grade: Mapped[EvidenceGrade | None] = mapped_column(_enum(EvidenceGrade), nullable=True)
    sensitive_data_impact: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    business_impact: Mapped[str] = mapped_column(Text, nullable=False, default="")
    risk_adjustment_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    risk_adjustment_evidence: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    tp_confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fp_confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    false_positive_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    confidence_breakdown: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    quality_issue_flag: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    quality_issue_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    task: Mapped[Task] = relationship(back_populates="vulnerabilities")
    endpoint: Mapped[Endpoint] = relationship(back_populates="vulnerabilities")


# ── 7. reports ──


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    template_id: Mapped[int | None] = mapped_column(ForeignKey("report_templates.id", ondelete="SET NULL"), nullable=True)
    format: Mapped[ReportFormat] = mapped_column(_enum(ReportFormat), nullable=False, default=ReportFormat.MARKDOWN)
    content: Mapped[str] = mapped_column(Text, nullable=False, default="")
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    task: Mapped[Task] = relationship(back_populates="reports")


# ── 8. agent_runs ──


class AgentRun(Base):
    __tablename__ = "agent_runs"
    __table_args__ = (Index("idx_agent_runs_task", "task_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    agent_role: Mapped[AgentRole] = mapped_column(_enum(AgentRole), nullable=False)
    parent_run_id: Mapped[int | None] = mapped_column(ForeignKey("agent_runs.id", ondelete="CASCADE"), nullable=True)
    endpoint_id: Mapped[int | None] = mapped_column(ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=True)
    target_type: Mapped[ReflectionTargetType | None] = mapped_column(_enum(ReflectionTargetType), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    rounds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    token_usage: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[AgentRunStatus] = mapped_column(_enum(AgentRunStatus), nullable=False, default=AgentRunStatus.CREATED)
    error_msg: Mapped[str] = mapped_column(Text, nullable=False, default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    task: Mapped[Task] = relationship(back_populates="agent_runs")
    parent: Mapped[AgentRun | None] = relationship(remote_side="AgentRun.id", back_populates="children")
    children: Mapped[list[AgentRun]] = relationship(back_populates="parent", cascade="all, delete-orphan")


class AgentArtifact(Base):
    """Structured agent output persisted for downstream I/O contracts."""

    __tablename__ = "agent_artifacts"
    __table_args__ = (
        Index("idx_agent_artifacts_task_phase", "task_id", "phase"),
        Index("idx_agent_artifacts_task_type", "task_id", "artifact_type"),
        UniqueConstraint(
            "task_id",
            "phase",
            "agent",
            "artifact_type",
            "artifact_key",
            name="uq_agent_artifact_key",
        ),
    )

    id: Mapped[str] = mapped_column(UUID(as_uuid=False), primary_key=True, default=lambda: str(uuid4()))
    task_id: Mapped[str] = mapped_column(String(100), nullable=False)
    phase: Mapped[str] = mapped_column(String(50), nullable=False)
    agent: Mapped[str] = mapped_column(String(50), nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(50), nullable=False)
    artifact_key: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(30), nullable=False, default="agent_io_v1")
    result_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    evidence_refs: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    errors: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    quality_flags: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    next_action: Mapped[str] = mapped_column(String(50), nullable=False, default="continue")
    consumable_by: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())


# ── 9. llm_calls ──


class LLMCall(Base):
    __tablename__ = "llm_calls"
    __table_args__ = (Index("idx_llm_calls_task", "task_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    agent_role: Mapped[AgentRole] = mapped_column(_enum(AgentRole), nullable=False)
    run_id: Mapped[int | None] = mapped_column(ForeignKey("agent_runs.id", ondelete="CASCADE"), nullable=True)
    endpoint_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    model: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    input_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    elapsed_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    caller: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    is_error: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


# ── 10. agent_events(SSE 持久化)──


class AgentEvent(Base):
    __tablename__ = "agent_events"
    __table_args__ = (
        UniqueConstraint("task_id", "sequence", name="uq_agent_events_task_seq"),
        Index("idx_agent_events_task_seq", "task_id", "sequence"),
        Index("idx_agent_events_finding", "finding_id", postgresql_where=Text("finding_id IS NOT NULL")),
        Index("idx_agent_events_task_phase", "task_id", "phase", postgresql_where=Text("phase IS NOT NULL")),
    )

    id: Mapped[str] = mapped_column(UUID(as_uuid=False), primary_key=True, default=lambda: str(uuid4()))
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    agent_name: Mapped[AgentName] = mapped_column(_enum(AgentName), nullable=False)
    phase: Mapped[Phase | None] = mapped_column(_enum(Phase), nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    metadata_: Mapped[dict | None] = mapped_column("metadata", JSONB, nullable=True)
    tool_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    tool_input: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    tool_output: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    tool_duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    finding_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    target_type: Mapped[ReflectionTargetType | None] = mapped_column(_enum(ReflectionTargetType), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    tokens_used: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


# ── 11. review_log(复审留痕,append-only)──


class ReviewLog(Base):
    """复审改判留痕表,append-only。

    对应方案 §七/§九/§十二修订:主表只存最终态供消费,每一次复审裁决
    (原始值 / 修正值 / 原因 / 证据 / 证据完整度)都在此追加一行,保证
    安全结论可解释、可回溯。任何 UPDATE/DELETE 都视为违规。
    """

    __tablename__ = "review_log"
    __table_args__ = (
        Index("idx_review_log_task", "task_id"),
        Index("idx_review_log_target", "target_type", "target_id"),
        Index("idx_review_log_task_stage", "task_id", "stage"),
    )

    id: Mapped[str] = mapped_column(UUID(as_uuid=False), primary_key=True, default=lambda: str(uuid4()))
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    stage: Mapped[ReviewStage] = mapped_column(_enum(ReviewStage), nullable=False)
    target_type: Mapped[ReviewTargetType] = mapped_column(_enum(ReviewTargetType), nullable=False)
    target_id: Mapped[str] = mapped_column(String(36), nullable=False)
    endpoint_id: Mapped[int | None] = mapped_column(
        ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=True
    )
    field_changed: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    original_value: Mapped[str] = mapped_column(Text, nullable=False, default="")
    revised_value: Mapped[str] = mapped_column(Text, nullable=False, default="")
    verdict: Mapped[str] = mapped_column(String(50), nullable=False, default="")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence_ref: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    evidence_grade: Mapped[EvidenceGrade | None] = mapped_column(_enum(EvidenceGrade), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


# ── 12. project_overview(项目概览)──


class ProjectOverview(Base):
    __tablename__ = "project_overview"
    __table_args__ = (UniqueConstraint("task_id", name="uq_project_overview_task"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    project_type_desc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    main_modules: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    tech_frameworks: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    business_domain: Mapped[str] = mapped_column(Text, nullable=False, default="")
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


# ── 13. interface_summary(接口功能汇总)──


class InterfaceSummary(Base):
    __tablename__ = "interface_summary"
    __table_args__ = (UniqueConstraint("task_id", "function_tag", name="uq_interface_summary_task_tag"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    function_tag: Mapped[str] = mapped_column(String(100), nullable=False)
    module_tag: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    endpoint_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


# ── 14. blackboard_facts(架构审计防护事实)──


class BlackboardFact(Base):
    __tablename__ = "blackboard_facts"
    __table_args__ = (Index("idx_blackboard_task", "task_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(50), nullable=False)
    name: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    written_by: Mapped[str] = mapped_column(String(50), nullable=False, default="")
    conclusion: Mapped[str] = mapped_column(Text, nullable=False, default="")
    scope_endpoint_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    scope_param_names: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    scope_vuln_types: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    evidence_grade: Mapped[str] = mapped_column(String(20), nullable=False, default="weak")
    evidence_ref: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


# ── 15. dispute_case(争议补证)──


class DisputeCase(Base):
    """争议单表。对应方案 §十二争议补证流程。"""

    __tablename__ = "dispute_case"
    __table_args__ = (
        Index("idx_dispute_task", "task_id"),
        Index("idx_dispute_status", "task_id", "status"),
    )

    dispute_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    target_type: Mapped[str] = mapped_column(String(30), nullable=False, default="")
    target_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    endpoint_id: Mapped[int | None] = mapped_column(
        ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=True
    )
    source_agent: Mapped[str] = mapped_column(String(50), nullable=False, default="")
    challenged_agent: Mapped[str] = mapped_column(String(50), nullable=False, default="")
    original_conclusion: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    review_conclusion: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    conflict_type: Mapped[str] = mapped_column(String(50), nullable=False, default="")
    missing_evidence: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    required_action: Mapped[str] = mapped_column(String(50), nullable=False, default="")
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    final_resolution: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


# ── 16. endpoint_audit_task(漏洞审计子任务队列)──


class ReportFinding(Base):
    """结构化推修 finding 表。对应方案 §十五。"""

    __tablename__ = "report_finding"
    __table_args__ = (Index("idx_report_finding_task", "task_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    vulnerability_id: Mapped[str | None] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=True
    )
    endpoint_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    vuln_type: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    business_risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    business_risk_level: Mapped[str] = mapped_column(String(20), nullable=False, default="")
    repair_priority: Mapped[str] = mapped_column(String(20), nullable=False, default="")
    push_fix_ready: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    push_fix_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    business_impact_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    affected_business_scope: Mapped[str] = mapped_column(Text, nullable=False, default="")
    recommended_fix: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence_refs: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    review_log_refs: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class EndpointAuditTask(Base):
    """漏洞审计子任务队列表。对应方案 §五/§十六断点续跑。"""

    __tablename__ = "endpoint_audit_task"
    __table_args__ = (
        UniqueConstraint("task_id", "endpoint_id", name="uq_eat_task_endpoint"),
        Index("idx_eat_task_status", "task_id", "status"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    # --- 固定 DB Worker Pool 字段 (迁移 0021) ---
    worker_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    source_status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    source_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source_block_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    source_char_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    selected_types: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)

    # --- attempt fencing 字段 (V2 §17.4):状态推进必须带 attempt_id+lease_token 条件 ---
    attempt_id: Mapped[str | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    lease_token: Mapped[str | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ── 17. endpoint_auth_decisions(不可变鉴权决策表,V2 §5.3)──


class EndpointAuthDecision(Base):
    """不可变鉴权决策记录。append-only,同一事务内写 decision + 投影更新 endpoints 摘要。"""

    __tablename__ = "endpoint_auth_decisions"

    id: Mapped[str] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    task_id: Mapped[str] = mapped_column(String(100), nullable=False)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False)
    supersedes_id: Mapped[str | None] = mapped_column(
        ForeignKey("endpoint_auth_decisions.id", ondelete="SET NULL"), nullable=True
    )
    auth_status: Mapped[AuthStatus] = mapped_column(_enum(AuthStatus), nullable=False)
    analysis_state: Mapped[str] = mapped_column(String(20), nullable=False)
    auth_mode: Mapped[str] = mapped_column(String(20), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(64), nullable=False)
    decision_source: Mapped[str] = mapped_column(String(40), nullable=False)
    evidence_grade: Mapped[str] = mapped_column(String(20), nullable=False)
    evidence_version: Mapped[str] = mapped_column(String(30), nullable=False)
    evidence_bundle: Mapped[dict] = mapped_column(JSONB, nullable=False)
    source_commit: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    analyzer_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    config_snapshot_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


Index(
    "idx_auth_decisions_endpoint",
    EndpointAuthDecision.task_id,
    EndpointAuthDecision.endpoint_id,
    EndpointAuthDecision.created_at.desc(),
)


# ── 18. llm_call_attempts(逐物理 LLM 请求 append-only 记账,V2 §14.5)──


class LLMCallAttempt(Base):
    """每个物理 LLM HTTP 请求一条记录(含重试/失败),用于调用归属与预算审计。"""

    __tablename__ = "llm_call_attempts"

    id: Mapped[str] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    task_id: Mapped[str] = mapped_column(String(100), nullable=False)
    run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    endpoint_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    logical_call_id: Mapped[str] = mapped_column(UUID(as_uuid=True), nullable=False)
    attempt_no: Mapped[int] = mapped_column(Integer, nullable=False)
    agent_role: Mapped[str] = mapped_column(String(40), nullable=False)
    caller: Mapped[str] = mapped_column(String(100), nullable=False)
    provider: Mapped[str] = mapped_column(String(40), nullable=False)
    model: Mapped[str] = mapped_column(String(100), nullable=False)
    provider_request_id: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    prompt_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    response_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    input_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    finish_reason: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_kind: Mapped[str] = mapped_column(String(50), nullable=False, default="")
    retriable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    elapsed_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
