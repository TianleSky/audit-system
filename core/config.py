"""配置中枢 — 三层配置 + 环境预设 + 任务级覆盖缩放。

优先级(高 → 低):
  1. 任务创建时用户指定(tasks.max_iterations 等)
  2. .env 环境变量(AGENT_ 前缀)
  3. 代码默认值

任务级 max_iterations 覆盖时,各 Agent 角色轮数按比例缩放,避免主 Agent 轮数爆但
endpoint_auditor 不够用。比例基准 = AGENT_MAX_ITERATIONS(全局兜底,默认 2000)。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from typing import Any

from pydantic_settings import BaseSettings, SettingsConfigDict


class EnvPreset(str, Enum):
    DEVELOPMENT = "development"
    PRODUCTION = "production"
    TESTING = "testing"


# 各 Agent 角色的默认轮数,用于任务级覆盖时的比例缩放基准。
ROLE_MAX_ITER_DEFAULTS: dict[str, int] = {
    "main": 2000,
    "recon": 2000,
    "asset_mapping": 2000,
    "arch_audit": 2000,
    "audit": 2000,
    "endpoint_auditor": 2000,
    "reflection": 2000,
    "report": 2000,
}

ROLE_TIMEOUT_DEFAULTS: dict[str, int] = {
    "main": 1800,
    "recon": 600,
    "asset_mapping": 600,
    "arch_audit": 600,
    "audit": 300,
    "endpoint_auditor": 1200,
    "reflection": 900,
    "report": 300,
}


class AgentConfig(BaseSettings):
    """全局 Agent 配置,字段以 AGENT_ 前缀从 .env 读取。"""

    model_config = SettingsConfigDict(
        env_prefix="AGENT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # ── 运行环境 ──
    env: EnvPreset = EnvPreset.PRODUCTION

    # ── 全局兜底 ──
    max_iterations: int = 2000  # AGENT_MAX_ITERATIONS,任务级覆盖的比例基准

    # ── 轮数(按 Agent 角色)──
    main_max_iter: int = 2000
    recon_max_iter: int = 2000
    asset_mapping_max_iter: int = 2000
    arch_audit_max_iter: int = 2000
    audit_max_iter: int = 2000
    endpoint_max_iter: int = 2000
    reflection_max_iter: int = 2000
    report_max_iter: int = 2000

    # ── 超时(秒)──
    llm_first_token_timeout: int = 30
    llm_stream_timeout: int = 60
    main_timeout: int = 1800
    recon_timeout: int = 600
    asset_mapping_timeout: int = 600
    arch_audit_timeout: int = 600
    audit_timeout: int = 300
    endpoint_timeout: int = 1200
    reflection_timeout: int = 900
    report_timeout: int = 300

    # ── 任务级硬预算(墙钟)──
    task_hard_deadline_seconds: int = 28800
    task_timeout_default: int = 7200  # tasks.timeout_seconds 默认,按比例覆盖角色超时

    # ── 重试 ──
    llm_max_retries: int = 3
    llm_retry_base_delay: float = 1.0
    llm_retry_max_delay: float = 60.0
    tool_max_retries: int = 2

    # ── 告警 ──
    # 配了 webhook URL 时,关键异常(stuck/预算熔断/熔断器打开/DB 不可达)会 POST 一条 JSON。
    alert_webhook: str = ""
    alert_dedup_seconds: int = 300  # 同类告警去重窗口(秒)

    # ── LLM 计价(用于任务级成本预算 max_cost_cents_per_task 记账)──
    # 单位:美分 / 每百万 token。默认按 DeepSeek 量级估算,可按实际模型覆盖。
    llm_price_input_cents_per_mtok: float = 14.0
    llm_price_output_cents_per_mtok: float = 28.0

    # ── LLM 出站代理 ──
    # AGENT_LLM_PROXY:显式代理,例如 http://127.0.0.1:7890(海外模型如 OpenAI 需要时用)。
    # AGENT_LLM_NO_PROXY=1:强制直连,忽略系统 HTTP(S)_PROXY(国内模型如火山/DeepSeek 用,
    #   避免被科学上网代理拦截导致连不上)。
    # 都不设:遵循系统 HTTP(S)_PROXY 环境变量。
    llm_proxy: str = ""
    llm_no_proxy: bool = False

    # ── 熔断器 ──
    circuit_failure_threshold: int = 5
    circuit_recovery_timeout: int = 30

    # ── 上下文压缩 ──
    token_budget: int = 100000
    compression_threshold: float = 0.9
    max_context_messages: int = 50
    endpoint_token_budget: int = 50000  # endpoint_auditor 单接口预算

    # ── 并发闸门 ──
    max_concurrent_tasks: int = 1
    max_endpoint_concurrency_per_task: int = 4  # 兼容旧配置,阶段4删除
    global_llm_concurrency: int = 4
    global_mcp_concurrency: int = 6

    # ── 固定 DB Worker Pool (方案 §6.2) ──
    endpoint_worker_concurrency: int = 4
    endpoint_max_attempts: int = 2
    endpoint_lease_seconds: int = 1500   # = endpoint_timeout(1200) + 300s 余量(预提取+持久化)
    endpoint_retry_base_delay: float = 10.0
    global_source_extract_concurrency: int = 2

    # ── 源码预算 (方案 §6.2, 阶段3使用) ──
    source_max_depth: int = 6
    source_max_blocks: int = 48
    source_max_chars: int = 120000
    source_max_lines_per_block: int = 400
    planning_source_max_chars: int = 16000
    scan_source_max_chars: int = 90000

    # ── 单任务硬预算 ──
    max_endpoints_per_task: int = 5000
    max_llm_calls_per_task: int = 100000
    max_tool_calls_per_task: int = 500000
    max_tool_calls_per_endpoint: int = 2000
    max_evidence_items_per_finding: int = 30
    max_cost_cents_per_task: int = 500000

    # ── worker 租约 ──
    worker_lease_seconds: int = 60
    worker_heartbeat_interval: int = 15
    worker_shutdown_grace_seconds: int = 30   # 优雅关闭时等待在途任务收尾的宽限秒数

    # ── 任务自动重试(7x24 自愈)──
    task_max_retries: int = 2                 # stuck/failed 自动重排队最大次数
    task_retry_base_delay: int = 60           # 退避基础秒数(指数:base * 2**retry_count)
    task_retry_scan_interval: int = 30        # 重试扫描周期(秒)
    task_retry_on_failed: bool = True         # 是否对 failed 任务也自动重试(否则仅 stuck)

    # ── 发现上限 ──
    max_findings_per_endpoint: int = 50
    max_findings_per_task: int = 2000

    # ── 反思 ──
    enable_reflection: bool = True
    max_dispute_rounds: int = 2
    enable_dispute_flow: bool = True
    enable_project_overview: bool = True

    # ── 鉴权确定性规则引擎(H5.4/H5.5)──
    # 默认开;phase2b 先跑确定性引擎,仅 unknown 进 LLM
    auth_rule_engine_enabled: bool = True

    # ── 阶段间暂停(逐流程打磨)──

    # ── Skill 注入 ──
    max_initial_skills: int = 2
    max_body_len_high: int = 8000
    max_body_len_normal: int = 5000
    max_skill_chars: int = 20000
    max_knowledge_chars: int = 12000

    # ── 数据库 ──
    database_url: str = "postgresql://postgres:postgres@localhost:5432/audit"
    # 连接池(7×24 关键:pool_recycle 回收空闲久的连接,避免复用被 DB/防火墙掐断的死连接)
    db_pool_size: int = 5
    db_max_overflow: int = 10
    db_pool_recycle: int = 1800   # 秒;超过则重建连接
    db_pool_timeout: int = 30     # 秒;等不到连接则报错而非无限等待

    # ── GitNexus ──
    gitnexus_cmd: str = ""

    # ── JAR 反编译 ──
    jar_decompile_enabled: bool = True
    jar_decompile_timeout: int = 120
    cfr_jar_path: str = "data/tools/cfr-0.152.jar"

    # ── 跨服务边界验证(Feign 下游取证)──
    cross_service_enabled: bool = True
    cross_service_downstream_budget_chars: int = 30000   # 每接口下游材料预算
    cross_service_analyze_concurrency: int = 2           # gitnexus analyze 并发
    cross_service_group_prefix: str = "audit-"           # group 名隔离
    cross_service_source_roots: str = ""                 # 额外下游源码搜索根(逗号分隔,空=仓库父目录)

    # ── 日志 ──
    log_level: str = "INFO"
    log_llm_prompts: bool = False

    def model_post_init(self, __context: Any) -> None:
        self._validate_lease_invariant()

    def _validate_lease_invariant(self) -> None:
        """租约必须覆盖接口超时 + 预提取/持久化余量。

        否则接口仍在运行时租约过期,recover_stale_leases 会把行重置为 pending,
        导致同一接口被两个 worker 并发审计、findings 重复入库。
        """
        if self.endpoint_lease_seconds < self.endpoint_timeout + 300:
            raise ValueError(
                f"endpoint_lease_seconds({self.endpoint_lease_seconds}) 必须 >= "
                f"endpoint_timeout({self.endpoint_timeout}) + 300,"
                "否则租约会在接口运行期间过期引发重复领取"
            )

    @property
    def circuit_breaker_enabled(self) -> bool:
        """测试/开发环境关闭熔断器,生产开启。"""
        return self.env == EnvPreset.PRODUCTION

    @property
    def role_max_iter(self) -> dict[str, int]:
        return {
            "main": self.main_max_iter,
            "recon": self.recon_max_iter,
            "asset_mapping": self.asset_mapping_max_iter,
            "arch_audit": self.arch_audit_max_iter,
            "audit": self.audit_max_iter,
            "endpoint_auditor": self.endpoint_max_iter,
            "reflection": self.reflection_max_iter,
            "report": self.report_max_iter,
        }

    @property
    def role_timeout(self) -> dict[str, int]:
        return {
            "main": self.main_timeout,
            "recon": self.recon_timeout,
            "asset_mapping": self.asset_mapping_timeout,
            "arch_audit": self.arch_audit_timeout,
            "audit": self.audit_timeout,
            "endpoint_auditor": self.endpoint_timeout,
            "reflection": self.reflection_timeout,
            "report": self.report_timeout,
        }

    def validate_config(self) -> list[str]:
        """返回配置警告列表(空列表表示无警告)。对应文档 §6.1.1 validate_config。"""
        warnings: list[str] = []
        if self.main_max_iter > 2500:
            warnings.append("main_max_iter > 2500,LLM 成本过高")
        if self.endpoint_max_iter > 2500:
            warnings.append("endpoint_max_iter > 2500,单接口成本过高")
        if self.circuit_failure_threshold < 3:
            warnings.append("circuit_failure_threshold < 3,熔断器过于敏感")
        if self.token_budget < 50000:
            warnings.append("token_budget < 50000,上下文不足")
        if self.max_endpoint_concurrency_per_task > self.global_llm_concurrency:
            warnings.append("max_endpoint_concurrency_per_task > global_llm_concurrency,endpoint 并发会被全局 LLM 限流压住")
        if self.worker_lease_seconds < self.worker_heartbeat_interval * 2:
            warnings.append("worker_lease_seconds < worker_heartbeat_interval*2,租约过短,长工具调用期间可能误判 stuck")
        return warnings

    def apply_preset(self) -> "AgentConfig":
        """按 env 预设调整运行时参数(测试环境轮数砍半、超时缩短、熔断关闭)。"""
        if self.env == EnvPreset.TESTING:
            self.main_max_iter = max(1, self.main_max_iter // 2)
            self.recon_max_iter = max(1, self.recon_max_iter // 2)
            self.asset_mapping_max_iter = max(1, self.asset_mapping_max_iter // 2)
            self.arch_audit_max_iter = max(1, self.arch_audit_max_iter // 2)
            self.audit_max_iter = max(1, self.audit_max_iter // 2)
            self.endpoint_max_iter = max(1, self.endpoint_max_iter // 2)
            self.reflection_max_iter = max(1, self.reflection_max_iter // 2)
            self.report_max_iter = max(1, self.report_max_iter // 2)
            self.main_timeout = max(60, self.main_timeout // 4)
            self.recon_timeout = max(30, self.recon_timeout // 4)
            self.asset_mapping_timeout = max(30, self.asset_mapping_timeout // 4)
            self.arch_audit_timeout = max(30, self.arch_audit_timeout // 4)
            self.audit_timeout = max(15, self.audit_timeout // 4)
            self.endpoint_timeout = max(30, self.endpoint_timeout // 4)
            self.reflection_timeout = max(15, self.reflection_timeout // 4)
            self.report_timeout = max(15, self.report_timeout // 4)
            self.log_level = "DEBUG"
        elif self.env == EnvPreset.DEVELOPMENT:
            self.log_level = "DEBUG"
            self.log_llm_prompts = True
        self._validate_lease_invariant()
        return self


@dataclass
class RoleLimits:
    """单个 Agent 角色的运行限制(轮数 + 超时),由任务级覆盖缩放后产出。"""

    role: str
    max_iterations: int
    timeout_seconds: int


def compute_role_limits(
    role: str,
    config: AgentConfig,
    task_max_iter: int | None = None,
    task_timeout: int | None = None,
) -> RoleLimits:
    """计算某 Agent 角色在任务级覆盖下的实际轮数与超时。

    任务级 max_iterations 按比例缩放:scale = task_max_iter / config.max_iterations。
    任务级 timeout_seconds 按比例覆盖角色超时:scale = task_timeout / config.task_timeout_default。
    关键:任务级值必须传入 Agent 实例(避免 DeepAudit 存了 DB 没传给 Agent 的 bug)。
    """
    base_iter = config.role_max_iter.get(role, config.max_iterations)
    base_timeout = config.role_timeout.get(role, config.task_timeout_default)

    if task_max_iter is not None and task_max_iter > 0:
        scale = task_max_iter / config.max_iterations
        max_iter = max(1, round(base_iter * scale))
    else:
        max_iter = base_iter

    if task_timeout is not None and task_timeout > 0:
        scale = task_timeout / config.task_timeout_default
        timeout = max(30, round(base_timeout * scale))
    else:
        timeout = base_timeout

    return RoleLimits(role=role, max_iterations=max_iter, timeout_seconds=timeout)


@lru_cache(maxsize=1)
def get_config() -> AgentConfig:
    """全局单例配置,首次调用时从 .env 加载并应用预设。"""
    config = AgentConfig()
    config.apply_preset()
    for w in config.validate_config():
        # 用 rich 打印会引入循环依赖,这里用标准 logging 占位,M11 接入正式日志。
        import logging
        logging.getLogger("audit.config").warning("配置警告: %s", w)
    return config


def reload_config() -> AgentConfig:
    """强制重新加载配置(测试 / WebUI 改 .env 后)。"""
    get_config.cache_clear()
    return get_config()
