"""M1 配置层测试。"""

import pytest

from core.config import (
    AgentConfig,
    EnvPreset,
    RoleLimits,
    compute_role_limits,
    get_config,
)


def test_defaults_match_doc():
    """文档 §6.1.1 规定的默认值。"""
    c = AgentConfig(env=EnvPreset.PRODUCTION)
    assert c.max_iterations == 2000
    assert c.main_max_iter == 2000
    assert c.endpoint_max_iter == 2000
    assert c.token_budget == 100000
    assert c.max_concurrent_tasks == 1
    assert c.max_endpoint_concurrency_per_task == 4
    assert c.global_llm_concurrency == 4
    assert c.circuit_breaker_enabled is True


def test_validate_config_clean():
    c = AgentConfig(env=EnvPreset.PRODUCTION)
    assert c.validate_config() == []


def test_validate_config_warnings():
    c = AgentConfig(
        env=EnvPreset.PRODUCTION,
        main_max_iter=3000,
        endpoint_max_iter=3000,
        circuit_failure_threshold=2,
        token_budget=40000,
        max_endpoint_concurrency_per_task=10,
        global_llm_concurrency=4,
        worker_lease_seconds=10,
        worker_heartbeat_interval=15,
    )
    warnings = c.validate_config()
    assert len(warnings) == 6


def test_testing_preset_halves_rounds():
    c = AgentConfig(env=EnvPreset.TESTING)
    c.apply_preset()
    assert c.main_max_iter == 1000
    assert c.endpoint_max_iter == 1000  # 2000 // 2
    assert c.circuit_breaker_enabled is False
    assert c.log_level == "DEBUG"


def test_development_preset_enables_prompt_log():
    c = AgentConfig(env=EnvPreset.DEVELOPMENT)
    c.apply_preset()
    assert c.log_llm_prompts is True
    assert c.circuit_breaker_enabled is False


def test_task_level_iter_proportional_scaling():
    """任务级 max_iterations=1000 → 各角色 = 2000 * 1000/2000 = 1000。"""
    c = AgentConfig(env=EnvPreset.PRODUCTION)
    limits = compute_role_limits("endpoint_auditor", c, task_max_iter=1000)
    assert limits.max_iterations == 1000
    limits_main = compute_role_limits("main", c, task_max_iter=1000)
    assert limits_main.max_iterations == 1000


def test_task_level_timeout_proportional_scaling():
    """任务级 timeout_seconds=3600 → endpoint 超时 = 1200 * 3600/7200 = 600。"""
    c = AgentConfig(env=EnvPreset.PRODUCTION)
    limits = compute_role_limits("endpoint_auditor", c, task_timeout=3600)
    assert limits.timeout_seconds == 600


def test_timeout_and_lease_defaults():
    """复盘改造 P1/P3: 超时与租约默认值及不变式。"""
    c = AgentConfig(env=EnvPreset.PRODUCTION)
    assert c.endpoint_timeout == 1200
    assert c.reflection_timeout == 900
    assert c.jar_decompile_timeout == 120
    assert c.endpoint_lease_seconds == 1500
    assert c.endpoint_lease_seconds >= c.endpoint_timeout + 300


def test_lease_invariant_rejects_short_lease():
    """租约 < endpoint_timeout + 300 时构造即报错(防运行期租约过期重复领取)。"""
    with pytest.raises(ValueError, match="endpoint_lease_seconds"):
        AgentConfig(env=EnvPreset.PRODUCTION, endpoint_lease_seconds=900)
    with pytest.raises(ValueError, match="endpoint_lease_seconds"):
        AgentConfig(env=EnvPreset.PRODUCTION, endpoint_timeout=2000)
    # 满足不变式时正常构造
    c = AgentConfig(env=EnvPreset.PRODUCTION, endpoint_timeout=100, endpoint_lease_seconds=400)
    assert c.endpoint_timeout == 100


def test_no_task_override_uses_defaults():
    c = AgentConfig(env=EnvPreset.PRODUCTION)
    limits = compute_role_limits("recon", c)
    assert limits.max_iterations == 2000
    assert limits.timeout_seconds == 600


def test_get_config_singleton():
    c1 = get_config()
    c2 = get_config()
    assert c1 is c2


def test_asset_mapping_arch_audit_defaults_match_recon():
    """默认配置下 asset_mapping/arch_audit 预算与 recon 数值等价。"""
    c = AgentConfig(env=EnvPreset.PRODUCTION)
    recon = compute_role_limits("recon", c)
    asset_mapping = compute_role_limits("asset_mapping", c)
    arch_audit = compute_role_limits("arch_audit", c)
    assert asset_mapping.max_iterations == recon.max_iterations
    assert asset_mapping.timeout_seconds == recon.timeout_seconds
    assert arch_audit.max_iterations == recon.max_iterations
    assert arch_audit.timeout_seconds == recon.timeout_seconds


def test_asset_mapping_budget_independent():
    """asset_mapping 预算可独立配置,不影响 recon/arch_audit。"""
    c = AgentConfig(env=EnvPreset.PRODUCTION, asset_mapping_max_iter=5)
    asset_mapping = compute_role_limits("asset_mapping", c)
    recon = compute_role_limits("recon", c)
    arch_audit = compute_role_limits("arch_audit", c)
    assert asset_mapping.max_iterations == 5
    assert recon.max_iterations == 2000
    assert arch_audit.max_iterations == 2000


def test_orchestrator_task_limits_scale_from_intent():
    """Orchestrator 应把任务 max_iterations 传给子 Agent limits。"""
    from unittest.mock import MagicMock

    from core.intent import AuditIntent
    from orchestration.orchestrator import Orchestrator

    orch = Orchestrator(llm=MagicMock(), task_id="t-scale")
    intent = AuditIntent(max_iterations=2000, timeout_seconds=7200)
    orch._apply_task_limits(intent)

    assert orch.limits.max_iterations == 2000
    arch = orch._task_limits("arch_audit", intent)
    assert arch.max_iterations == 2000
    endpoint = orch._task_limits("endpoint_auditor", intent)
    assert endpoint.max_iterations == 2000
