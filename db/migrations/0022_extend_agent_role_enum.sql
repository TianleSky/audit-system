-- agent_runs 全角色记账(P5):agent_role_enum 补齐 asset_mapping/arch_audit/summary,
-- 与 db/enums.py AgentRole 保持一致。
ALTER TYPE agent_role_enum ADD VALUE IF NOT EXISTS 'asset_mapping';
ALTER TYPE agent_role_enum ADD VALUE IF NOT EXISTS 'arch_audit';
ALTER TYPE agent_role_enum ADD VALUE IF NOT EXISTS 'summary';
