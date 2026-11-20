ALTER TABLE endpoints DROP CONSTRAINT IF EXISTS ck_endpoints_auth_status_two_state;
ALTER TABLE endpoints ALTER COLUMN auth_status SET DEFAULT 'unauth';
UPDATE endpoints SET auth_status = 'unauth' WHERE auth_status::text NOT IN ('auth', 'unauth');

ALTER TYPE agent_name_enum ADD VALUE IF NOT EXISTS 'asset_mapping';
ALTER TYPE agent_name_enum ADD VALUE IF NOT EXISTS 'arch_audit';
ALTER TYPE agent_name_enum ADD VALUE IF NOT EXISTS 'endpoint_auditor';
ALTER TYPE agent_name_enum ADD VALUE IF NOT EXISTS 'summary';
