-- 迁移 0003:指定接口审计 + 网关鉴权三态
-- target_interfaces: 接口模式目标路径列表(JSONB)
-- gateway_auth: 网关鉴权三态(authenticated/unauthenticated/unknown)
-- 幂等:可重复执行。

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'gateway_auth_status') THEN
        CREATE TYPE gateway_auth_status AS ENUM ('authenticated', 'unauthenticated', 'unknown');
    END IF;
END$$;

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS target_interfaces JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS gateway_auth gateway_auth_status NOT NULL DEFAULT 'unknown';

COMMIT;
