-- 迁移 0013: 发现阶段注解事实 + security_profile 全局鉴权清单预留列
-- 幂等:可重复执行。
-- asyncpg 单次 exec 仅支持一条语句,故用 DO 块包裹多条 ALTER。

DO $migration$
BEGIN
    ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS security_annotations JSONB DEFAULT '[]'::jsonb;
    ALTER TABLE security_profile ADD COLUMN IF NOT EXISTS auth_methods JSONB DEFAULT '[]'::jsonb;
END $migration$;
