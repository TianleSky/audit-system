-- 迁移 0005: endpoints 功能/模块标签列
-- 幂等:可重复执行。
-- asyncpg 单次 exec 仅支持一条语句,故用 DO 块包裹多条 ALTER。

DO $migration$
BEGIN
    ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS function_tag VARCHAR(100) NOT NULL DEFAULT '';
    ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS module_tag   VARCHAR(100) NOT NULL DEFAULT '';
    ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS asset_note   TEXT         NOT NULL DEFAULT '';
END $migration$;
