-- 迁移 0011: 移除机械 sink 匹配层(方案对齐:sink 逻辑整层删除,后续在调度中重写)
DO $migration$
BEGIN
    DROP TABLE IF EXISTS sink_points CASCADE;
END $migration$;
