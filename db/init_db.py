"""建库执行脚本:创建 schema + 灌入种子数据。
对应文档 §5(建表)+ §6.5(报告模板种子)。

用法:
    python db/init_db.py                          # 用 .env / 默认 database_url
    python db/init_db.py --db "postgresql://..."  # 指定连接串
    python db/init_db.py --drop                   # 先 DROP 再建(开发/重置用)

说明:
- ENUM + 表 + 索引 + dedupe_and_cap_evidence 函数 走 schema_init.init_schema(幂等)
- 种子数据:report_templates(3 条:default/executive/sarif)
- vuln_catalog 不入库(是文件 data/vuln_catalog.json,启动时加载到内存)
- 幂等:模板用 ON CONFLICT (template_key) DO UPDATE
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import os

# 把项目根 + _site 加入 path
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for p in (ROOT, os.path.join(ROOT, "_site")):
    if p not in sys.path:
        sys.path.insert(0, p)

from sqlalchemy import text

from core.config import get_config
from core.report_renderer import SEED_TEMPLATES
from db.schema_init import drop_all_enums


async def drop_all(engine) -> None:
    """DROP 所有表 + ENUM(开发重置用)。顺序:先依赖方表。"""
    tables = [
        "review_log", "agent_events", "llm_calls", "agent_runs", "reports",
        "vulnerabilities", "security_profile",
        "endpoints", "tasks", "report_templates", "schema_migrations",
    ]
    async with engine.begin() as conn:
        for t in tables:
            await conn.execute(text("DROP TABLE IF EXISTS " + t + " CASCADE"))
        await drop_all_enums(engine)
    print("[drop] 已清空所有表与 ENUM")


async def create_schema(engine) -> None:
    from db.migrate import run_migrations

    print("[schema] 运行迁移(baseline + 增量 SQL) ...")
    applied = await run_migrations(engine)
    if applied:
        print("[schema] 已应用: " + ", ".join(applied))
    else:
        print("[schema] 已是最新,无需变更")
    print("[schema] 完成")


async def seed_report_templates(engine) -> None:
    """灌入 3 个种子报告模板。幂等:ON CONFLICT (template_key) DO UPDATE。"""
    templates = list(SEED_TEMPLATES.values())
    print("[seed] report_templates: " + str(len(templates)) + " 条")
    sql = """
        INSERT INTO report_templates (
            template_key, name, format, engine, body, is_default, enabled
        ) VALUES (
            :template_key, :name, :format, :engine, :body, :is_default, :enabled
        )
        ON CONFLICT (template_key) DO UPDATE SET
            name = EXCLUDED.name,
            format = EXCLUDED.format,
            engine = EXCLUDED.engine,
            body = EXCLUDED.body,
            is_default = EXCLUDED.is_default,
            enabled = EXCLUDED.enabled,
            updated_at = NOW()
    """
    async with engine.begin() as conn:
        for t in templates:
            await conn.execute(text(sql), {
                "template_key": t["template_key"],
                "name": t.get("name", t["template_key"]),
                "format": t.get("format", "markdown"),
                "engine": t.get("engine", "jinja2"),
                "body": t["body"],
                "is_default": t.get("is_default", False),
                "enabled": t.get("enabled", True),
            })
    print("[seed] report_templates 完成")


async def run(db_url: str, drop: bool) -> None:
    from sqlalchemy.ext.asyncio import create_async_engine
    url = db_url
    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+asyncpg://", 1)
    engine = create_async_engine(url, pool_pre_ping=True)
    try:
        if drop:
            await drop_all(engine)
        await create_schema(engine)
        await seed_report_templates(engine)
        print("\n[done] 建库 + 种子数据完成")
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="建库 + 灌种子数据")
    parser.add_argument("--db", default=None, help="PostgreSQL 连接串(默认用 .env / config)")
    parser.add_argument("--drop", action="store_true", help="先 DROP 所有表与 ENUM 再建(重置)")
    args = parser.parse_args()

    db_url = args.db or get_config().database_url
    print("数据库: " + db_url)
    asyncio.run(run(db_url, args.drop))


if __name__ == "__main__":
    main()
