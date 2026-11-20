"""清空审计业务数据，保留 schema、迁移记录和报告模板种子。"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import text  # noqa: E402
from db.session import get_engine  # noqa: E402

KEEP_TABLES = {"report_templates", "schema_migrations"}


async def list_tables(conn) -> list[str]:
    rows = await conn.execute(
        text(
            """
            SELECT tablename FROM pg_tables
            WHERE schemaname = 'public'
            ORDER BY tablename
            """
        )
    )
    return [r[0] for r in rows.all()]


async def table_counts(conn, tables: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for t in tables:
        n = (await conn.execute(text(f'SELECT COUNT(*) FROM "{t}"'))).scalar_one()
        counts[t] = int(n)
    return counts


async def clean() -> None:
    engine = get_engine()
    async with engine.connect() as conn:
        tables = await list_tables(conn)
        before = await table_counts(conn, tables)

        print("=== 清理前 ===")
        for t in tables:
            print(f"  {t}: {before[t]}")
        print()

        to_clear = [t for t in tables if t not in KEEP_TABLES]
        if not to_clear:
            print("没有需要清理的表。")
            return

        # TRUNCATE 不触发 review_log 的 row-level DELETE 触发器
        quoted = ", ".join(f'"{t}"' for t in to_clear)
        await conn.execute(text(f"TRUNCATE TABLE {quoted} RESTART IDENTITY CASCADE"))
        await conn.commit()

        after = await table_counts(conn, tables)
        print("=== 清理后 ===")
        for t in tables:
            print(f"  {t}: {after[t]}")
        print()
        print(f"已清空 {len(to_clear)} 张表，保留: {', '.join(sorted(KEEP_TABLES))}")


if __name__ == "__main__":
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    asyncio.run(clean())
