"""数据库迁移编排:版本表 + baseline(init_schema) + 增量 SQL 迁移。

设计原则:
- baseline 复用 schema_init.init_schema(),不复制 DDL,零漂移。
- 0001~0004 历史迁移已内联进 schema_init,首次 baseline 时登记为已应用,不重复执行。
- 新增迁移从 0005 起,每个文件独立事务。
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from db.schema_init import init_schema

log = logging.getLogger("audit.migrate")

MIGRATIONS_DIR = Path(__file__).parent / "migrations"
BASELINE_VERSION = "0000_baseline"
SUPERSEDED_BY_BASELINE = [
    "0001_review_log",
    "0002_task_retry",
    "0003_interface_gateway",
    "0004_arch_review_blackboard",
]

_VERSION_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version VARCHAR(100) PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""

_INSERT_VERSION = text(
    "INSERT INTO schema_migrations (version) VALUES (:version) "
    "ON CONFLICT (version) DO NOTHING"
)


_DOLLAR_QUOTE_RE = re.compile(r"\$([a-zA-Z_]\w*)?\$")


def _split_sql_statements(sql_text: str) -> list[str]:
    """将迁移文件拆分为独立 SQL 语句。

    asyncpg prepared statement 不支持一次执行多条命令,需逐条发送。
    但 DO $$...$$; 块内部含分号,不能简单按 ';' 切割,需跳过 dollar-quoted 区域。

    处理规则:
    - dollar-quoted ($$ 或 $tag$) 区域原样保留,不按分号切。
    - 整行 -- 注释行直接丢弃:若随语句一起发送,注释中的中文/分号会让
      asyncpg 解析失败(注释与后续 DO 块被拼成一条非法语句)。
    - 单引号字符串内的分号不切割(迁移 DDL 中 DEFAULT '...' 含分号场景防御)。
    """
    # 先按行过滤整行注释(dollar-quoted 区域内的行不受影响——函数体行都带缩进或非 -- 开头;
    # plpgsql 函数体内惯例不使用顶格 -- 注释,风险可接受)
    cleaned_lines: list[str] = []
    for line in sql_text.splitlines():
        if line.lstrip().startswith("--"):
            continue
        cleaned_lines.append(line)
    sql_text = "\n".join(cleaned_lines)

    statements: list[str] = []
    buf: list[str] = []
    pos = 0
    in_dollar_quote = False
    tag = ""

    while pos < len(sql_text):
        if in_dollar_quote:
            end_idx = sql_text.find(tag, pos)
            if end_idx == -1:
                buf.append(sql_text[pos:])
                pos = len(sql_text)
            else:
                buf.append(sql_text[pos:end_idx + len(tag)])
                pos = end_idx + len(tag)
                in_dollar_quote = False
        else:
            m = _DOLLAR_QUOTE_RE.search(sql_text, pos)
            semi_idx = _find_semicolon_outside_quotes(sql_text, pos)

            if m is not None and (semi_idx == -1 or m.start() < semi_idx):
                buf.append(sql_text[pos:m.end()])
                pos = m.end()
                in_dollar_quote = True
                tag = m.group(0)
            elif semi_idx != -1:
                buf.append(sql_text[pos:semi_idx])
                stmt = "".join(buf).strip()
                if stmt:
                    statements.append(stmt)
                buf = []
                pos = semi_idx + 1
            else:
                buf.append(sql_text[pos:])
                pos = len(sql_text)

    trailing = "".join(buf).strip()
    if trailing:
        statements.append(trailing)

    return statements


def _find_semicolon_outside_quotes(sql_text: str, start: int) -> int:
    """返回 start 之后第一个不在单引号字符串内的 ';' 位置,没有则 -1。"""
    i = start
    n = len(sql_text)
    in_str = False
    while i < n:
        ch = sql_text[i]
        if in_str:
            if ch == "'":
                # '' 转义不算结束
                if i + 1 < n and sql_text[i + 1] == "'":
                    i += 2
                    continue
                in_str = False
        elif ch == "'":
            in_str = True
        elif ch == ";":
            return i
        i += 1
    return -1


async def _ensure_version_table(conn) -> None:
    """创建 schema_migrations 版本追踪表(幂等)。"""
    await conn.execute(text(_VERSION_TABLE_DDL))


async def _applied_versions(conn) -> set[str]:
    """查询已登记的全部迁移版本。"""
    result = await conn.execute(text("SELECT version FROM schema_migrations"))
    return {row[0] for row in result}


async def _register_versions(conn, versions: list[str]) -> None:
    """批量登记迁移版本,已存在则跳过。"""
    for version in versions:
        await conn.execute(_INSERT_VERSION, {"version": version})


async def run_migrations(engine: AsyncEngine) -> list[str]:
    """执行数据库迁移,返回本次新应用的版本列表。

    流程:
    1. 建版本表并读取已应用版本。
    2. 若 baseline 未登记:调用 init_schema(独立事务),再登记 baseline 与已内联的历史迁移。
    3. 扫描 migrations/*.sql,对 stem >= 0005 且未应用的文件逐个执行(每文件独立事务)。
    """
    newly_applied: list[str] = []

    async with engine.begin() as conn:
        await _ensure_version_table(conn)
        applied = await _applied_versions(conn)

    if BASELINE_VERSION not in applied:
        log.info("应用 baseline: %s (调用 init_schema)", BASELINE_VERSION)
        await init_schema(engine)

        versions_to_register = [BASELINE_VERSION, *SUPERSEDED_BY_BASELINE]
        async with engine.begin() as conn:
            await _register_versions(conn, versions_to_register)

        newly_applied.extend(versions_to_register)
        applied.update(versions_to_register)
        log.info(
            "baseline 已登记,历史迁移标记为已应用: %s",
            ", ".join(SUPERSEDED_BY_BASELINE),
        )

    for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
        version = path.stem
        if version < "0005" or version in applied:
            continue

        sql_text = path.read_text(encoding="utf-8")
        log.info("应用迁移: %s", version)
        async with engine.begin() as conn:
            for stmt in _split_sql_statements(sql_text):
                await conn.exec_driver_sql(stmt)
            await conn.execute(_INSERT_VERSION, {"version": version})

        newly_applied.append(version)
        applied.add(version)
        log.info("迁移 %s 已应用", version)

    if not newly_applied:
        log.debug("无待应用迁移,schema 已是最新")

    return newly_applied


async def ensure_database(engine: AsyncEngine) -> list[str]:
    """迁移 schema 并灌入种子数据(幂等),供启动时自动调用。"""
    applied = await run_migrations(engine)

    from db.init_db import seed_report_templates

    await seed_report_templates(engine)
    return applied
