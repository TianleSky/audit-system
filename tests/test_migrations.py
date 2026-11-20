"""数据库迁移框架测试(需真实 PostgreSQL)。"""

import pytest
from sqlalchemy import text

from db.migrate import BASELINE_VERSION, run_migrations
from db.session import get_engine


async def _db_reachable() -> bool:
    """检查配置的 PostgreSQL 是否可达(与 start.py::check_db 一致)。"""
    try:
        engine = get_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


@pytest.mark.asyncio
async def test_run_migrations_idempotent():
    """run_migrations 幂等:首次应用 baseline,再次调用无变更。"""
    if not await _db_reachable():
        pytest.skip("PostgreSQL 不可达")

    engine = get_engine()
    first = await run_migrations(engine)
    second = await run_migrations(engine)

    assert second == []

    if first:
        assert BASELINE_VERSION in first

    async with engine.connect() as conn:
        result = await conn.execute(
            text("SELECT version FROM schema_migrations WHERE version = :v"),
            {"v": BASELINE_VERSION},
        )
        assert result.fetchone() is not None
