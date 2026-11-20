"""测试级公共 fixture。

每个异步测试结束后释放全局异步 DB 引擎,避免跨测试事件循环复用导致的
asyncpg "Event loop is closed" teardown 报错(管线测试现在会真正触及 DB 层)。
"""

import pytest



@pytest.fixture(autouse=True)
async def _dispose_db_engine():
    yield
    try:
        from db.session import dispose_engine
        await dispose_engine()
    except Exception:
        pass