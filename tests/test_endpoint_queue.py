"""endpoint_audit_task 队列化 + 断点续跑测试(需真实 PostgreSQL 时落库断言)。"""

from __future__ import annotations

import uuid
from unittest.mock import MagicMock

import pytest
from sqlalchemy import text

from orchestration.stages import audit as audit_stage
from agents.endpoint_auditor import Finding
from core.config import AgentConfig
from db.migrate import run_migrations
from db.session import get_engine


async def _db_reachable() -> bool:
    try:
        engine = get_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def _mock_llm(responses: list[str]) -> MagicMock:
    calls = {"i": 0}

    async def fake_chat(messages, tools=None, temperature=0.2, max_tokens=16384):
        i = calls["i"]
        calls["i"] += 1
        from core.llm import LLMResponse, Message
        content = responses[i] if i < len(responses) else responses[-1]
        return LLMResponse(
            message=Message(role="assistant", content=content),
            input_tokens=10, output_tokens=20, model="mock", finish_reason="stop",
        )

    mock = MagicMock()
    mock.chat = fake_chat
    return mock


@pytest.mark.asyncio
async def test_claim_and_mark_success():
    """测试原子领取 + 标记成功(db.repository 新函数)。"""
    if not await _db_reachable():
        pytest.skip("PostgreSQL 不可达")

    from db.repository import claim_next_endpoint, mark_endpoint_success

    engine = get_engine()
    await run_migrations(engine)

    task_id = str(uuid.uuid4())
    async with engine.begin() as conn:
        await conn.execute(text(
            "INSERT INTO tasks (id, repo_path, repo_type, audit_mode) "
            "VALUES (:id, '/tmp', 'local', 'full_project')"
        ), {"id": task_id})
        await conn.execute(text(
            "INSERT INTO endpoints (task_id, http_method, path) VALUES (:tid, 'GET', '/a')"
        ), {"tid": task_id})
        ep_id = (await conn.execute(text(
            "SELECT id FROM endpoints WHERE task_id = :tid"
        ), {"tid": task_id})).scalar()
        await conn.execute(text(
            "INSERT INTO endpoint_audit_task (task_id, endpoint_id, status) "
            "VALUES (:t, :e, 'pending')"
        ), {"t": task_id, "e": ep_id})

    # 领取
    job = await claim_next_endpoint(task_id, "test-worker", max_attempts=2, lease_seconds=60)
    assert job is not None
    assert job["endpoint_id"] == ep_id
    assert job["attempts"] == 1

    # 标记成功
    await mark_endpoint_success(task_id, ep_id, source_status="done")

    async with engine.connect() as conn:
        row = (await conn.execute(text(
            "SELECT status, attempts, started_at, finished_at, worker_id "
            "FROM endpoint_audit_task WHERE task_id = :t AND endpoint_id = :e"
        ), {"t": task_id, "e": ep_id})).first()
    assert row[0] == "success"
    assert row[1] >= 1
    assert row[2] is not None
    assert row[3] is not None
    assert row[4] == "test-worker"

    # 再次领取应返回 None(无更多 pending)
    job2 = await claim_next_endpoint(task_id, "test-worker", max_attempts=2, lease_seconds=60)
    assert job2 is None


@pytest.mark.asyncio
async def test_run_per_endpoint_queue_success_and_failed(monkeypatch):
    if not await _db_reachable():
        pytest.skip("PostgreSQL 不可达")

    engine = get_engine()
    await run_migrations(engine)

    task_id = str(uuid.uuid4())
    async with engine.begin() as conn:
        await conn.execute(text(
            "INSERT INTO tasks (id, repo_path, repo_type, audit_mode) "
            "VALUES (:id, '/tmp', 'local', 'full_project')"
        ), {"id": task_id})
        await conn.execute(text(
            "INSERT INTO endpoints (task_id, http_method, path) VALUES (:tid, 'GET', '/a')"
        ), {"tid": task_id})
        await conn.execute(text(
            "INSERT INTO endpoints (task_id, http_method, path) VALUES (:tid, 'GET', '/b')"
        ), {"tid": task_id})
        rows = (await conn.execute(text(
            "SELECT id FROM endpoints WHERE task_id = :tid ORDER BY id"
        ), {"tid": task_id})).fetchall()
        ep1, ep2 = rows[0][0], rows[1][0]

    finding = Finding(vuln_type="sqli", severity="high", evidence=[])

    async def fake_audit(**kwargs):
        endpoint = kwargs["endpoint"]
        eid = endpoint["id"]
        if eid == ep1:
            return [(eid, finding)]
        raise RuntimeError("audit boom")

    monkeypatch.setattr(audit_stage, "_audit_single_endpoint", fake_audit)

    cfg = AgentConfig(tool_max_retries=0)
    findings, stats = await audit_stage._run_per_endpoint(
        llm=_mock_llm([]),
        task_id=task_id,
        config=cfg,
        endpoints=[
            {"id": ep1, "http_method": "GET", "path": "/a", "auth_status": "auth"},
            {"id": ep2, "http_method": "GET", "path": "/b", "auth_status": "auth"},
        ],
        vuln_catalog=[{"id": "sqli", "name": "SQLi"}],
        task_attrs={},
    )

    async with engine.connect() as conn:
        rows = (await conn.execute(text(
            "SELECT endpoint_id, status, attempts FROM endpoint_audit_task "
            "WHERE task_id = :t ORDER BY endpoint_id"
        ), {"t": task_id})).fetchall()
        vuln_rows = (await conn.execute(text(
            "SELECT endpoint_id, vuln_type FROM vulnerabilities "
            "WHERE task_id = :t ORDER BY endpoint_id, vuln_type"
        ), {"t": task_id})).fetchall()
    statuses = {r[0]: (r[1], r[2]) for r in rows}
    assert statuses[ep1][0] == "success"
    assert statuses[ep2][0] == "failed"
    assert statuses[ep2][1] >= 1
    assert [(r[0], r[1]) for r in vuln_rows] == [(ep1, "sqli")]
    assert len(findings) == 1
    assert stats.failed == 1
    assert stats.success == 1


@pytest.mark.asyncio
async def test_skip_done_avoids_rescan(monkeypatch):
    if not await _db_reachable():
        pytest.skip("PostgreSQL 不可达")

    engine = get_engine()
    await run_migrations(engine)

    task_id = str(uuid.uuid4())
    async with engine.begin() as conn:
        await conn.execute(text(
            "INSERT INTO tasks (id, repo_path, repo_type, audit_mode) "
            "VALUES (:id, '/tmp', 'local', 'full_project')"
        ), {"id": task_id})
        await conn.execute(text(
            "INSERT INTO endpoints (task_id, http_method, path) VALUES (:tid, 'GET', '/a')"
        ), {"tid": task_id})
        ep_id = (await conn.execute(text(
            "SELECT id FROM endpoints WHERE task_id = :tid"
        ), {"tid": task_id})).scalar()
        await conn.execute(text(
            "INSERT INTO endpoint_audit_task (task_id, endpoint_id, status, attempts) "
            "VALUES (:t, :e, 'success', 1)"
        ), {"t": task_id, "e": ep_id})

    call_count = {"n": 0}

    async def fake_audit(**kwargs):
        call_count["n"] += 1
        return []

    monkeypatch.setattr(audit_stage, "_audit_single_endpoint", fake_audit)

    await audit_stage._run_per_endpoint(
        llm=_mock_llm([]),
        task_id=task_id,
        endpoints=[
            {"id": ep_id, "http_method": "GET", "path": "/a", "auth_status": "auth"},
        ],
        vuln_catalog=[{"id": "sqli", "name": "SQLi"}],
        task_attrs={},
    )
    assert call_count["n"] == 0
