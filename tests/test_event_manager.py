"""M11 EventManager 测试。纯 asyncio + 内存 EventDBOps,不依赖真实 Postgres。"""

import asyncio
import json
from datetime import datetime, timezone

import pytest

from core.event_manager import (
    EventManager,
    TERMINAL_EVENTS,
    SKIP_DB_EVENTS,
    format_sse,
    heartbeat_sse,
    safe_emit,
)


class MemDB:
    """内存 EventDBOps 实现。"""

    def __init__(self):
        self._seq = 0
        self._events = []

    async def allocate_sequence(self, task_id):
        self._seq += 1
        return self._seq

    async def insert_event(self, event):
        self._events.append(event)

    async def fetch_events_after(self, task_id, after_sequence, limit=500):
        return [e for e in self._events
                if e["sequence"] > after_sequence][:limit]

    async def pg_notify(self, channel, payload):
        self._events  # noop


# ── format_sse ──

class TestFormatSSE:
    def test_basic(self):
        evt = {"type": "task_start", "task_id": "t1", "agent_name": "main",
               "sequence": 1, "message": "hi", "metadata": {}}
        s = format_sse(evt)
        assert s.startswith("event: task_start\n")
        assert "data: " in s
        assert s.endswith("\n\n")
        data = json.loads(s.split("data: ")[1].strip())
        assert data["type"] == "task_start"
        assert data["sequence"] == 1

    def test_volatile_event(self):
        evt = {"type": "thinking_token", "sequence": None, "metadata": {"token": "x"}}
        s = format_sse(evt)
        assert "event: thinking_token" in s

    def test_exclude_thinking(self):
        evt = {"type": "thinking_start", "sequence": 1, "metadata": {}}
        assert format_sse(evt, include_thinking=False) == ""

    def test_exclude_tool_calls(self):
        evt = {"type": "tool_call", "sequence": 1, "metadata": {}}
        assert format_sse(evt, include_tool_calls=False) == ""

    def test_heartbeat(self):
        s = heartbeat_sse()
        assert "event: heartbeat" in s
        assert "data: " in s
        data = json.loads(s.split("data: ")[1].strip())
        assert data["type"] == "heartbeat"

    def test_missing_fields_safe(self):
        s = format_sse({"type": "info"})
        assert "event: info" in s
        data = json.loads(s.split("data: ")[1].strip())
        assert data["sequence"] is None


# ── emit ──

class TestEmit:
    @pytest.mark.asyncio
    async def test_persisted_event_gets_sequence(self):
        db = MemDB()
        mgr = EventManager("t1", db)
        eid = await mgr.emit("task_start", agent_name="main", message="start")
        assert db._seq == 1
        assert len(db._events) == 1
        assert db._events[0]["sequence"] == 1
        assert db._events[0]["id"] == eid

    @pytest.mark.asyncio
    async def test_skip_db_events(self):
        db = MemDB()
        mgr = EventManager("t1", db)
        await mgr.emit("thinking_token", agent_name="audit", message="tok")
        assert len(db._events) == 0
        assert not db.queue_empty() if hasattr(db, "queue_empty") else True

    @pytest.mark.asyncio
    async def test_heartbeat_skip_db(self):
        db = MemDB()
        mgr = EventManager("t1", db)
        await mgr.emit("heartbeat", agent_name="main")
        assert len(db._events) == 0

    @pytest.mark.asyncio
    async def test_skip_db_flag(self):
        db = MemDB()
        mgr = EventManager("t1", db)
        await mgr.emit("custom", agent_name="main", skip_db=True)
        assert len(db._events) == 0

    @pytest.mark.asyncio
    async def test_realtime_queue_receives(self):
        db = MemDB()
        mgr = EventManager("t1", db)
        await mgr.emit("task_start", agent_name="main", message="start")
        assert not mgr.queue.empty()
        evt = mgr.queue.get_nowait()
        assert evt["type"] == "task_start"

    @pytest.mark.asyncio
    async def test_no_db_no_sequence(self):
        mgr = EventManager("t1", None)
        await mgr.emit("task_start", agent_name="main", message="start")
        evt = mgr.queue.get_nowait()
        assert evt["sequence"] is None

    @pytest.mark.asyncio
    async def test_pg_notify_failure_ignored(self):
        class FailDB(MemDB):
            async def pg_notify(self, channel, payload):
                raise RuntimeError("notify down")
        db = FailDB()
        mgr = EventManager("t1", db)
        eid = await mgr.emit("task_start", agent_name="main")
        assert eid is not None
        assert len(db._events) == 1  # DB 事件仍写入


# ── 队列满 ──

class TestQueueFull:
    @pytest.mark.asyncio
    async def test_drops_oldest_when_full(self):
        from core.event_manager import QUEUE_MAXSIZE
        mgr = EventManager("t1", None)
        # 填满队列
        for i in range(QUEUE_MAXSIZE):
            mgr._try_put_realtime({"type": "thinking_token", "seq": i})
        assert mgr.queue.qsize() == QUEUE_MAXSIZE
        # 再投一个,应丢最旧
        mgr._try_put_realtime({"type": "thinking_token", "seq": 999})
        assert mgr.queue.qsize() == QUEUE_MAXSIZE
        # 最旧应被丢弃
        first = mgr.queue.get_nowait()
        assert first["seq"] != 0


# ── stream ──

class TestStream:
    @pytest.mark.asyncio
    async def test_replays_db_history(self):
        db = MemDB()
        mgr = EventManager("t1", db)
        await mgr.emit("task_start", agent_name="main", message="s")
        await mgr.emit("phase_start", agent_name="main", message="p")
        chunks = []
        async for c in mgr.stream(after_sequence=0):
            chunks.append(c)
            if len(chunks) >= 2:
                mgr.close()
                break
        assert len(chunks) == 2
        assert "task_start" in chunks[0]
        assert "phase_start" in chunks[1]

    @pytest.mark.asyncio
    async def test_terminal_event_stops(self):
        db = MemDB()
        mgr = EventManager("t1", db)
        await mgr.emit("task_complete", agent_name="main", message="done")
        chunks = []
        async for c in mgr.stream():
            chunks.append(c)
        assert len(chunks) == 1
        assert "task_complete" in chunks[0]

    @pytest.mark.asyncio
    async def test_heartbeat_on_timeout(self):
        db = MemDB()
        mgr = EventManager("t1", db)
        # 空队列 + 空 DB → 应发心跳
        async def collect():
            chunks = []
            async for c in mgr.stream():
                chunks.append(c)
                if len(chunks) >= 1:
                    return chunks
            return chunks
        chunks = await asyncio.wait_for(collect(), timeout=5)
        assert "event: heartbeat" in chunks[0]
        assert "ping" in chunks[0]

    @pytest.mark.asyncio
    async def test_after_sequence_cursor(self):
        db = MemDB()
        mgr = EventManager("t1", db)
        await mgr.emit("task_start", agent_name="main")
        await mgr.emit("phase_start", agent_name="main")
        # after_sequence=1 → 只回放 sequence>1
        chunks = []
        async for c in mgr.stream(after_sequence=1):
            chunks.append(c)
            if len(chunks) >= 1:
                mgr.close()
                break
        assert len(chunks) == 1
        assert "phase_start" in chunks[0]


# ── 单例管理 ──

class TestSingleton:
    def test_get_or_create(self):
        EventManager._instances.clear()
        m1 = EventManager.get_or_create("t1")
        m2 = EventManager.get_or_create("t1")
        assert m1 is m2
        m3 = EventManager.get_or_create("t2")
        assert m3 is not m1

    def test_release(self):
        EventManager._instances.clear()
        EventManager.get_or_create("t1")
        EventManager.release("t1")
        assert "t1" not in EventManager._instances

    def test_get_missing(self):
        EventManager._instances.clear()
        assert EventManager.get("nope") is None


# ── safe_emit ──

class TestSafeEmit:
    @pytest.mark.asyncio
    async def test_none_mgr(self):
        assert await safe_emit(None, event_type="x") is None

    @pytest.mark.asyncio
    async def test_exception_returns_none(self):
        class BoomMgr:
            async def emit(self, **kw):
                raise RuntimeError("boom")
        assert await safe_emit(BoomMgr(), event_type="x") is None

    @pytest.mark.asyncio
    async def test_success(self):
        db = MemDB()
        mgr = EventManager("t1", db)
        eid = await safe_emit(mgr, event_type="task_start", agent_name="main")
        assert eid is not None


# ── 常量 ──

class TestConstants:
    def test_skip_db_events(self):
        assert "thinking_token" in SKIP_DB_EVENTS
        assert "heartbeat" in SKIP_DB_EVENTS

    def test_terminal_events(self):
        assert "task_complete" in TERMINAL_EVENTS
        assert "task_error" in TERMINAL_EVENTS
        assert "task_cancel" in TERMINAL_EVENTS
        assert "task_stuck" in TERMINAL_EVENTS
