"""EventManager — 任务级事件管理器:DB 真相源 + 实时通道加速。
对应文档 §6.7 EventManager 设计。

核心原则:
- DB 是事件真相源:agent_events 表负责历史回放、断线续传、跨 worker 一致性
- 实时通道(asyncio.Queue / Postgres NOTIFY)只负责降低延迟,绝不反向阻塞 Agent
- sequence 由 DB 原子递增(UPDATE tasks SET event_sequence = event_sequence + 1 RETURNING)
- thinking_token / heartbeat 不入 DB,仅实时通道(队列满可丢)
- 终结事件(task_complete/error/cancel/stuck)触发 SSE 断开

测试策略:
- DB 操作通过注入的 db_ops 接口抽象,测试注入内存实现,不依赖真实 Postgres
- 实时队列行为(满/空/超时)直接测
- format_sse 是纯函数,独立测
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Awaitable, Callable, Protocol

log = logging.getLogger("audit.event_manager")

# ──────────────────────────────────────────────────────────────
# 常量
# ──────────────────────────────────────────────────────────────

# 仅实时通道、不入 DB 的事件类型(高频/无业务价值)
SKIP_DB_EVENTS = frozenset({"thinking_token", "heartbeat"})

# 终结事件:收到即断开 SSE
TERMINAL_EVENTS = frozenset({
    "task_complete", "task_error", "task_cancel", "task_stuck",
})

# 实时队列容量(文档:5000)
QUEUE_MAXSIZE = 5000

# SSE 历史回放批量
HISTORY_BATCH = 500

# 实时等待超时(秒),超时发 heartbeat
REALTIME_WAIT_TIMEOUT = 1.0


# ──────────────────────────────────────────────────────────────
# DB 操作抽象(Protocol,便于测试注入内存实现)
# ──────────────────────────────────────────────────────────────

class EventDBOps(Protocol):
    """DB 操作接口。生产实现用 asyncpg/SQLAlchemy;测试用内存实现。"""

    async def allocate_sequence(self, task_id: str) -> int:
        """原子递增并返回新的 sequence。"""
        ...

    async def insert_event(self, event: dict) -> None:
        """插入 agent_events 行。event 已含 sequence/id 等。"""
        ...

    async def fetch_events_after(
        self, task_id: str, after_sequence: int, limit: int = HISTORY_BATCH
    ) -> list[dict]:
        """查 sequence > after_sequence 的事件,升序。"""
        ...

    async def pg_notify(self, channel: str, payload: dict) -> None:
        """Postgres NOTIFY(失败不影响 DB 事件)。"""
        ...


# ──────────────────────────────────────────────────────────────
# SSE 格式化(纯函数)
# ──────────────────────────────────────────────────────────────

def format_sse(event: dict, include_thinking: bool = True, include_tool_calls: bool = True) -> str:
    """把事件 dict 格式化为标准 SSE 消息(event: + data: + 空行)。

    过滤:
    - include_thinking=False 时跳过 thinking_* 事件(历史回放用)
    - include_tool_calls=False 时跳过 tool_* 事件
    """
    etype = event.get("type", "")
    if not include_thinking and etype.startswith("thinking_"):
        return ""
    if not include_tool_calls and etype in ("tool_call", "tool_result", "tool_error"):
        return ""

    # 单行 JSON(文档要求 data: 后是单行 JSON,\n 已转义)
    # default=str 兜底:UUID/datetime/Decimal 等非原生类型也能序列化,避免 SSE 流因单个事件崩断
    payload = _to_sse_payload(event)
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    # SSE 中 data 行内换行需用多个 data: 行;此处保证单行
    return f"event: {etype}\ndata: {data}\n\n"


def _to_sse_payload(event: dict) -> dict:
    """提取 SSE 传输字段(对齐文档通用字段)。"""
    return {
        "id": event.get("id", ""),
        "type": event.get("type", ""),
        "task_id": event.get("task_id", ""),
        "agent_name": event.get("agent_name", ""),
        "phase": event.get("phase"),
        "sequence": event.get("sequence"),
        "timestamp": event.get("timestamp", ""),
        "message": event.get("message", ""),
        "metadata": event.get("metadata") or {},
    }


def heartbeat_sse() -> str:
    """SSE 心跳事件(前端可监听并续期,避免长任务期间误判断线)。"""
    payload = json.dumps(
        {"type": "heartbeat", "event_type": "heartbeat", "message": "ping", "sequence": None},
        ensure_ascii=False, separators=(",", ":"),
    )
    return f"event: heartbeat\ndata: {payload}\n\n"


# ──────────────────────────────────────────────────────────────
# EventManager
# ──────────────────────────────────────────────────────────────

class EventManager:
    """任务级事件管理器。

    用法:
        mgr = EventManager(task_id="t1", db_ops=real_db_ops)
        await mgr.emit("task_start", agent_name="main", message="启动")
        # SSE 端点:
        async for chunk in mgr.stream(after_sequence=0):
            yield chunk

    生命周期:
        - get_or_create(task_id) 维护进程内单例(同任务多 SSE 连接共享队列)
        - 任务结束后 release(task_id) 清理
    """

    _instances: dict[str, "EventManager"] = {}

    def __init__(self, task_id: str, db_ops: EventDBOps | None = None) -> None:
        self.task_id = task_id
        self._db = db_ops
        self.queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=QUEUE_MAXSIZE)
        self._closed = False

    @classmethod
    def get_or_create(cls, task_id: str, db_ops: EventDBOps | None = None) -> "EventManager":
        if task_id not in cls._instances:
            cls._instances[task_id] = EventManager(task_id, db_ops)
        elif db_ops is not None and cls._instances[task_id]._db is None:
            cls._instances[task_id]._db = db_ops
        return cls._instances[task_id]

    @classmethod
    def release(cls, task_id: str) -> None:
        cls._instances.pop(task_id, None)

    @classmethod
    def get(cls, task_id: str) -> "EventManager | None":
        return cls._instances.get(task_id)

    def close(self) -> None:
        self._closed = True

    # ── 发射 ──

    async def emit(
        self,
        event_type: str,
        agent_name: str = "main",
        message: str = "",
        phase: str | None = None,
        metadata: dict | None = None,
        skip_db: bool = False,
        tool_name: str | None = None,
        tool_input: dict | list | None = None,
        tool_output: dict | list | None = None,
        tool_duration_ms: int | None = None,
        finding_id: str | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        tokens_used: int | None = None,
    ) -> str:
        """发射事件:持久化事件先写 DB,再非阻塞投递实时通道。

        返回事件 id。
        关键:实时队列绝不阻塞 Agent(put_nowait,满了丢旧)。
        """
        event_id = str(uuid.uuid4())
        now = _utcnow_iso()

        if skip_db or event_type in SKIP_DB_EVENTS:
            event = {
                "id": event_id,
                "type": event_type,
                "task_id": self.task_id,
                "agent_name": agent_name,
                "phase": phase,
                "sequence": None,  # volatile:前端不得用它推进 after_sequence
                "timestamp": now,
                "message": message,
                "metadata": metadata or {},
                "tool_name": tool_name,
                "tool_input": tool_input,
                "tool_output": tool_output,
                "tool_duration_ms": tool_duration_ms,
            }
            self._try_put_realtime(event)
            return event_id

        if self._db is None:
            # 无 DB(测试场景):sequence 用进程内计数
            event = {
                "id": event_id,
                "type": event_type,
                "task_id": self.task_id,
                "agent_name": agent_name,
                "phase": phase,
                "sequence": None,
                "timestamp": now,
                "message": message,
                "metadata": metadata or {},
                "tool_name": tool_name,
                "tool_input": tool_input,
                "tool_output": tool_output,
                "tool_duration_ms": tool_duration_ms,
            }
            self._try_put_realtime(event)
            return event_id

        # DB 原子递增 sequence(多 worker 下不冲突)
        sequence = await self._db.allocate_sequence(self.task_id)
        event = {
            "id": event_id,
            "type": event_type,
            "task_id": self.task_id,
            "agent_name": agent_name,
            "phase": phase,
            "sequence": sequence,
            "timestamp": now,
            "message": message,
            "metadata": metadata or {},
            "tool_name": tool_name,
            "tool_input": tool_input,
            "tool_output": tool_output,
            "tool_duration_ms": tool_duration_ms,
            "finding_id": finding_id,
            "target_type": target_type,
            "target_id": target_id,
            "tokens_used": tokens_used,
        }
        await self._db.insert_event(event)

        # NOTIFY 唤醒其他 worker 上的 SSE 连接(失败不影响 DB 事件)
        try:
            await self._db.pg_notify("task_events", {"task_id": self.task_id, "sequence": sequence})
        except Exception as exc:
            log.warning("pg_notify 失败(忽略): %s", exc)

        self._try_put_realtime(event)
        return event_id

    def _try_put_realtime(self, event: dict) -> None:
        """非阻塞投递实时队列。满时丢最旧事件(不阻塞 Agent)。"""
        try:
            self.queue.put_nowait(event)
        except asyncio.QueueFull:
            try:
                self.queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                self.queue.put_nowait(event)
            except asyncio.QueueFull:
                pass  # 最坏情况:丢实时展示;DB 事件仍可回放

    # ── SSE 流 ──

    async def stream(
        self,
        after_sequence: int = 0,
        include_thinking: bool = True,
        include_tool_calls: bool = True,
    ) -> AsyncIterator[str]:
        """SSE 流:DB 回放为准,实时队列只降低延迟。

        流程(文档 §6.7):
          1. 先补齐所有已持久化事件(支持跨 worker 和断线续传)
          2. 再等实时事件或 DB NOTIFY;超时发 heartbeat
          3. volatile 事件(sequence=None)不推进 cursor
          4. 终结事件触发后 return
        """
        cursor = after_sequence
        while True:
            if self._closed:
                return

            # 1. 补齐已持久化事件
            if self._db is not None:
                rows = await self._db.fetch_events_after(self.task_id, cursor, HISTORY_BATCH)
                for evt in rows:
                    cursor = evt["sequence"]
                    chunk = format_sse(evt, include_thinking, include_tool_calls)
                    if chunk:
                        yield chunk
                    if evt.get("type") in TERMINAL_EVENTS:
                        return
                # 若这批正好满 500,可能有更多历史,继续循环补齐
                if len(rows) >= HISTORY_BATCH:
                    continue

            # 2. 等实时事件或超时发心跳
            try:
                evt = await asyncio.wait_for(self.queue.get(), timeout=REALTIME_WAIT_TIMEOUT)
            except asyncio.TimeoutError:
                yield heartbeat_sse()
                continue

            # volatile 事件不推进 cursor
            chunk = format_sse(evt, include_thinking, include_tool_calls)
            if chunk:
                yield chunk
            if evt.get("type") in TERMINAL_EVENTS:
                return
            # 持久化事件推进 cursor(防止重复回放)
            if evt.get("sequence") is not None and evt["sequence"] > cursor:
                cursor = evt["sequence"]


# ──────────────────────────────────────────────────────────────
# 辅助
# ──────────────────────────────────────────────────────────────

def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


async def safe_emit(mgr: EventManager | None, **kwargs) -> str | None:
    """安全发射:mgr 为 None 或异常时返回 None,不阻塞调用方。"""
    if mgr is None:
        return None
    try:
        return await mgr.emit(**kwargs)
    except Exception as exc:
        log.warning("emit 失败(忽略): %s", exc)
        return None


class PgEventDBOps:
    """PostgreSQL-backed EventDBOps using db.session.session_scope."""

    async def allocate_sequence(self, task_id: str) -> int:
        from db.session import session_scope
        from sqlalchemy import text
        async with session_scope() as session:
            row = (await session.execute(text(
                "UPDATE tasks SET event_sequence = COALESCE(event_sequence, 0) + 1 "
                "WHERE id = :tid RETURNING event_sequence"
            ), {"tid": task_id})).fetchone()
            return int(row[0]) if row else 1

    async def insert_event(self, event: dict) -> None:
        import json as _json
        from db.session import session_scope
        from sqlalchemy import text
        md = event.get("metadata") or {}
        if not isinstance(md, str):
            md = _json.dumps(md, ensure_ascii=False)

        def _jsonb_val(v) -> str | None:
            """把 tool_input/tool_output 归一化为合法 JSONB 字符串。"""
            if v is None:
                return None
            if isinstance(v, str):
                s = v.strip()
                try:
                    _json.loads(s)
                    return s
                except (ValueError, TypeError):
                    return _json.dumps({"text": v}, ensure_ascii=False)
            return _json.dumps(v, ensure_ascii=False)

        async with session_scope() as session:
            await session.execute(text(
                "INSERT INTO agent_events "
                "(id, task_id, sequence, event_type, agent_name, phase, "
                " message, metadata, tool_name, tool_input, tool_output, "
                " tool_duration_ms, finding_id, target_type, "
                " target_id, tokens_used, created_at) "
                "VALUES (:id, :task_id, :seq, :etype, :agent, :phase, "
                " :msg, CAST(:md AS jsonb), :tool, CAST(:tin AS jsonb), "
                " CAST(:tout AS jsonb), :tdur, :fid, :ttype, :tid2, :tokens, now())"
            ), {
                "id": event.get("id", ""),
                "task_id": event.get("task_id", ""),
                "seq": event.get("sequence", 0),
                "etype": event.get("type", "info"),
                "agent": event.get("agent_name", "main"),
                "phase": event.get("phase"),
                "msg": event.get("message", ""),
                "md": md,
                "tool": event.get("tool_name"),
                "tin": _jsonb_val(event.get("tool_input")),
                "tout": _jsonb_val(event.get("tool_output")),
                "tdur": event.get("tool_duration_ms"),
                "fid": event.get("finding_id"),
                "ttype": event.get("target_type"),
                "tid2": event.get("target_id"),
                "tokens": event.get("tokens_used"),
            })

    async def fetch_events_after(
        self, task_id: str, after_sequence: int, limit: int = 500
    ) -> list[dict]:
        from db.session import session_scope
        from sqlalchemy import text
        async with session_scope() as session:
            rows = (await session.execute(text(
                "SELECT id, task_id, sequence, event_type, agent_name, phase, "
                "message, metadata, tool_name, tool_input, tool_output, "
                "tool_duration_ms, finding_id, target_type, target_id, "
                "tokens_used, created_at "
                "FROM agent_events WHERE task_id = :id AND sequence > :after "
                "ORDER BY sequence LIMIT :limit"
            ), {"id": task_id, "after": after_sequence, "limit": limit})).all()
            result = []
            for r in rows:
                d = dict(r._mapping)
                d["type"] = d.pop("event_type", "")
                md = d.get("metadata")
                if isinstance(md, str):
                    import json as _json
                    try:
                        d["metadata"] = _json.loads(md)
                    except Exception:
                        pass
                result.append(d)
            return result

    async def pg_notify(self, channel: str, payload: dict) -> None:
        import json as _json
        from sqlalchemy import text as _text
        from db.session import get_engine
        engine = get_engine()
        async with engine.connect() as conn:
            await conn.execute(_text(
                "SELECT pg_notify(:ch, :payload)"
            ), {"ch": channel, "payload": _json.dumps(payload, ensure_ascii=False)})
            await conn.commit()


def ensure_event_manager(task_id: str) -> EventManager:
    """Get or create an EventManager with PgEventDBOps for the given task."""
    return EventManager.get_or_create(task_id, db_ops=PgEventDBOps())