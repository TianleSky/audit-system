"""M2 LLM 客户端层测试(不依赖真实 API)。"""

import asyncio
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from core.circuit_breaker import CircuitBreaker, CircuitOpenError, CircuitState
from core.errors import (
    LLMConnectionError,
    LLMContextLengthError,
    LLMInvalidResponseError,
    LLMQuotaExceededError,
    LLMRateLimitError,
    RecoveryStrategy,
    ToolNotFoundError,
)
from core.llm import (
    LLMClient,
    Message,
    ToolCall,
    _parse_xml_tool_calls,
    _message_to_openai,
    _message_to_anthropic,
    _openai_to_message,
    _tool_to_openai_schema,
)
from core.llm_config import LLMConfig, LLMConfigManager
from core.llm_monitor import LLMMonitor, set_call_context, reset_call_context
from core.retry import with_retry


# ── errors.py ──

class TestErrors:
    def test_rate_limit_is_backoff(self):
        e = LLMRateLimitError()
        assert e.recovery_strategy == RecoveryStrategy.RETRY_WITH_BACKOFF
        assert e.recoverable is True

    def test_quota_is_abort(self):
        e = LLMQuotaExceededError()
        assert e.recoverable is False
        assert e.recovery_strategy == RecoveryStrategy.ABORT

    def test_context_length_is_fallback(self):
        e = LLMContextLengthError()
        assert e.recovery_strategy == RecoveryStrategy.FALLBACK

    def test_level_str(self):
        e = LLMInvalidResponseError("bad json")
        assert "[low]" in str(e)


# ── retry.py ──

class TestRetry:
    @pytest.mark.asyncio
    async def test_success_no_retry(self):
        async def ok():
            return "ok"
        r = await with_retry(ok, max_retries=3, base_delay=0.01)
        assert r == "ok"

    @pytest.mark.asyncio
    async def test_retries_on_recoverable_then_succeeds(self):
        attempts = 0

        async def flaky():
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                raise LLMInvalidResponseError("bad")
            return "ok"
        r = await with_retry(flaky, max_retries=3, base_delay=0.01)
        assert r == "ok" and attempts == 3

    @pytest.mark.asyncio
    async def test_abort_not_retried(self):
        attempts = 0

        async def boom():
            nonlocal attempts
            attempts += 1
            raise LLMQuotaExceededError()
        with pytest.raises(LLMQuotaExceededError):
            await with_retry(boom, max_retries=3, base_delay=0.01)
        assert attempts == 1

    @pytest.mark.asyncio
    async def test_exhaust_retries(self):
        async def always_bad():
            raise LLMRateLimitError()
        with pytest.raises(LLMRateLimitError):
            await with_retry(always_bad, max_retries=2, base_delay=0.01)

    @pytest.mark.asyncio
    async def test_skip_not_retried(self):
        async def boom():
            raise ToolNotFoundError()
        with pytest.raises(ToolNotFoundError):
            await with_retry(boom, max_retries=3, base_delay=0.01)


# ── circuit_breaker.py ──

async def _fail_func():
    raise ValueError("boom")

async def _ok_func():
    return "ok"


class TestCircuitBreaker:
    @pytest.mark.asyncio
    async def test_opens_after_threshold(self):
        cb = CircuitBreaker("t1", failure_threshold=3, recovery_timeout=999, enabled=True)
        for _ in range(3):
            with pytest.raises(ValueError):
                await cb.call(_fail_func)
        assert cb.state == CircuitState.OPEN

    @pytest.mark.asyncio
    async def test_open_rejects(self):
        cb = CircuitBreaker("t2", failure_threshold=1, recovery_timeout=999, enabled=True)
        with pytest.raises(ValueError):
            await cb.call(_fail_func)
        with pytest.raises(CircuitOpenError):
            await cb.call(_ok_func)

    @pytest.mark.asyncio
    async def test_disabled_passthrough(self):
        cb = CircuitBreaker("t3", failure_threshold=1, enabled=False)
        r = await cb.call(_ok_func)
        assert r == "ok"

    @pytest.mark.asyncio
    async def test_half_open_recovery(self):
        cb = CircuitBreaker("t4", failure_threshold=2, recovery_timeout=0.05, enabled=True)
        with pytest.raises(ValueError):
            await cb.call(_fail_func)
        with pytest.raises(ValueError):
            await cb.call(_fail_func)
        assert cb.state == CircuitState.OPEN
        await asyncio.sleep(0.06)
        assert cb.state == CircuitState.HALF_OPEN
        r = await cb.call(_ok_func)
        assert r == "ok"
        assert cb.state == CircuitState.CLOSED


# ── llm.py 格式转换 + XML 降级 ──

class TestMessageConversion:
    def test_openai_user_message(self):
        d = _message_to_openai(Message(role="user", content="hi"))
        assert d["role"] == "user" and d["content"] == "hi"

    def test_openai_tool_message(self):
        d = _message_to_openai(Message(role="tool", content="result", tool_call_id="tc1"))
        assert d["tool_call_id"] == "tc1"

    def test_openai_assistant_with_tool_calls(self):
        m = Message(role="assistant", tool_calls=[ToolCall(id="tc1", name="search", arguments='{"q":"x"}')])
        d = _message_to_openai(m)
        assert d["tool_calls"][0]["function"]["name"] == "search"

    def test_anthropic_tool_result_block(self):
        d = _message_to_anthropic(Message(role="tool", content="res", tool_call_id="tc1"))
        assert d["role"] == "user" and d["content"][0]["type"] == "tool_result"

    def test_anthropic_tool_use_block(self):
        m = Message(role="assistant", content="thinking", tool_calls=[
            ToolCall(id="tc1", name="read", arguments='{"f":"a"}')])
        d = _message_to_anthropic(m)
        assert any(b["type"] == "tool_use" for b in d["content"])

    def test_tool_schema_openai(self):
        s = _tool_to_openai_schema({"name": "search", "description": "d",
                                    "parameters": {"type": "object"}})
        assert s["type"] == "function" and s["function"]["name"] == "search"


class TestXMLFallback:
    def test_function_calls_variant(self):
        content = ('<function_calls>\n<invoke name="read_file">\n'
                   '<parameter name="path">/a/b.java</parameter>\n'
                   '</invoke>\n</function_calls>')
        calls, cleaned = _parse_xml_tool_calls(content)
        assert len(calls) == 1 and calls[0].name == "read_file"
        assert json.loads(calls[0].arguments)["path"] == "/a/b.java"
        assert "function_calls" not in cleaned

    def test_bare_invoke_variant(self):
        calls, _ = _parse_xml_tool_calls(
            '<invoke name="check"><parameter name="vuln">sqli</parameter></invoke>')
        assert len(calls) == 1 and calls[0].name == "check"

    def test_tool_call_json_variant(self):
        calls, cleaned = _parse_xml_tool_calls(
            '<tool_call>{"name":"x","arguments":{"a":1}}</tool_call>')
        assert len(calls) == 1 and calls[0].name == "x"
        assert "tool_call" not in cleaned

    def test_no_match_returns_empty(self):
        calls, cleaned = _parse_xml_tool_calls("just text")
        assert calls == [] and cleaned == "just text"

    def test_openai_response_with_xml_in_content(self):
        mock_msg = MagicMock()
        mock_msg.content = '<invoke name="f"><parameter name="a">1</parameter></invoke>'
        mock_msg.tool_calls = None
        mock_msg.reasoning_content = ""
        m = _openai_to_message(mock_msg)
        assert len(m.tool_calls) == 1 and m.tool_calls[0].name == "f"


# ── llm_config.py ──

class TestLLMConfig:
    def test_placeholder_detection(self):
        assert LLMConfig(api_key="sk-your-key").is_placeholder
        assert LLMConfig(api_key="xxx").is_placeholder
        assert LLMConfig(api_key="").is_placeholder
        assert not LLMConfig(api_key="sk-real-key-12345678").is_placeholder

    def test_valid_config(self):
        assert LLMConfig(provider="openai", model="gpt-4", api_key="sk-real-key-12345678").is_valid

    def test_masked_key(self):
        assert LLMConfig(api_key="sk-1234567890abcdef").masked_key() == "sk-1...cdef"


class TestLLMConfigManager:
    def test_load_from_env_migrates_to_json(self, tmp_path):
        import core.llm_config as mod
        json_path = tmp_path / "llm_configs.json"
        orig = (mod.DATA_DIR, mod.CONFIG_PATH, mod.LOCK_PATH)
        mod.DATA_DIR = tmp_path
        mod.CONFIG_PATH = json_path
        mod.LOCK_PATH = tmp_path / "llm_configs.json.lock"
        try:
            env = {"LLM_1_PROVIDER": "openai", "LLM_1_BASE_URL": "https://api.deepseek.com/v1",
                   "LLM_1_API_KEY": "sk-real-key-12345678", "LLM_1_MODEL": "deepseek-chat"}
            with patch.dict(os.environ, env, clear=False):
                store = LLMConfigManager(json_path).load()
            assert len(store.models) == 1
            assert store.models["model_1"].model == "deepseek-chat"
            assert store.active_key == "model_1"
            assert json_path.exists()
        finally:
            mod.DATA_DIR, mod.CONFIG_PATH, mod.LOCK_PATH = orig

    def test_placeholder_skipped_for_active(self, tmp_path):
        import core.llm_config as mod
        orig = (mod.DATA_DIR, mod.CONFIG_PATH, mod.LOCK_PATH)
        mod.DATA_DIR = tmp_path
        mod.CONFIG_PATH = tmp_path / "llm_configs.json"
        mod.LOCK_PATH = tmp_path / "llm_configs.json.lock"
        try:
            env = {"LLM_1_PROVIDER": "openai", "LLM_1_API_KEY": "sk-your-key",
                   "LLM_1_MODEL": "x", "LLM_2_PROVIDER": "openai",
                   "LLM_2_API_KEY": "sk-real-key-12345678", "LLM_2_MODEL": "y"}
            with patch.dict(os.environ, env, clear=False):
                store = LLMConfigManager(tmp_path / "llm_configs.json").load()
            assert store.active_key == "model_2"
        finally:
            mod.DATA_DIR, mod.CONFIG_PATH, mod.LOCK_PATH = orig


# ── llm_monitor.py ──

class TestLLMMonitor:
    def test_record_and_aggregate(self, tmp_path):
        m = LLMMonitor(tmp_path / "usage.jsonl")
        m.record(model="gpt-4", provider="openai", input_tokens=100, output_tokens=50,
                 elapsed_ms=500, caller="main")
        m.record(model="gpt-4", provider="openai", input_tokens=200, output_tokens=80,
                 elapsed_ms=600, caller="main", is_error=True)
        snap = m.snapshot()
        assert snap["total_calls"] == 2
        assert snap["by_model"]["gpt-4"]["input_tokens"] == 300

    def test_task_id_context(self, tmp_path):
        m = LLMMonitor(tmp_path / "usage.jsonl")
        token = set_call_context(task_id="task_1")
        m.record(model="m", provider="openai", input_tokens=10, output_tokens=5, elapsed_ms=100)
        reset_call_context(token)
        assert m.task_usage("task_1").calls == 1

    def test_snapshot_error_and_token_totals(self, tmp_path):
        m = LLMMonitor(tmp_path / "usage.jsonl")
        m.record(model="m", provider="openai", input_tokens=100, output_tokens=50, elapsed_ms=1)
        m.record(model="m", provider="openai", input_tokens=0, output_tokens=0, elapsed_ms=1,
                 is_error=True)
        snap = m.snapshot()
        assert snap["total_calls"] == 2
        assert snap["total_errors"] == 1
        assert snap["total_input_tokens"] == 100
        assert snap["total_output_tokens"] == 50

    def test_jsonl_written(self, tmp_path):
        p = tmp_path / "usage.jsonl"
        LLMMonitor(p).record(model="m", provider="openai", input_tokens=1,
                             output_tokens=1, elapsed_ms=1)
        rec = json.loads(p.read_text(encoding="utf-8").strip())
        assert rec["model"] == "m"


# ── LLMClient 路由(mock SDK)──

class TestLLMClientRouting:
    @pytest.mark.asyncio
    async def test_chat_openai_routes(self, monkeypatch):
        cfg = LLMConfig(provider="openai", base_url="http://x",
                        api_key="sk-real-key-12345678", model="m")
        client = LLMClient(cfg)

        async def fake_create(**kwargs):
            msg = MagicMock()
            msg.content = "hello"
            msg.tool_calls = None
            msg.reasoning_content = ""
            choice = MagicMock()
            choice.message = msg
            choice.finish_reason = "stop"
            resp = MagicMock()
            resp.choices = [choice]
            resp.usage = MagicMock(prompt_tokens=10, completion_tokens=5)
            return resp

        mock_openai = MagicMock()
        mock_openai.chat.completions.create = fake_create
        client._openai_client = mock_openai
        client._circuit = CircuitBreaker("x", enabled=False)

        async def fake_with_retry(func, *args, **kwargs):
            return await func(*args)
        monkeypatch.setattr("core.llm.with_retry", fake_with_retry)

        r = await client.chat([Message(role="user", content="hi")])
        assert r.message.content == "hello"
        assert r.input_tokens == 10

    @pytest.mark.asyncio
    async def test_error_mapping(self, monkeypatch):
        cfg = LLMConfig(provider="openai", api_key="sk-real-key-12345678", model="m")
        client = LLMClient(cfg)
        client._circuit = CircuitBreaker("x", enabled=False)

        async def fake_with_retry(func, *args, **kwargs):
            return await func(*args)
        monkeypatch.setattr("core.llm.with_retry", fake_with_retry)

        async def fake_create(**kwargs):
            raise LLMRateLimitError("429")

        mock_openai = MagicMock()
        mock_openai.chat.completions.create = fake_create
        client._openai_client = mock_openai

        with pytest.raises(LLMRateLimitError):
            await client.chat([Message(role="user", content="hi")])


# ── 账户级额度耗尽映射 + 预算记账 ──

class TestQuotaMappingAndBudget:
    def test_setlimitexceeded_maps_to_quota_abort(self):
        """火山 Ark 账户级 SetLimitExceeded/429 应判 Quota(ABORT),不做无意义重试。"""
        from core.llm import _map_openai_error
        msg = ("Error code: 429 - {'error': {'code': 'SetLimitExceeded', "
               "'message': 'account has reached the set inference limit ... "
               "model service has been paused', 'type': 'TooManyRequests'}}")
        mapped = _map_openai_error(Exception(msg))
        assert isinstance(mapped, LLMQuotaExceededError)
        assert mapped.recovery_strategy == RecoveryStrategy.ABORT

    def test_plain_429_still_rate_limited(self):
        from core.llm import _map_openai_error
        mapped = _map_openai_error(Exception("429 Too Many Requests, rate limit"))
        assert isinstance(mapped, LLMRateLimitError)

    def test_estimate_cost_cents(self):
        cfg = LLMConfig(provider="openai", api_key="sk-real-key-12345678", model="m")
        client = LLMClient(cfg)
        from core.llm import LLMResponse, Message as _M
        resp = LLMResponse(message=_M(role="assistant", content="x"),
                           input_tokens=1_000_000, output_tokens=1_000_000)
        # 默认 14 + 28 = 42 美分/百万*2 → ceil(14+28)=42
        assert client._estimate_cost_cents(resp) == 42

    @pytest.mark.asyncio
    async def test_budget_charged_on_success(self, monkeypatch):
        """chat 成功后应调用当前上下文 RuntimeLimits.record_llm_call。"""
        from core.llm import LLMResponse, Message as _M
        from core.llm_monitor import set_runtime_limits, reset_runtime_limits
        from core.runtime_limits import RuntimeLimits, BudgetExceededError

        cfg = LLMConfig(provider="openai", api_key="sk-real-key-12345678", model="m")
        client = LLMClient(cfg)
        client._circuit = CircuitBreaker("x", enabled=False)

        async def fake_with_retry(func, *args, **kwargs):
            return LLMResponse(message=_M(role="assistant", content="ok"),
                               input_tokens=1, output_tokens=1)
        monkeypatch.setattr("core.llm.with_retry", fake_with_retry)

        # max_llm_calls=1 → 第二次调用应触发预算熔断
        limits = RuntimeLimits(max_llm_calls=1, max_cost_cents=10_000)
        tok = set_runtime_limits(limits)
        try:
            await client.chat([Message(role="user", content="hi")])  # 第 1 次 OK
            with pytest.raises(BudgetExceededError):
                await client.chat([Message(role="user", content="hi")])  # 第 2 次超限
        finally:
            reset_runtime_limits(tok)


# ── M5a: llm_calls 落库 + llm_slot 并发闸门 ──

class TestPersistLLMCall:
    @pytest.mark.asyncio
    async def test_persist_inserts_when_task_id_set(self, monkeypatch):
        from core.llm import LLMResponse, Message as _M

        cfg = LLMConfig(provider="openai", api_key="sk-real-key-12345678", model="m")
        client = LLMClient(cfg, caller="test_caller", agent_role="audit")
        resp = LLMResponse(message=_M(role="assistant", content="ok"),
                           input_tokens=10, output_tokens=5)

        execute_calls = []

        class FakeSession:
            async def execute(self, stmt, params=None):
                execute_calls.append((str(stmt), params))

        @asynccontextmanager
        async def fake_scope():
            yield FakeSession()

        monkeypatch.setattr("db.session.session_scope", fake_scope)

        token = set_call_context(task_id="t1", endpoint_id="5")
        try:
            await client._persist_llm_call(resp, elapsed_ms=100, is_error=False)
        finally:
            reset_call_context(token)

        assert len(execute_calls) == 1
        _, params = execute_calls[0]
        assert params["t"] == "t1"
        assert params["role"] == "audit"
        assert params["eid"] == 5
        assert params["model"] == "m"
        assert params["it"] == 10
        assert params["ot"] == 5
        assert params["el"] == 100
        assert params["caller"] == "test_caller"
        assert params["err"] is False

    @pytest.mark.asyncio
    async def test_persist_skips_when_no_task_id(self, monkeypatch):
        from core.llm import LLMResponse, Message as _M

        cfg = LLMConfig(provider="openai", api_key="sk-real-key-12345678", model="m")
        client = LLMClient(cfg)
        resp = LLMResponse(message=_M(role="assistant", content="ok"),
                           input_tokens=1, output_tokens=1)

        execute_calls = []

        class FakeSession:
            async def execute(self, stmt, params=None):
                execute_calls.append((str(stmt), params))

        @asynccontextmanager
        async def fake_scope():
            yield FakeSession()

        monkeypatch.setattr("db.session.session_scope", fake_scope)

        await client._persist_llm_call(resp, elapsed_ms=50, is_error=False)
        assert execute_calls == []


class TestLLMSlotGating:
    @pytest.mark.asyncio
    async def test_chat_acquires_llm_slot(self, monkeypatch):
        from core.llm import LLMResponse, Message as _M

        cfg = LLMConfig(provider="openai", api_key="sk-real-key-12345678", model="m")
        client = LLMClient(cfg)
        client._circuit = CircuitBreaker("x", enabled=False)

        slot_entries = []

        class FakeSlot:
            async def __aenter__(self):
                slot_entries.append("enter")
                return self

            async def __aexit__(self, *args):
                slot_entries.append("exit")

        class FakeGates:
            def llm_slot(self):
                return FakeSlot()

        monkeypatch.setattr("core.runtime_limits.get_concurrency_gates", lambda: FakeGates())

        fake_resp = LLMResponse(message=_M(role="assistant", content="ok"),
                                input_tokens=1, output_tokens=1)

        async def fake_do_chat(msgs, tls, temp, mx):
            return fake_resp

        client._do_chat = fake_do_chat

        async def passthrough_with_retry(func, inner, *args, **kwargs):
            return await func(inner, *args)

        monkeypatch.setattr("core.llm.with_retry", passthrough_with_retry)

        r = await client.chat([Message(role="user", content="hi")])
        assert r.message.content == "ok"
        assert slot_entries == ["enter", "exit"]