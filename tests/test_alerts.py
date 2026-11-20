"""告警钩子测试(core/alerts.py)。"""

import pytest

from core.alerts import fire_alert, reset_alert_throttle
import core.alerts as alerts_mod


@pytest.fixture(autouse=True)
def _reset():
    reset_alert_throttle()
    yield
    reset_alert_throttle()


class TestFireAlert:
    @pytest.mark.asyncio
    async def test_no_webhook_only_logs(self, monkeypatch):
        """未配 webhook 时只记日志,不抛异常、不发网络请求。"""
        class _Cfg:
            alert_webhook = ""
            alert_dedup_seconds = 300
        monkeypatch.setattr("core.config.get_config", lambda: _Cfg())
        # 不应抛
        await fire_alert("task_stuck", "test", task_id="t1")

    @pytest.mark.asyncio
    async def test_webhook_posts_and_dedups(self, monkeypatch):
        """配了 webhook:首条发送,窗口内重复被抑制。"""
        calls = []

        class _Cfg:
            alert_webhook = "http://example.local/hook"
            alert_dedup_seconds = 300

        monkeypatch.setattr("core.config.get_config", lambda: _Cfg())

        class _FakeClient:
            def __init__(self, *a, **k):
                pass
            async def __aenter__(self):
                return self
            async def __aexit__(self, *a):
                return False
            async def post(self, url, json=None):
                calls.append((url, json))

        import httpx
        monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)

        await fire_alert("circuit_open", "llm circuit open", dedup_key="k1")
        await fire_alert("circuit_open", "llm circuit open", dedup_key="k1")  # 抑制
        assert len(calls) == 1
        assert calls[0][0] == "http://example.local/hook"
        assert calls[0][1]["kind"] == "circuit_open"

    @pytest.mark.asyncio
    async def test_webhook_failure_swallowed(self, monkeypatch):
        """webhook 发送失败不得抛给调用方。"""
        class _Cfg:
            alert_webhook = "http://example.local/hook"
            alert_dedup_seconds = 300
        monkeypatch.setattr("core.config.get_config", lambda: _Cfg())

        class _BoomClient:
            def __init__(self, *a, **k):
                pass
            async def __aenter__(self):
                return self
            async def __aexit__(self, *a):
                return False
            async def post(self, url, json=None):
                raise RuntimeError("network down")

        import httpx
        monkeypatch.setattr(httpx, "AsyncClient", _BoomClient)
        await fire_alert("db_down", "db unreachable")  # 不应抛
