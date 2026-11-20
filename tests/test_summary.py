"""SummaryAgent 单元测试。

验证:
- 统计由代码确定性计算(不依赖 LLM 数数)
- 组合链攻击的 finding_ids 幻觉引用被过滤
- 空 findings 走确定性兜底,不调用 LLM
- LLM 异常时降级为确定性总结
"""

from __future__ import annotations

import pytest

from agents.endpoint_auditor import Finding
from agents.summary_agent import (
    SummaryAgent,
    compute_stats,
    parse_summary_output,
)


def _findings():
    return [
        (1, Finding(vuln_type="sqli", severity="high", status="open")),
        (1, Finding(vuln_type="idor", severity="critical", status="open")),
        (2, Finding(vuln_type="sqli", severity="high", status="confirmed")),
    ]


def test_compute_stats_deterministic():
    stats = compute_stats(_findings())
    assert stats.total == 3
    assert stats.by_severity == {"high": 2, "critical": 1}
    assert stats.by_type == {"sqli": 2, "idor": 1}
    assert stats.by_status == {"open": 2, "confirmed": 1}


def test_parse_summary_filters_hallucinated_ids():
    text = (
        '{"vuln_summary":"x","chain_attacks":['
        '{"name":"real","severity":"critical","finding_ids":[0,2],"description":"d"},'
        '{"name":"halluc","severity":"high","finding_ids":[99,100],"description":"d"},'
        '{"name":"single","severity":"low","finding_ids":[0],"description":"d"}]}'
    )
    summary, chains = parse_summary_output(text, valid_ids={0, 1, 2})
    assert summary == "x"
    # 只有引用了 >=2 个真实 finding_id 的链保留
    assert len(chains) == 1
    assert chains[0].finding_ids == [0, 2]


class _FakeResp:
    class _Msg:
        def __init__(self, c):
            self.content = c
            self.tool_calls = None

    def __init__(self, c):
        self.message = _FakeResp._Msg(c)
        self.input_tokens = 10
        self.output_tokens = 20
        self.finish_reason = "stop"


class _FakeLLM:
    def __init__(self, content=None, raise_exc=False):
        self._content = content
        self._raise = raise_exc
        self.called = False

    async def chat(self, **kwargs):
        self.called = True
        if self._raise:
            raise RuntimeError("boom")
        return _FakeResp(self._content)


@pytest.mark.asyncio
async def test_empty_findings_skip_llm():
    llm = _FakeLLM(content="{}")
    agent = SummaryAgent(llm=llm, task_id="t")
    out = await agent.run(endpoints=[], findings=[], security_profile=None)
    assert out.stats.total == 0
    assert llm.called is False
    assert "未发现漏洞" in out.vuln_summary


@pytest.mark.asyncio
async def test_llm_failure_falls_back():
    llm = _FakeLLM(raise_exc=True)
    agent = SummaryAgent(llm=llm, task_id="t")
    endpoints = [{"id": 1, "http_method": "GET", "path": "/a"}]
    out = await agent.run(endpoints=endpoints, findings=_findings(), security_profile=None)
    assert out.stats.total == 3
    assert out.chain_attacks == []
    assert "共发现 3 个漏洞" in out.vuln_summary


@pytest.mark.asyncio
async def test_llm_success_structured_output():
    content = (
        '{"vuln_summary":"total risk high","chain_attacks":['
        '{"name":"chain","severity":"critical","finding_ids":[0,1],"description":"d"}]}'
    )
    llm = _FakeLLM(content=content)
    agent = SummaryAgent(llm=llm, task_id="t")
    endpoints = [{"id": 1, "http_method": "GET", "path": "/a"}, {"id": 2, "http_method": "POST", "path": "/b"}]
    out = await agent.run(endpoints=endpoints, findings=_findings(), security_profile={"tech_stack": []})
    assert out.vuln_summary == "total risk high"
    assert len(out.chain_attacks) == 1
    assert out.chain_attacks[0].finding_ids == [0, 1]
    assert "chain" in out.chain_attack_analysis
    d = out.to_dict()
    assert d["stats"]["total"] == 3
    assert d["chain_attacks"][0]["name"] == "chain"


@pytest.mark.asyncio
async def test_summary_emits_llm_request_event(monkeypatch):
    events: list[dict] = []

    async def _capture(event_type, message="", phase=None, metadata=None, agent_name="", **kwargs):
        events.append({"event_type": event_type, "agent_name": agent_name})

    monkeypatch.setattr("core.agent_base.emit_event", _capture)

    content = '{"vuln_summary":"ok","chain_attacks":[]}'
    llm = _FakeLLM(content=content)
    agent = SummaryAgent(llm=llm, task_id="t")
    endpoints = [{"id": 1, "http_method": "GET", "path": "/a"}]
    await agent.run(endpoints=endpoints, findings=_findings(), security_profile=None)

    assert any(e["event_type"] == "llm_request" and e["agent_name"] == "summary" for e in events)
