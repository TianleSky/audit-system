"""M8.5 反思 Agent 测试。"""

import json
from unittest.mock import MagicMock

import pytest

from agents.reflection_agent import (
    ReflectionAgent,
    ReflectionResult,
    ReflectionTarget,
    apply_reflection_verdict,
    build_reflection_feedback,
    build_reflection_prompt,
    parse_reflection_result,
    should_reflect,
)
from agents.prompt_safety import UNTRUSTED_CODE_NOTICE
from core.llm import LLMResponse, Message


# ── Prompt 构建 ──

class TestPrompts:
    def test_auth_prompt(self):
        p = build_reflection_prompt("auth", {
            "auth_framework": "Spring Security",
            "auth_mechanism": "JWT Filter",
            "auth_methods": {"auth_methods_found": [], "url_coverage": []},
            "endpoint_count": 42,
        })
        assert "Spring Security" in p and "JWT Filter" in p
        assert "global_auth" not in p  # target_id not in prompt text

    def test_auth_prompt_supports_java_php_python(self):
        p = build_reflection_prompt("auth", {
            "auth_framework": "Spring Security",
            "auth_mechanism": "JWT Filter",
            "auth_methods": {"auth_methods_found": [], "url_coverage": []},
            "endpoint_count": 42,
        })
        assert "Java" in p
        assert "PHP" in p
        assert "Python" in p
        assert "非穷举" in p

    def test_filter_prompt(self):
        p = build_reflection_prompt("filter", {
            "auth_framework": "Spring Security",
            "has_global_input_filter": True,
            "tech_stack": ["spring"],
        }, security_profile={"auth_framework": "Spring Security"})
        assert "Spring Security" in p

    def test_filter_prompt_supports_java_php_python(self):
        p = build_reflection_prompt("filter", {
            "auth_framework": "Spring Security",
            "has_global_input_filter": True,
            "tech_stack": ["spring"],
        }, security_profile={"auth_framework": "Spring Security"})
        assert "Java" in p
        assert "PHP" in p
        assert "Python" in p
        assert "非穷举" in p

    def test_vuln_prompt(self):
        p = build_reflection_prompt("vuln", {
            "method": "POST", "path": "/api/update",
            "vuln_type": "sqli", "severity": "high",
            "evidence_summary": "executeQuery 拼接",
        }, audit_plan={"selected_types": ["sqli"]})
        assert "sqli" in p and "disagree_false_positive" in p
        assert "insufficient_evidence" in p

    def test_unknown_type(self):
        p = build_reflection_prompt("bogus", {})
        assert "未知" in p


# ── 结果解析 ──

class TestParseResult:
    def test_parse_agree(self):
        output = json.dumps({"conclusion": "agree", "evidence": [], "suggestion": ""})
        r = parse_reflection_result(output, "vuln", 42)
        assert r is not None
        assert r.conclusion == "agree"

    def test_parse_disagree_fp(self):
        output = json.dumps({
            "conclusion": "disagree_false_positive",
            "evidence": [{"tool": "read_file", "query": "mapper.xml", "finding": "#{} 参数绑定"}],
            "suggestion": "建议标 false_positive",
        })
        r = parse_reflection_result(output, "vuln", 42)
        assert r.conclusion == "disagree_false_positive"
        assert len(r.evidence) == 1

    def test_parse_confidence_fields(self):
        output = json.dumps({
            "conclusion": "disagree_false_positive",
            "review_verdict": "false_positive",
            "tp_confidence": 12,
            "fp_confidence": 91,
            "false_positive_reason": "safe_sink",
            "metric_scores": {"sink_danger": 10},
            "core_gates": {"has_sink": True},
        })
        r = parse_reflection_result(output, "vuln", 42)
        assert r.review_verdict == "false_positive"
        assert r.tp_confidence == 12
        assert r.fp_confidence == 91
        assert r.false_positive_reason == "safe_sink"
        assert r.confidence_breakdown["metric_scores"]["sink_danger"] == 10

    def test_parse_invalid_conclusion_defaults_agree(self):
        output = json.dumps({"conclusion": "bogus_type"})
        r = parse_reflection_result(output, "vuln", 1)
        assert r.conclusion == "agree"

    def test_parse_from_text(self):
        output = '结论: {"conclusion":"disagree_severity","suggested_severity":"medium"}'
        r = parse_reflection_result(output, "vuln", 1)
        assert r is not None
        assert r.conclusion == "disagree_severity"
        assert r.suggested_severity == "medium"

    def test_parse_invalid_returns_none(self):
        assert parse_reflection_result("not json", "vuln", 1) is None

    def test_parse_evidence_grade_normalization(self):
        """evidence_grade 归一:合法值保留,非法/遗留 none→weak,缺省→空。"""
        cases = [
            ("COMPLETE", "complete"),
            ("partial", "partial"),
            ("none", "weak"),
            ("garbage", "weak"),
        ]
        for raw, expected in cases:
            output = json.dumps({"conclusion": "agree", "evidence_grade": raw})
            r = parse_reflection_result(output, "vuln", 1)
            assert r is not None
            assert r.evidence_grade == expected, f"raw={raw!r}"
        # 缺省 evidence_grade → 空,交给 _derive_evidence_grade 兜底
        r = parse_reflection_result(json.dumps({"conclusion": "agree"}), "vuln", 1)
        assert r is not None
        assert r.evidence_grade == ""

    def test_prompts_no_none_evidence_grade(self):
        """复审提示词 schema 不再包含 none 档位。"""
        auth_p = build_reflection_prompt("auth", {
            "method": "GET", "path": "/x", "auth_status": "auth",
            "function_name": "fn",
        })
        filter_p = build_reflection_prompt("filter", {"auth_framework": "Spring"})
        vuln_p = build_reflection_prompt("vuln", {
            "method": "GET", "path": "/x", "vuln_type": "sqli", "severity": "high",
        })
        for p in (auth_p, filter_p, vuln_p):
            assert "weak|none" not in p
            assert "complete|partial|weak" in p


class TestShouldReflect:
    def test_disabled(self):
        assert should_reflect("vuln", {}, enable_reflection=False) is False

    def test_auth_unauth_not_skipped(self):
        assert should_reflect("auth", {"auth_status": "unauth"}) is True

    def test_auth_valid(self):
        assert should_reflect("auth", {"auth_status": "auth"}) is True

    def test_vuln_false_positive_skipped(self):
        assert should_reflect("vuln", {"status": "false_positive"}) is False

    def test_vuln_open_reflects(self):
        assert should_reflect("vuln", {"status": "open"}) is True

    def test_filter_always(self):
        assert should_reflect("filter", {}) is True


# ── Verdict 映射 ──

class TestVerdict:
    def test_agree(self):
        r = ReflectionResult(target_type="vuln", target_id=1, conclusion="agree")
        status, verdict = apply_reflection_verdict(r, "agree")
        assert status == "confirmed" and verdict == "agree"

    def test_disagree_modify(self):
        r = ReflectionResult(target_type="vuln", target_id=1, conclusion="disagree_false_positive")
        status, verdict = apply_reflection_verdict(r, "modify")
        assert status == "confirmed" and verdict == "disagree_modify"

    def test_disagree_keep(self):
        r = ReflectionResult(target_type="vuln", target_id=1, conclusion="disagree_severity")
        status, verdict = apply_reflection_verdict(r, "keep")
        assert status == "confirmed" and verdict == "disagree_keep"

    def test_disagree_but_original_agrees(self):
        """反思 disagree 但原 Agent agree → 按 agree。"""
        r = ReflectionResult(target_type="vuln", target_id=1, conclusion="disagree")
        status, verdict = apply_reflection_verdict(r, "agree")
        assert verdict == "agree"


# ── feedback 构建 ──

class TestFeedback:
    def test_build_feedback(self):
        r = ReflectionResult(
            target_type="vuln", target_id=42,
            conclusion="disagree_false_positive",
            evidence=[{"tool": "read_file", "finding": "safe"}],
            suggestion="标 false_positive",
        )
        fb = build_reflection_feedback(r, {"vuln_type": "sqli", "severity": "high"})
        assert fb["reflection_conclusion"] == "disagree_false_positive"
        assert fb["original_conclusion"]["vuln_type"] == "sqli"
        assert len(fb["evidence"]) == 1


# ── Agent 流程(mock)──

def _mock_llm(responses):
    calls = {"i": 0}

    async def fake_chat(messages, tools=None, temperature=0.2, max_tokens=16384):
        i = calls["i"]
        calls["i"] += 1
        r = responses[i] if i < len(responses) else responses[-1]
        return LLMResponse(message=Message(role="assistant", content=r),
                           input_tokens=10, output_tokens=20, model="mock")
    mock = MagicMock()
    mock.chat = fake_chat
    return mock


def _mock_llm_by_content(responses_by_key: dict[str, str]):
    """按 prompt 关键字返回固定响应,并发调用顺序无关。"""

    async def fake_chat(messages, tools=None, temperature=0.2, max_tokens=16384):
        text = messages[-1].content if messages else ""
        for key, response in responses_by_key.items():
            if key in text:
                return LLMResponse(
                    message=Message(role="assistant", content=response),
                    input_tokens=10, output_tokens=20, model="mock",
                )
        fallback = responses_by_key.get("__default__", 'Final Answer: {"conclusion":"agree"}')
        return LLMResponse(
            message=Message(role="assistant", content=fallback),
            input_tokens=10, output_tokens=20, model="mock",
        )

    mock = MagicMock()
    mock.chat = fake_chat
    return mock


class TestReflectionAgent:
    @pytest.mark.asyncio
    async def test_reflect_vuln_agree(self):
        llm = _mock_llm(['Final Answer: {"conclusion":"agree","evidence":[]}'])
        agent = ReflectionAgent(llm=llm)
        r = await agent.reflect("vuln", {"vuln_type": "sqli", "severity": "high"}, 42)
        assert r is not None
        assert r.conclusion == "agree"

    @pytest.mark.asyncio
    async def test_reflect_vuln_disagree(self):
        llm = _mock_llm([
            'Final Answer: {"conclusion":"disagree_false_positive","evidence":[{"tool":"read_file","finding":"#{} safe"}],"suggestion":"标 FP"}',
        ])
        agent = ReflectionAgent(llm=llm)
        r = await agent.reflect("vuln", {"vuln_type": "sqli", "severity": "high"}, 42)
        assert r.conclusion == "disagree_false_positive"

    @pytest.mark.asyncio
    async def test_reflect_auth(self):
        llm = _mock_llm(['Final Answer: {"conclusion":"agree"}'])
        agent = ReflectionAgent(llm=llm)
        r = await agent.reflect("auth", {"auth_status": "auth", "method": "GET", "path": "/x"}, 1)
        assert r is not None and r.conclusion == "agree"

    @pytest.mark.asyncio
    async def test_batch_reflect_no_skip(self):
        """两态制:auth_status=unauth 不再跳过,调 LLM。"""
        llm = _mock_llm(['Final Answer: {"conclusion":"agree"}'])
        agent = ReflectionAgent(llm=llm)
        targets = [
            ReflectionTarget(target_type="auth", target_id=1,
                             original_conclusion={"auth_status": "unauth"}),
            ReflectionTarget(target_type="vuln", target_id=2,
                             original_conclusion={"status": "open"}),
        ]
        results = await agent.reflect_batch(targets)
        # 两态制:无跳过,两个都调 LLM -> agree
        assert len(results) == 2
        assert results[0].conclusion == "agree"
        assert results[1].conclusion == "agree"
        assert results[1].conclusion == "agree"  # LLM 返回

    @pytest.mark.asyncio
    async def test_batch_concurrent_result_consistency(self):
        """多 target 含跳过项,FakeLLM 固定输出,结果字段与串行预期一致。"""
        llm = _mock_llm_by_content({
            "sqli": 'Final Answer: {"conclusion":"agree","evidence_grade":"complete"}',
            "idor": 'Final Answer: {"conclusion":"disagree_false_positive","evidence_grade":"partial"}',
        })
        agent = ReflectionAgent(llm=llm)
        targets = [
            ReflectionTarget(target_type="auth", target_id=10,
                             original_conclusion={"auth_status": "unauth"}),
            ReflectionTarget(target_type="vuln", target_id=20, endpoint_id=100,
                             original_conclusion={"status": "open", "vuln_type": "sqli"}),
            ReflectionTarget(target_type="vuln", target_id=30, endpoint_id=200,
                             original_conclusion={"status": "open", "vuln_type": "idor"}),
        ]
        results = await agent.reflect_batch(targets)
        assert len(results) == 3
        assert results[0].target_id == 10
        assert results[0].conclusion == "agree"
        assert results[1].target_id == 20
        assert results[1].conclusion == "agree"
        assert results[1].evidence_grade == "complete"
        assert results[1].endpoint_id == 100
        assert results[1].original_conclusion == {"status": "open", "vuln_type": "sqli"}
        assert results[2].target_id == 30
        assert results[2].conclusion == "disagree_false_positive"
        assert results[2].evidence_grade == "partial"
        assert results[2].endpoint_id == 200
        assert results[2].original_conclusion == {"status": "open", "vuln_type": "idor"}

    @pytest.mark.asyncio
    async def test_batch_preserves_order(self):
        """返回结果顺序与输入 targets 一致。"""
        llm = _mock_llm_by_content({
            "sqli": 'Final Answer: {"conclusion":"agree"}',
            "xss": 'Final Answer: {"conclusion":"agree","evidence_grade":"weak"}',
        })
        agent = ReflectionAgent(llm=llm)
        targets = [
            ReflectionTarget(target_type="vuln", target_id=1,
                             original_conclusion={"status": "open", "vuln_type": "sqli"}),
            ReflectionTarget(target_type="auth", target_id=2,
                             original_conclusion={"auth_status": "unauth"}),
            ReflectionTarget(target_type="vuln", target_id=3,
                             original_conclusion={"status": "open", "vuln_type": "xss"}),
        ]
        results = await agent.reflect_batch(targets)
        assert [r.target_id for r in results] == [1, 2, 3]
        assert results[0].conclusion == "agree"
        assert results[1].conclusion == "agree"
        assert results[2].evidence_grade == "weak"

    @pytest.mark.asyncio
    async def test_batch_independent_context(self, monkeypatch):
        """并发复审为每对象 spawn 子 Agent,父 context 不被写入。"""
        llm = _mock_llm([
            'Final Answer: {"conclusion":"agree"}',
            'Final Answer: {"conclusion":"agree"}',
        ])
        agent = ReflectionAgent(llm=llm)
        spawn_count = {"n": 0}
        original_spawn = agent._spawn_child

        def counting_spawn():
            spawn_count["n"] += 1
            return original_spawn()

        monkeypatch.setattr(agent, "_spawn_child", counting_spawn)
        targets = [
            ReflectionTarget(target_type="vuln", target_id=1,
                             original_conclusion={"status": "open", "vuln_type": "sqli"}),
            ReflectionTarget(target_type="auth", target_id=2,
                             original_conclusion={"auth_status": "unauth"}),
            ReflectionTarget(target_type="vuln", target_id=3,
                             original_conclusion={"status": "open", "vuln_type": "idor"}),
        ]
        await agent.reflect_batch(targets)
        assert spawn_count["n"] == 3
        assert len(agent.context.history) == 0

    @pytest.mark.asyncio
    async def test_batch_cancelled_no_results(self):
        """取消后 reflect_batch 不产出结果,不抛异常。"""
        llm = _mock_llm(['Final Answer: {"conclusion":"agree"}'])
        agent = ReflectionAgent(llm=llm, cancel_callback=lambda: True)
        targets = [
            ReflectionTarget(target_type="vuln", target_id=1,
                             original_conclusion={"status": "open"}),
            ReflectionTarget(target_type="auth", target_id=2,
                             original_conclusion={"auth_status": "unauth"}),
        ]
        results = await agent.reflect_batch(targets)
        assert results == []


class TestPromptSafety:
    def test_system_prompt_contains_untrusted_notice(self):
        agent = ReflectionAgent(llm=MagicMock())
        system_text = "".join(m.content for m in agent.context.system_messages)
        assert "【安全隔离声明】" in system_text
        assert UNTRUSTED_CODE_NOTICE in system_text
