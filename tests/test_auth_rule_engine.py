"""确定性鉴权规则引擎(H5.4)单测。"""

import json

import pytest

from agents.auth_rule_engine import (
    AuthDecision,
    ant_match,
    apply_decision_to_endpoint,
    classify_endpoints,
    decide_endpoint_auth,
)
from agents.recon_common import EndpointData, endpoint_to_params
from core.config import get_config, reload_config


# ── 共享 inventory 片段 ──

def _base_inventory(**overrides) -> dict:
    inv = {
        "auth_methods_found": [],
        "auth_annotations": [],
        "url_coverage": [],
        "method_security_enabled": False,
    }
    inv.update(overrides)
    return inv


def _url_coverage_inventory(
    protect=None,
    whitelist=None,
    is_effective=True,
    mechanism="SpringSecurity",
):
    return _base_inventory(
        url_coverage=[
            {
                "mechanism": mechanism,
                "protect_patterns": protect or [],
                "whitelist_patterns": whitelist or [],
                "is_effective": is_effective,
                "evidence": {"file": "SecurityConfig.java", "line": 10},
            }
        ]
    )


def _annotation_inventory(
    names,
    is_effective=True,
    ineffective_reason="",
    enforced_by="Spring Security",
):
    return _base_inventory(
        auth_annotations=[
            {
                "annotation_names": names,
                "enforced_by": enforced_by,
                "is_effective": is_effective,
                "ineffective_reason": ineffective_reason,
                "evidence": {"file": "SecurityConfig.java", "line": 5},
            }
        ],
        method_security_enabled=is_effective,
    )


class TestAntMatch:
    def test_double_star_matches_nested(self):
        assert ant_match("/api/a/b", "/api/**")

    def test_single_star_matches_one_segment(self):
        assert ant_match("/api/x", "/api/*")
        assert not ant_match("/api/x/y", "/api/*")

    def test_exact_match(self):
        assert ant_match("/api/users", "/api/users")
        assert not ant_match("/api/user", "/api/users")

    def test_no_match(self):
        assert not ant_match("/public/x", "/api/**")

    def test_question_mark_single_char(self):
        assert ant_match("/api/a", "/api/?")
        assert not ant_match("/api/ab", "/api/?")

    def test_invalid_input_returns_false(self):
        assert not ant_match(None, "/api/**")  # type: ignore[arg-type]
        assert not ant_match("/api", None)  # type: ignore[arg-type]


class TestUrlProtectAuth:
    def test_effective_protect_is_auth(self):
        ep = {"http_method": "GET", "path": "/api/users", "security_annotations": []}
        inv = _url_coverage_inventory(protect=["/api/**"])
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "auth"
        assert d.confident is True
        assert d.auth_type == "URL规则"
        assert "SpringSecurity" in d.matched_by

    def test_ineffective_protect_is_unknown(self):
        ep = {"http_method": "GET", "path": "/api/users", "security_annotations": []}
        inv = _url_coverage_inventory(protect=["/api/**"], is_effective=False)
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "unauth"
        assert d.confident is False


class TestUrlWhitelist:
    def test_whitelist_hit(self):
        ep = {"http_method": "GET", "path": "/login", "security_annotations": []}
        inv = _url_coverage_inventory(whitelist=["/login"])
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "unauth"
        assert d.confident is True
        assert d.auth_type == "无鉴权"


class TestAnnotationAuth:
    def test_effective_method_annotation(self):
        ep = {
            "http_method": "GET",
            "path": "/api/x",
            "security_annotations": [
                {"name": "PreAuthorize", "args": "hasRole('ADMIN')", "level": "method", "line": 15}
            ],
        }
        inv = _annotation_inventory(["PreAuthorize"], is_effective=True)
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "auth"
        assert d.confident is True
        assert "PreAuthorize" in d.matched_by
        assert d.evidence["level"] == "method"

    def test_ineffective_annotation_fake_lock(self):
        ep = {
            "http_method": "GET",
            "path": "/api/x",
            "security_annotations": [
                {"name": "PreAuthorize", "args": "permitAll()", "level": "method", "line": 15}
            ],
        }
        inv = _annotation_inventory(
            ["PreAuthorize"],
            is_effective=False,
            ineffective_reason="method_security_enabled=false",
        )
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "unauth"
        assert d.fake_lock is True
        assert d.confident is True
        assert "method_security_enabled=false" in d.fake_lock_reason

    def test_class_level_effective_annotation(self):
        ep = {
            "http_method": "GET",
            "path": "/api/x",
            "security_annotations": [
                {"name": "RequireLogin", "args": "", "level": "class", "line": 10}
            ],
        }
        inv = _annotation_inventory(["RequireLogin"], is_effective=True)
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "auth"
        assert d.evidence["level"] == "class"

    def test_method_overrides_class_conflict(self):
        """类级有效、方法级无效 → 按方法级判假锁。"""
        ep = {
            "http_method": "GET",
            "path": "/api/x",
            "security_annotations": [
                {"name": "RequireLogin", "args": "", "level": "class", "line": 10},
                {"name": "PreAuthorize", "args": "permitAll()", "level": "method", "line": 20},
            ],
        }
        inv = _base_inventory(
            auth_annotations=[
                {
                    "annotation_names": ["RequireLogin"],
                    "enforced_by": "Aspect",
                    "is_effective": True,
                    "ineffective_reason": "",
                    "evidence": {},
                },
                {
                    "annotation_names": ["PreAuthorize"],
                    "enforced_by": "Spring",
                    "is_effective": False,
                    "ineffective_reason": "表达式恒真 permitAll()",
                    "evidence": {},
                },
            ]
        )
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "unauth"
        assert d.fake_lock is True
        assert d.evidence["annotation"] == "PreAuthorize"
        assert d.evidence["level"] == "method"


class TestUnknownFallback:
    def test_no_rules_hit(self):
        ep = {"http_method": "GET", "path": "/misc/foo", "security_annotations": []}
        d = decide_endpoint_auth(ep, _base_inventory())
        assert d.auth_status == "unauth"
        assert d.confident is False


class TestClassifyEndpoints:
    def test_batch_classify(self):
        eps = [
            {"http_method": "GET", "path": "/api/a", "security_annotations": []},
            {"http_method": "GET", "path": "/login", "security_annotations": []},
        ]
        inv = _url_coverage_inventory(protect=["/api/**"], whitelist=["/login"])
        results = classify_endpoints(eps, inv)
        assert len(results) == 2
        assert results[0][1].auth_status == "auth"
        assert results[1][1].auth_status == "unauth"


class TestApplyDecisionToEndpoint:
    def test_confident_writes_back(self):
        ep = EndpointData(http_method="GET", path="/api/x", auth_status="unknown")
        decision = AuthDecision(
            auth_status="auth",
            auth_type="注解",
            matched_by="方法级有效鉴权注解 PreAuthorize",
            evidence={"annotation": "PreAuthorize"},
            confident=True,
        )
        apply_decision_to_endpoint(ep, decision)
        assert ep.auth_status == "auth"
        assert ep.auth_type == "注解"
        assert ep.auth_evidence["matched_by"] == decision.matched_by
        assert ep.auth_evidence["confidence"] == "high"

    def test_unknown_does_not_modify(self):
        ep = EndpointData(
            http_method="GET",
            path="/api/x",
            auth_status="unauth",
            auth_type="",
            auth_evidence={"existing": True},
        )
        decision = AuthDecision(
            auth_status="unauth",
            auth_type="",
            matched_by="无确定性规则命中,默认无鉴权",
            evidence={},
            confident=False,
        )
        apply_decision_to_endpoint(ep, decision)
        assert ep.auth_status == "unauth"
        assert ep.auth_type == ""
        assert ep.auth_evidence == {"existing": True}

    def test_fake_lock_evidence_preserved(self):
        ep = EndpointData(http_method="GET", path="/api/x")
        decision = AuthDecision(
            auth_status="unauth",
            auth_type="假锁",
            matched_by="方法级无效鉴权注解 PreAuthorize",
            evidence={"annotation": "PreAuthorize"},
            fake_lock=True,
            fake_lock_reason="method_security_enabled=false",
            confident=True,
        )
        apply_decision_to_endpoint(ep, decision)
        assert ep.auth_status == "unauth"
        assert ep.auth_evidence["fake_lock"] is True
        assert ep.auth_evidence["fake_lock_reason"] == "method_security_enabled=false"


class TestFeatureFlag:
    def test_auth_rule_engine_enabled_by_default(self, monkeypatch):
        monkeypatch.delenv("AGENT_AUTH_RULE_ENGINE_ENABLED", raising=False)
        reload_config()
        assert get_config().auth_rule_engine_enabled is True

    def test_auth_rule_engine_can_disable_via_env(self, monkeypatch):
        monkeypatch.setenv("AGENT_AUTH_RULE_ENGINE_ENABLED", "false")
        reload_config()
        assert get_config().auth_rule_engine_enabled is False
        monkeypatch.delenv("AGENT_AUTH_RULE_ENGINE_ENABLED", raising=False)
        reload_config()
# ── Fix B: 模式归一化测试 ──


class TestNormalizePattern:
    def test_plain_path_no_method(self):
        from agents.auth_rule_engine import _normalize_pattern
        assert _normalize_pattern("/api/**") == ("", "/api/**")

    def test_method_prefix(self):
        from agents.auth_rule_engine import _normalize_pattern
        assert _normalize_pattern("GET:/api/**") == ("GET", "/api/**")
        assert _normalize_pattern("POST:/files") == ("POST", "/files")

    def test_method_prefix_with_spaces(self):
        from agents.auth_rule_engine import _normalize_pattern
        assert _normalize_pattern("GET : /api/users") == ("GET", "/api/users")

    def test_missing_leading_slash(self):
        from agents.auth_rule_engine import _normalize_pattern
        assert _normalize_pattern("fonts/**") == ("", "/fonts/**")
        assert _normalize_pattern("css/style.css") == ("", "/css/style.css")

    def test_structured_dict(self):
        from agents.auth_rule_engine import _normalize_pattern
        assert _normalize_pattern({"method": "GET", "path": "/api/**"}) == ("GET", "/api/**")
        assert _normalize_pattern({"method": "post", "path": "/files"}) == ("POST", "/files")

    def test_structured_dict_with_http_method_key(self):
        from agents.auth_rule_engine import _normalize_pattern
        assert _normalize_pattern({"http_method": "DELETE", "path": "/items"}) == ("DELETE", "/items")

    def test_none_and_empty(self):
        from agents.auth_rule_engine import _normalize_pattern
        assert _normalize_pattern(None) is None
        assert _normalize_pattern("") is None
        assert _normalize_pattern("   ") is None

    def test_structured_dict_empty_path(self):
        from agents.auth_rule_engine import _normalize_pattern
        assert _normalize_pattern({"method": "GET", "path": ""}) is None


class TestMethodMatches:
    def test_empty_pattern_matches_all(self):
        from agents.auth_rule_engine import _method_matches
        assert _method_matches("GET", "") is True
        assert _method_matches("POST", "") is True

    def test_exact_match(self):
        from agents.auth_rule_engine import _method_matches
        assert _method_matches("GET", "GET") is True
        assert _method_matches("get", "GET") is True
        assert _method_matches("GET", "get") is True

    def test_mismatch(self):
        from agents.auth_rule_engine import _method_matches
        assert _method_matches("POST", "GET") is False


class TestNormalizedUrlMatching:
    """验证归一化后在 decide_endpoint_auth 中生效。"""

    def test_method_prefix_protect_matches(self):
        """GET:/api/** 应命中 GET /api/users。"""
        ep = {"http_method": "GET", "path": "/api/users", "security_annotations": []}
        inv = _url_coverage_inventory(protect=["GET:/api/**"])
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "auth"
        assert d.confident is True

    def test_method_prefix_protect_not_matching_different_method(self):
        """GET:/api/** 不应命中 POST /api/users。"""
        ep = {"http_method": "POST", "path": "/api/users", "security_annotations": []}
        inv = _url_coverage_inventory(protect=["GET:/api/**"])
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "unauth"
        assert d.confident is False

    def test_missing_leading_slash_whitelist(self):
        """fonts/** (缺前导 /) 应命中 /fonts/style.css。"""
        ep = {"http_method": "GET", "path": "/fonts/style.css", "security_annotations": []}
        inv = _url_coverage_inventory(whitelist=["fonts/**"])
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "unauth"
        assert d.confident is True

    def test_structured_dict_protect(self):
        """结构化 {"method":"GET","path":"/api/**"} 应正常匹配。"""
        ep = {"http_method": "GET", "path": "/api/data", "security_annotations": []}
        inv = _url_coverage_inventory(
            protect=[{"method": "GET", "path": "/api/**"}]
        )
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "auth"
        assert d.confident is True

    def test_mixed_format_patterns(self):
        """同一机制内混用纯字符串和结构化格式。"""
        ep = {"http_method": "POST", "path": "/files", "security_annotations": []}
        inv = _url_coverage_inventory(
            whitelist=["GET:/login", {"method": "POST", "path": "/files"}],
            protect=["/api/**"],
        )
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "unauth"
        assert d.confident is True


# ── Fix A: 具体度排序 + 冲突转 unknown 测试 ──


class TestSpecificity:
    def test_exact_path_most_specific(self):
        from agents.auth_rule_engine import _specificity
        assert _specificity("/registration") > _specificity("/**")
        assert _specificity("/registration") > _specificity("/css/**")

    def test_double_star_less_specific_than_single(self):
        from agents.auth_rule_engine import _specificity
        assert _specificity("/api/*") > _specificity("/api/**")

    def test_more_chars_more_specific(self):
        from agents.auth_rule_engine import _specificity
        assert _specificity("/api/users") > _specificity("/api/u")


class TestMultiMechanismCrossContamination:
    """WebGoat 场景:两套 Spring Security 都保护 /**,但白名单不同。"""

    def _webgoat_inventory(self):
        """两套机制:WebGoat 保护 /** 白名单 /registration;WebWolf 保护 /** 无白名单。"""
        return {
            "auth_methods_found": [],
            "auth_annotations": [],
            "method_security_enabled": False,
            "url_coverage": [
                {
                    "mechanism": "WebGoat-Security",
                    "protect_patterns": ["/**"],
                    "whitelist_patterns": ["/registration", "/login.mvc"],
                    "is_effective": True,
                    "evidence": {"file": "WebGoatSecurityConfig.java", "line": 30},
                },
                {
                    "mechanism": "WebWolf-Security",
                    "protect_patterns": ["/**"],
                    "whitelist_patterns": [],
                    "is_effective": True,
                    "evidence": {"file": "WebWolfSecurityConfig.java", "line": 25},
                },
            ],
        }

    def test_whitelist_path_not_polluted_by_other_mechanism(self):
        """/registration 被 WebGoat 白名单命中,不应被 WebWolf 的 /** 判为 auth。"""
        ep = {"http_method": "GET", "path": "/registration", "security_annotations": []}
        d = decide_endpoint_auth(ep, self._webgoat_inventory())
        assert d.auth_status == "unauth"
        assert d.confident is True

    def test_login_mvc_whitelist(self):
        ep = {"http_method": "GET", "path": "/login.mvc", "security_annotations": []}
        d = decide_endpoint_auth(ep, self._webgoat_inventory())
        assert d.auth_status == "unauth"
        assert d.confident is True

    def test_lesson_endpoint_consistent_auth(self):
        """两套 /** 都是 auth,一致 -> confident auth,不进 LLM。"""
        ep = {"http_method": "GET", "path": "/WebGoat/lesson", "security_annotations": []}
        d = decide_endpoint_auth(ep, self._webgoat_inventory())
        assert d.auth_status == "auth"
        assert d.confident is True

    def test_unrelated_path_still_auth(self):
        """未被任何白名单命中的路径 -> 两套 /** 一致 auth。"""
        ep = {"http_method": "POST", "path": "/api/data", "security_annotations": []}
        d = decide_endpoint_auth(ep, self._webgoat_inventory())
        assert d.auth_status == "auth"
        assert d.confident is True


class TestSpecificityConflict:
    """同具体度但结论相反 -> unknown(交 phase2b LLM)。"""

    def test_same_specificity_conflict_to_unknown(self):
        """两个机制都用 /api/** (同具体度),一个 whitelist 一个 protect -> unknown。"""
        inv = {
            "auth_methods_found": [],
            "auth_annotations": [],
            "method_security_enabled": False,
            "url_coverage": [
                {
                    "mechanism": "Mech-A",
                    "protect_patterns": ["/api/**"],
                    "whitelist_patterns": [],
                    "is_effective": True,
                },
                {
                    "mechanism": "Mech-B",
                    "protect_patterns": [],
                    "whitelist_patterns": ["/api/**"],
                    "is_effective": True,
                },
            ],
        }
        ep = {"http_method": "GET", "path": "/api/users", "security_annotations": []}
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "unauth"
        assert d.confident is False
        assert "冲突" in d.matched_by

    def test_specific_whitelist_wins_over_wildcard_protect(self):
        """精确白名单 /login 比 /** protect 更具体 -> whitelist。"""
        inv = {
            "auth_methods_found": [],
            "auth_annotations": [],
            "method_security_enabled": False,
            "url_coverage": [
                {
                    "mechanism": "Mech-A",
                    "protect_patterns": ["/**"],
                    "whitelist_patterns": [],
                    "is_effective": True,
                },
                {
                    "mechanism": "Mech-B",
                    "protect_patterns": [],
                    "whitelist_patterns": ["/login"],
                    "is_effective": True,
                },
            ],
        }
        ep = {"http_method": "GET", "path": "/login", "security_annotations": []}
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "unauth"
        assert d.confident is True

    def test_specific_protect_wins_over_wildcard_whitelist(self):
        """精确 protect /admin 比 /** whitelist 更具体 -> auth。"""
        inv = {
            "auth_methods_found": [],
            "auth_annotations": [],
            "method_security_enabled": False,
            "url_coverage": [
                {
                    "mechanism": "Mech-A",
                    "protect_patterns": ["/admin"],
                    "whitelist_patterns": [],
                    "is_effective": True,
                },
                {
                    "mechanism": "Mech-B",
                    "protect_patterns": [],
                    "whitelist_patterns": ["/**"],
                    "is_effective": True,
                },
            ],
        }
        ep = {"http_method": "GET", "path": "/admin", "security_annotations": []}
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "auth"
        assert d.confident is True


class TestSameMechanismWhitelistPriority:
    """同机制内白名单仍优先于 protect(Fix B 行为不回归)。"""

    def test_same_mechanism_whitelist_skips_protect(self):
        """同一机制:白名单 /login 命中时不产出 auth 信号 -> whitelist。"""
        inv = _url_coverage_inventory(
            protect=["/api/**", "/login"],
            whitelist=["/login"],
        )
        ep = {"http_method": "GET", "path": "/login", "security_annotations": []}
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "unauth"
        assert d.confident is True

    def test_same_mechanism_protect_when_not_whitelisted(self):
        """同一机制:未命中白名单的路径 -> protect auth。"""
        inv = _url_coverage_inventory(
            protect=["/api/**"],
            whitelist=["/api/login"],
        )
        ep = {"http_method": "GET", "path": "/api/users", "security_annotations": []}
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "auth"
        assert d.confident is True


class TestIneffectiveMechanismSkipped:
    """is_effective=false 的机制不产出信号。"""

    def test_ineffective_mechanism_ignored(self):
        inv = {
            "auth_methods_found": [],
            "auth_annotations": [],
            "method_security_enabled": False,
            "url_coverage": [
                {
                    "mechanism": "Ineffective",
                    "protect_patterns": ["/**"],
                    "whitelist_patterns": [],
                    "is_effective": False,
                },
            ],
        }
        ep = {"http_method": "GET", "path": "/api/users", "security_annotations": []}
        d = decide_endpoint_auth(ep, inv)
        assert d.auth_status == "unauth"
        assert d.confident is False


# ── S1: 证据平铺落库保全(P2)──


class TestEvidencePersistence:
    """规则引擎证据经 endpoint_to_params 序列化后不再被 pydantic 剥离。"""

    def _roundtrip(self, decision: AuthDecision) -> dict:
        ep = EndpointData(http_method="GET", path="/api/x")
        apply_decision_to_endpoint(ep, decision)
        params = endpoint_to_params("t1", ep)
        return json.loads(params["auth_evidence"])

    def test_trace_evidence_persisted(self):
        decision = AuthDecision(
            auth_status="auth",
            auth_type="源码调用鉴权-直接",
            matched_by="handler 调用强制鉴权方法 AccountClient.getLoginAccount",
            evidence={
                "source": "gitnexus_calls",
                "auth_method": "getLoginAccount",
                "auth_class": "AccountClient",
                "handler_file": "AddressApi.java",
                "handler_line": 40,
            },
            confident=True,
            source="rule_engine_trace_direct",
        )
        ev = self._roundtrip(decision)
        assert ev["decision_source"] == "rule_engine_trace_direct"
        assert ev["matched_by"]
        assert ev["trace"]["source"] == "gitnexus_calls"
        assert ev["trace"]["auth_method"] == "getLoginAccount"

    def test_url_evidence_persisted(self):
        ep = {"http_method": "GET", "path": "/api/users", "security_annotations": []}
        inv = _url_coverage_inventory(protect=["/api/**"])
        decision = decide_endpoint_auth(ep, inv)
        ev = self._roundtrip(decision)
        assert ev["decision_source"] == "rule_engine_url"
        assert ev["matched_by"]
        assert ev["trace"]["mechanism"] == "SpringSecurity"

    def test_annotation_evidence_persisted(self):
        ep = {
            "http_method": "GET",
            "path": "/api/x",
            "security_annotations": [
                {"name": "PreAuthorize", "args": "", "level": "method", "line": 15}
            ],
        }
        inv = _annotation_inventory(["PreAuthorize"], is_effective=True)
        decision = decide_endpoint_auth(ep, inv)
        ev = self._roundtrip(decision)
        assert ev["decision_source"] == "rule_engine_annotation"
        assert ev["matched_by"]
        assert ev["trace"]["annotation"] == "PreAuthorize"

    def test_auth_methods_from_decision_written(self):
        decision = AuthDecision(
            auth_status="auth",
            auth_type="源码调用鉴权-直接",
            matched_by="handler 调用强制鉴权方法 A.b",
            evidence={"source": "gitnexus_calls"},
            confident=True,
            source="rule_engine_trace_direct",
            auth_methods=[{"type": "source_call", "location": "AddressApi.java:42"}],
        )
        ep = EndpointData(http_method="GET", path="/api/x")
        apply_decision_to_endpoint(ep, decision)
        assert ep.auth_methods == [{"type": "source_call", "location": "AddressApi.java:42"}]


# ── S1: enrich 过滤 is_effective(P3)──


class TestEnrichAuthMethodsFilter:
    def _agent(self, scan: dict, endpoints: list):
        from unittest.mock import MagicMock

        from agents.arch_audit_agent import ArchAuditAgent

        agent = ArchAuditAgent(llm=MagicMock(), task_id="t1")
        agent.auth_scan = scan
        agent.endpoints = endpoints
        return agent

    def test_ineffective_mechanism_not_enriched(self):
        """is_effective=false 的 IamAuthInterceptor 不得灌入 auth 接口。"""
        scan = {
            "auth_methods_found": [
                {"type": "interceptor", "location": "IamAuthInterceptor.java:10",
                 "is_effective": False, "conclusion": "@Aspect 仅拦截注解方法"},
                {"type": "source_call", "location": "AccountClient.java:20",
                 "is_effective": True},
            ]
        }
        ep = EndpointData(http_method="GET", path="/api/x", auth_status="auth")
        agent = self._agent(scan, [ep])
        agent._enrich_auth_methods_from_scan()
        assert ep.auth_methods == [
            {"type": "source_call", "location": "AccountClient.java:20"}
        ]

    def test_all_ineffective_keeps_empty(self):
        scan = {
            "auth_methods_found": [
                {"type": "interceptor", "location": "X.java:1", "is_effective": False},
            ]
        }
        ep = EndpointData(http_method="GET", path="/api/x", auth_status="auth")
        agent = self._agent(scan, [ep])
        agent._enrich_auth_methods_from_scan()
        assert ep.auth_methods == []

    def test_existing_methods_not_overwritten(self):
        scan = {
            "auth_methods_found": [
                {"type": "jwt", "location": "F.java:1", "is_effective": True},
            ]
        }
        ep = EndpointData(
            http_method="GET", path="/api/x", auth_status="auth",
            auth_methods=[{"type": "source_call", "location": "A.java:2"}],
        )
        agent = self._agent(scan, [ep])
        agent._enrich_auth_methods_from_scan()
        assert ep.auth_methods == [{"type": "source_call", "location": "A.java:2"}]

    def test_unauth_endpoint_not_enriched(self):
        scan = {
            "auth_methods_found": [
                {"type": "jwt", "location": "F.java:1", "is_effective": True},
            ]
        }
        ep = EndpointData(http_method="GET", path="/api/x", auth_status="unauth")
        agent = self._agent(scan, [ep])
        agent._enrich_auth_methods_from_scan()
        assert ep.auth_methods == []
