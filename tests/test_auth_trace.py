"""auth_trace + 规则引擎 trace_hits 单元测试(S2/S3 改造后)。"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from tools.gitnexus_audit.auth_trace import (
    AuthTraceHit,
    trace_auth_callers,
    _methods_literal,
    _escape,
)
from agents.auth_rule_engine import classify_endpoints, decide_endpoint_auth


# === auth_trace 模块测试 ===


class TestEscapeAndLiteral:
    def test_escape_basic(self):
        assert _escape("hello") == "hello"

    def test_escape_quotes(self):
        assert _escape("it's") == "it\\'s"

    def test_escape_backslash(self):
        assert _escape("a\\b") == "a\\\\b"

    def test_methods_literal(self):
        result = _methods_literal(["getLoginAccount", "checkAuth"])
        assert result == "['getLoginAccount', 'checkAuth']"

    def test_methods_literal_empty(self):
        assert _methods_literal([]) == "[]"


class TestVendorFiltering:
    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_vendor_method_skipped(self, mock_cypher):
        """file_path 含 vendor/ 的方法应被跳过。"""
        prims = [
            {"method_name": "user", "class_name": "Guard", "file_path": "vendor/laravel/framework/src/Guard.php"},
        ]
        result = trace_auth_callers("/repo", prims, lang="php")
        assert result == []
        mock_cypher.assert_not_called()

    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_site_packages_skipped(self, mock_cypher):
        """file_path 含 site-packages/ 的方法应被跳过。"""
        prims = [
            {"method_name": "verify", "file_path": "/usr/lib/python3/site-packages/auth.py"},
        ]
        result = trace_auth_callers("/repo", prims, lang="python")
        assert result == []
        mock_cypher.assert_not_called()


class TestEmptyPrimitives:
    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_empty_list(self, mock_cypher):
        result = trace_auth_callers("/repo", [], lang="java")
        assert result == []
        mock_cypher.assert_not_called()

    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_no_method_name(self, mock_cypher):
        prims = [{"method_name": "", "class_name": "Foo"}]
        result = trace_auth_callers("/repo", prims, lang="java")
        assert result == []
        mock_cypher.assert_not_called()


# === 源码核验夹具(S2) ===


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _sig_line(path: Path, sig: str) -> int:
    return path.read_text(encoding="utf-8").split("\n").index(sig) + 1


def _is_hop1(query: str) -> bool:
    return "mid1:Method" not in query


def _is_hop2(query: str) -> bool:
    return "mid1:Method" in query and "mid2:Method" not in query


USER_CTRL = '''package com.x;

@RestController
public class UserController {
    @GetMapping("/user")
    public Result getUser() {
        Account acc = accountClient.getLoginAccount();
        return Result.ok(acc);
    }
}
'''

ORDER_CTRL = '''package com.x;

@RestController
public class OrderController {
    @PostMapping("/order")
    public Result createOrder() {
        accountClient.getLoginAccount();
        return Result.ok();
    }
}
'''


class TestJavaPreciseQuery:
    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_precise_query_with_class(self, mock_cypher, tmp_path):
        """Java + class_name → 精确查询 + 调用点核验通过。"""
        f1 = tmp_path / "src" / "UserController.java"
        f2 = tmp_path / "src" / "OrderController.java"
        _write(f1, USER_CTRL)
        _write(f2, ORDER_CTRL)

        def cypher(query, repo_path=None):
            if _is_hop1(query):
                return [
                    {"controller": "UserController", "function": "getUser",
                     "file_path": "src/UserController.java",
                     "start_line": _sig_line(f1, "    public Result getUser() {")},
                    {"controller": "OrderController", "function": "createOrder",
                     "file_path": "src/OrderController.java",
                     "start_line": _sig_line(f2, "    public Result createOrder() {")},
                ]
            return []

        mock_cypher.side_effect = cypher
        prims = [{"method_name": "getLoginAccount", "class_name": "AccountClient",
                  "is_mandatory": True, "failure_behavior": "throw"}]
        hits = trace_auth_callers(tmp_path, prims, lang="java")

        assert len(hits) == 2
        assert hits[0].controller == "UserController"
        assert hits[0].function == "getUser"
        assert hits[0].auth_method == "getLoginAccount"
        assert hits[0].auth_class == "AccountClient"
        assert hits[0].is_mandatory is True
        assert hits[0].callsite_verified is True
        assert hits[0].callsite_line is not None
        assert hits[1].controller == "OrderController"

        # 验证使用了精确查询（含 class_name）
        first_query = mock_cypher.call_args_list[0][0][0]
        assert "AccountClient" in first_query
        assert "getLoginAccount" in first_query


PHP_CTRL = '''<?php
class UserController extends Controller {
    public function index() {
        $this->authService->checkLogin();
        return view("user");
    }
}
'''


class TestPHPBatchQuery:
    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_php_batch(self, mock_cypher, tmp_path):
        """PHP 无 class_name → 批量模板 + 函数边界启发式核验。"""
        f = tmp_path / "app" / "Http" / "Controllers" / "UserController.php"
        _write(f, PHP_CTRL)

        def cypher(query, repo_path=None):
            if _is_hop1(query):
                return [{
                    "controller": "UserController", "function": "index",
                    "file_path": "app/Http/Controllers/UserController.php",
                    "start_line": _sig_line(f, "    public function index() {"),
                    "auth_method": "checkLogin",
                }]
            return []

        mock_cypher.side_effect = cypher
        prims = [{"method_name": "checkLogin", "is_mandatory": True, "failure_behavior": "abort"}]
        hits = trace_auth_callers(tmp_path, prims, lang="php")

        assert len(hits) == 1
        assert hits[0].controller == "UserController"
        assert hits[0].auth_method == "checkLogin"
        assert hits[0].failure_behavior == "abort"
        assert hits[0].callsite_verified is True

        # 验证使用了 PHP 模板
        first_query = mock_cypher.call_args_list[0][0][0]
        assert "CONTAINS 'Controller'" in first_query


class TestGenericFallback:
    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_fallback_cross_match(self, mock_cypher, tmp_path):
        """语言模板失败 → generic fallback + endpoints 交叉匹配(含核验)。"""
        f = tmp_path / "src" / "UserController.java"
        src = USER_CTRL.replace("getLoginAccount", "checkAuth")
        _write(f, src)
        generic_rows = [
            {"function": "getUser", "file_path": "src/UserController.java",
             "start_line": _sig_line(f, "    public Result getUser() {"),
             "auth_method": "checkAuth"},
            {"function": "random", "file_path": "src/Random.java",
             "start_line": 10, "auth_method": "checkAuth"},
        ]
        # batch Java: 3 跳全失败 → 触发 generic fallback; generic: 3 跳成功
        mock_cypher.side_effect = [
            RuntimeError("hop1 fail"), RuntimeError("hop2 fail"), RuntimeError("hop3 fail"),
            list(generic_rows), list(generic_rows), list(generic_rows),
        ]
        prims = [{"method_name": "checkAuth", "is_mandatory": True, "failure_behavior": "throw"}]
        known_eps = [
            {"controller": "UserController", "function_name": "getUser",
             "file_path": "src/UserController.java"},
        ]
        hits = trace_auth_callers(tmp_path, prims, lang="java", known_endpoints=known_eps)

        # 只有匹配 endpoints 且核验通过的才保留
        assert len(hits) == 1
        assert hits[0].controller == "UserController"
        assert hits[0].function == "getUser"
        assert hits[0].callsite_verified is True

    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_both_fail_returns_empty(self, mock_cypher):
        """语言模板和 generic 都失败 → 返回 []。"""
        mock_cypher.side_effect = RuntimeError("all fail")
        prims = [{"method_name": "checkAuth", "is_mandatory": True}]
        known_eps = [{"controller": "X", "function_name": "y", "file_path": "x.java"}]
        hits = trace_auth_callers("/repo", prims, lang="java", known_endpoints=known_eps)
        assert hits == []


# === S2: P1/P4 核验案例 ===


LOAN_API = '''package com.x;

@RestController
public class LoanApi {
    @GetMapping("/v1-2/loans/channels")
    public Result channelsV2() {
        Account acc = userHelper.getIfLogin();
        return Result.ok(channels(acc));
    }
}
'''

USER_HELPER_SWALLOW = '''package com.x;

public class UserHelper {
    public Account getIfLogin() {
        try {
            return accountClient.getLoginAccount();
        } catch (UnauthorizedException e) {
            return null;
        }
    }
}
'''

USER_HELPER_PROPAGATE = '''package com.x;

public class UserHelper {
    public Account requireLogin() {
        return accountClient.getLoginAccount();
    }
}
'''

PASSPORT_CTRL = '''package com.x;

@RestController
public class PassportController {
    @GetMapping("/v1-0/passports/mobile/token-info")
    public Result tokenInfo() {
        return Result.ok(tokenService.getInfo());
    }

    @GetMapping("/v1-0/passports/account")
    public Result account() {
        return Result.ok(accountClient.getLoginAccount());
    }
}
'''


class TestIndirectSwallowDowngrade:
    """P1: channelsV2 → getIfLogin(吞异常) 不得被判强制鉴权。"""

    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_swallows_exception_downgrades(self, mock_cypher, tmp_path):
        loan = tmp_path / "src" / "LoanApi.java"
        helper = tmp_path / "src" / "UserHelper.java"
        _write(loan, LOAN_API)
        _write(helper, USER_HELPER_SWALLOW)

        def cypher(query, repo_path=None):
            if _is_hop2(query):
                return [{
                    "controller": "LoanApi", "function": "channelsV2",
                    "file_path": "src/LoanApi.java",
                    "start_line": _sig_line(loan, "    public Result channelsV2() {"),
                    "auth_method": "getLoginAccount",
                    "mid1_name": "getIfLogin", "mid1_file": "src/UserHelper.java",
                    "mid1_line": _sig_line(helper, "    public Account getIfLogin() {"),
                }]
            return []

        mock_cypher.side_effect = cypher
        prims = [{"method_name": "getLoginAccount", "class_name": "AccountClient",
                  "is_mandatory": True, "failure_behavior": "throw"}]
        hits = trace_auth_callers(tmp_path, prims, lang="java")

        assert len(hits) == 1
        hit = hits[0]
        assert hit.hops == 2
        assert hit.intermediate_check == "swallows_exception"
        assert hit.is_mandatory is False  # 降级,规则引擎不再判 auth
        assert hit.intermediate_methods == ["getIfLogin"]
        assert [c["function"] for c in hit.call_chain] == [
            "channelsV2", "getIfLogin", "getLoginAccount"
        ]

    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_verified_propagates_keeps_mandatory(self, mock_cypher, tmp_path):
        loan = tmp_path / "src" / "LoanApi.java"
        helper = tmp_path / "src" / "UserHelper.java"
        _write(loan, LOAN_API.replace("getIfLogin", "requireLogin"))
        _write(helper, USER_HELPER_PROPAGATE)

        def cypher(query, repo_path=None):
            if _is_hop2(query):
                return [{
                    "controller": "LoanApi", "function": "channelsV2",
                    "file_path": "src/LoanApi.java",
                    "start_line": _sig_line(loan, "    public Result channelsV2() {"),
                    "auth_method": "getLoginAccount",
                    "mid1_name": "requireLogin", "mid1_file": "src/UserHelper.java",
                    "mid1_line": _sig_line(helper, "    public Account requireLogin() {"),
                }]
            return []

        mock_cypher.side_effect = cypher
        prims = [{"method_name": "getLoginAccount", "class_name": "AccountClient",
                  "is_mandatory": True, "failure_behavior": "throw"}]
        hits = trace_auth_callers(tmp_path, prims, lang="java")

        assert len(hits) == 1
        assert hits[0].intermediate_check == "verified_propagates"
        assert hits[0].is_mandatory is True

    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_intermediate_source_missing_downgrades(self, mock_cypher, tmp_path):
        """中间方法源码不可得(外部依赖) → not_checked + 降级。"""
        loan = tmp_path / "src" / "LoanApi.java"
        _write(loan, LOAN_API)

        def cypher(query, repo_path=None):
            if _is_hop2(query):
                return [{
                    "controller": "LoanApi", "function": "channelsV2",
                    "file_path": "src/LoanApi.java",
                    "start_line": _sig_line(loan, "    public Result channelsV2() {"),
                    "auth_method": "getLoginAccount",
                    "mid1_name": "getIfLogin", "mid1_file": "external/UserHelper.java",
                    "mid1_line": 5,
                }]
            return []

        mock_cypher.side_effect = cypher
        prims = [{"method_name": "getLoginAccount", "class_name": "AccountClient",
                  "is_mandatory": True, "failure_behavior": "throw"}]
        hits = trace_auth_callers(tmp_path, prims, lang="java")

        assert len(hits) == 1
        assert hits[0].intermediate_check == "not_checked"
        assert hits[0].is_mandatory is False


class TestCallsiteMismatchDiscarded:
    """P4: tokenInfo — 调用实际在同文件邻方法 account() 内,hit 应被丢弃。"""

    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_neighbor_method_call_discarded(self, mock_cypher, tmp_path):
        f = tmp_path / "src" / "PassportController.java"
        _write(f, PASSPORT_CTRL)

        def cypher(query, repo_path=None):
            if _is_hop1(query):
                return [{
                    "controller": "PassportController", "function": "tokenInfo",
                    "file_path": "src/PassportController.java",
                    "start_line": _sig_line(f, "    public Result tokenInfo() {"),
                    "auth_method": "getLoginAccount",
                }]
            return []

        mock_cypher.side_effect = cypher
        prims = [{"method_name": "getLoginAccount", "class_name": "AccountClient",
                  "is_mandatory": True, "failure_behavior": "throw"}]
        hits = trace_auth_callers(tmp_path, prims, lang="java")
        assert hits == []

    @patch("tools.gitnexus_audit.auth_trace.run_cypher")
    def test_source_unreadable_discarded(self, mock_cypher, tmp_path):
        def cypher(query, repo_path=None):
            if _is_hop1(query):
                return [{
                    "controller": "X", "function": "y",
                    "file_path": "missing/File.java", "start_line": 10,
                    "auth_method": "checkAuth",
                }]
            return []

        mock_cypher.side_effect = cypher
        prims = [{"method_name": "checkAuth", "is_mandatory": True}]
        hits = trace_auth_callers(tmp_path, prims, lang="java")
        assert hits == []


# === S3: 规则引擎 trace 命中三分叉 ===


def _make_hit(controller="UserCtrl", function="getUser", mandatory=True, **overrides):
    defaults = dict(
        controller=controller,
        function=function,
        file_path="src/UserCtrl.java",
        start_line=42,
        auth_method="getLoginAccount",
        auth_class="AccountClient",
        is_mandatory=mandatory,
        failure_behavior="throw",
    )
    defaults.update(overrides)
    return AuthTraceHit(**defaults)


_EP = [{"http_method": "GET", "path": "/api/user",
        "controller": "UserCtrl", "function_name": "getUser"}]


class TestRuleEngineTraceBranches:
    def test_direct_verified_auth(self):
        """1 跳 + 调用点核实 → auth 源码调用鉴权-直接。"""
        hits = [_make_hit(mandatory=True, callsite_verified=True, callsite_line=44)]
        _, decision = classify_endpoints(_EP, {}, trace_hits=hits)[0]
        assert decision.auth_status == "auth"
        assert decision.confident is True
        assert decision.auth_type == "源码调用鉴权-直接"
        assert decision.source == "rule_engine_trace_direct"
        assert decision.auth_methods == [
            {"type": "source_call", "location": "src/UserCtrl.java:44"}
        ]
        assert decision.evidence["hops"] == 1

    def test_indirect_verified_auth(self):
        """间接链 + 异常传播核实 → auth 源码调用鉴权-间接。"""
        hits = [_make_hit(
            mandatory=True, hops=2,
            intermediate_check="verified_propagates",
            intermediate_methods=["requireLogin"],
            call_chain=[{"function": "getUser"}, {"function": "requireLogin"},
                        {"function": "getLoginAccount"}],
        )]
        _, decision = classify_endpoints(_EP, {}, trace_hits=hits)[0]
        assert decision.auth_status == "auth"
        assert decision.confident is True
        assert decision.auth_type == "源码调用鉴权-间接"
        assert decision.source == "rule_engine_trace_indirect"
        assert decision.auth_methods[0]["type"] == "source_call_indirect"

    def test_unverified_goes_llm_queue(self):
        """mandatory 但未核验 → confident=False 交 LLM,默认 unauth 语义。"""
        hits = [_make_hit(mandatory=True, hops=2, intermediate_check="not_checked")]
        _, decision = classify_endpoints(_EP, {}, trace_hits=hits)[0]
        assert decision.auth_status == "unauth"
        assert decision.confident is False
        assert decision.evidence["source"] == "gitnexus_calls"
        assert "未核验" in decision.matched_by

    def test_swallowed_not_mandatory_no_auth(self):
        """吞异常降级 is_mandatory=False → 不判 auth。"""
        hits = [_make_hit(mandatory=False, hops=2, intermediate_check="swallows_exception")]
        _, decision = classify_endpoints(_EP, {}, trace_hits=hits)[0]
        assert decision.auth_status == "unauth"
        assert decision.confident is False

    def test_trace_hits_none_backward_compat(self):
        """trace_hits=None 时行为与改造前完全一致。"""
        endpoints = [{"http_method": "GET", "path": "/api/user",
                      "controller": "X", "function_name": "y"}]
        pairs = classify_endpoints(endpoints, {}, trace_hits=None)
        _, decision = pairs[0]
        assert decision.auth_status == "unauth"
        assert decision.confident is False

    def test_trace_hit_no_match(self):
        """controller/function 不匹配 → 不命中。"""
        endpoints = [{"http_method": "GET", "path": "/api/other",
                      "controller": "OtherCtrl", "function_name": "other"}]
        hits = [_make_hit(controller="UserCtrl", function="getUser", callsite_verified=True)]
        pairs = classify_endpoints(endpoints, {}, trace_hits=hits)
        _, decision = pairs[0]
        assert decision.auth_status == "unauth"
        assert decision.confident is False

    def test_url_coverage_takes_priority(self):
        """URL 匹配优先于 trace hit（URL 匹配在前）。"""
        inventory = {
            "url_coverage": [{
                "mechanism": "test",
                "protect_patterns": ["/api/**"],
                "whitelist_patterns": [],
                "is_effective": True,
            }],
        }
        hits = [_make_hit(mandatory=True, callsite_verified=True)]
        pairs = classify_endpoints(_EP, inventory, trace_hits=hits)
        _, decision = pairs[0]
        # URL 匹配先命中 → auth（不是源码调用鉴权）
        assert decision.auth_status == "auth"
        assert decision.confident is True
        assert decision.auth_type == "URL规则"


# === build_auth_inventory 测试 ===


class TestBuildAuthInventory:
    def test_auth_primitives_present(self):
        from agents.recon_common import build_auth_inventory
        scan = {"auth_primitives": [{"method_name": "check"}]}
        inv = build_auth_inventory(scan)
        assert inv["auth_primitives"] == [{"method_name": "check"}]

    def test_auth_primitives_missing_defaults_empty(self):
        from agents.recon_common import build_auth_inventory
        inv = build_auth_inventory({"auth_methods_found": []})
        assert inv["auth_primitives"] == []

    def test_auth_primitives_none_defaults_empty(self):
        from agents.recon_common import build_auth_inventory
        inv = build_auth_inventory(None)
        assert inv["auth_primitives"] == []
