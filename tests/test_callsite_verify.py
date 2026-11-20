"""callsite_verify 确定性源码核验单测(S2)。"""

from __future__ import annotations

from tools.gitnexus_audit.callsite_verify import (
    NOT_CHECKED,
    SWALLOWS_EXCEPTION,
    VERIFIED_PROPAGATES,
    check_exception_propagation,
    extract_function_body,
    find_callsite,
    read_source_file,
)

JAVA_SOURCE = '''package com.x;

public class UserController {
    @GetMapping("/user")
    public Result getUser() {
        Account acc = accountClient.getLoginAccount();
        return Result.ok(acc);
    }

    @GetMapping("/other")
    public Result other() {
        return Result.ok("nothing");
    }
}
'''

# getUser 定义行号(1-based)
_GET_USER_LINE = JAVA_SOURCE.split("\n").index("    public Result getUser() {") + 1
_OTHER_LINE = JAVA_SOURCE.split("\n").index("    public Result other() {") + 1


class TestExtractFunctionBodyJava:
    def test_extract_balanced_body(self):
        body, start = extract_function_body(JAVA_SOURCE, _GET_USER_LINE, "java")
        assert body is not None
        assert "getLoginAccount" in body
        assert "other" not in body  # 不含下一个方法

    def test_extract_invalid_line(self):
        assert extract_function_body(JAVA_SOURCE, 999, "java") is None
        assert extract_function_body(JAVA_SOURCE, 0, "java") is None

    def test_string_and_comment_not_confusing_braces(self):
        src = '''
public Result f() {
    String s = "{"; // } 注释里的括号
    /* } */
    helper.check();
    return ok;
}
'''
        line = src.split("\n").index("public Result f() {") + 1
        body = extract_function_body(src, line, "java")
        assert body is not None
        assert "helper.check" in body[0]


class TestFindCallsite:
    def test_call_found_absolute_line(self):
        body, start = extract_function_body(JAVA_SOURCE, _GET_USER_LINE, "java")
        line = find_callsite(body, start, "getLoginAccount")
        expected = JAVA_SOURCE.split("\n").index(
            "        Account acc = accountClient.getLoginAccount();"
        ) + 1
        assert line == expected

    def test_call_not_in_other_method(self):
        body, start = extract_function_body(JAVA_SOURCE, _OTHER_LINE, "java")
        assert find_callsite(body, start, "getLoginAccount") is None

    def test_empty_inputs(self):
        assert find_callsite("", 1, "x") is None
        assert find_callsite("x()", 1, "") is None


SWALLOW_SOURCE = '''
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

PROPAGATE_SOURCE = '''
public class UserHelper {
    public Account requireLogin() {
        return accountClient.getLoginAccount();
    }
}
'''

RETHROW_SOURCE = '''
public class UserHelper {
    public Account requireLogin() {
        try {
            return accountClient.getLoginAccount();
        } catch (UnauthorizedException e) {
            throw new BizException("未登录", e);
        }
    }
}
'''


def _body(src: str, sig: str):
    line = src.split("\n").index(sig) + 1
    return extract_function_body(src, line, "java")


class TestCheckExceptionPropagation:
    def test_direct_call_propagates(self):
        body = _body(PROPAGATE_SOURCE, "    public Account requireLogin() {")
        assert check_exception_propagation(body[0], "getLoginAccount") == VERIFIED_PROPAGATES

    def test_swallow_returns_null(self):
        body = _body(SWALLOW_SOURCE, "    public Account getIfLogin() {")
        assert check_exception_propagation(body[0], "getLoginAccount") == SWALLOWS_EXCEPTION

    def test_catch_rethrow_propagates(self):
        body = _body(RETHROW_SOURCE, "    public Account requireLogin() {")
        assert check_exception_propagation(body[0], "getLoginAccount") == VERIFIED_PROPAGATES

    def test_no_call_not_checked(self):
        body = _body(PROPAGATE_SOURCE, "    public Account requireLogin() {")
        assert check_exception_propagation(body[0], "otherMethod") == NOT_CHECKED

    def test_empty_not_checked(self):
        assert check_exception_propagation("", "x") == NOT_CHECKED


class TestPythonExtraction:
    def test_python_function_boundary(self):
        src = '''
def check_login():
    if not session.get("uid"):
        raise Unauthorized()
    return session["uid"]

def other():
    return 1
'''
        line = src.split("\n").index("def check_login():") + 1
        body = extract_function_body(src, line, "python")
        assert body is not None
        assert "Unauthorized" in body[0]
        assert "def other" not in body[0]


class TestReadSourceFile:
    def test_relative_path_resolution(self, tmp_path):
        f = tmp_path / "src" / "A.java"
        f.parent.mkdir(parents=True)
        f.write_text("class A {}", encoding="utf-8")
        assert read_source_file(tmp_path, "src/A.java") == "class A {}"

    def test_missing_file_returns_none(self, tmp_path):
        assert read_source_file(tmp_path, "not/there.java") is None

    def test_prefix_stripping(self, tmp_path):
        f = tmp_path / "A.java"
        f.write_text("class A {}", encoding="utf-8")
        # GitNexus 可能给出带仓库名前缀的相对路径
        assert read_source_file(tmp_path, "repo-root/A.java") == "class A {}"
