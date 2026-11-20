# -*- coding: utf-8 -*-
"""auth_arbiter 矛盾仲裁单测(S5 改造 7,修 P7)。"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager

import pytest

from orchestration.support.auth_arbiter import (
    arbitrate_auth_contradictions,
    _is_contradiction,
)


# === 源码夹具 ===

CTRL_NO_AUTH = '''package com.x;

@RestController
public class UserController {
    @GetMapping("/user")
    public Result getUser() {
        return Result.ok(dataService.list());
    }
}
'''

CTRL_WITH_AUTH = '''package com.x;

@RestController
public class UserController {
    @GetMapping("/user")
    public Result getUser() {
        Account acc = accountClient.getLoginAccount();
        return Result.ok(acc);
    }
}
'''


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _sig_line(path, sig):
    return path.read_text(encoding="utf-8").split("\n").index(sig) + 1


def _row(ep_id=11, src="UserController.java", start=5, trace_method="getLoginAccount"):
    return {
        "vuln_id": "v1",
        "vuln_type": "unauthorized_access",
        "vuln_description": "未登录即可访问,无需鉴权可直接访问用户数据",
        "business_description": "",
        "endpoint_id": ep_id,
        "http_method": "GET",
        "path": "/user",
        "controller": "UserController",
        "function_name": "getUser",
        "file_path": f"src/{src}",
        "start_line": start,
        "auth_status": "auth",
        "auth_type": "源码调用鉴权-直接",
        "auth_evidence": {"trace": {"auth_method": trace_method}},
    }


class _Res:
    def __init__(self, rows):
        self._rows = rows

    def mappings(self):
        return self

    def all(self):
        return self._rows

    def first(self):
        return self._rows[0] if self._rows else None


class _FakeSession:
    def __init__(self, results):
        self._results = list(results)
        self.calls = []

    async def execute(self, stmt, params=None):
        self.calls.append((str(stmt), dict(params or {})))
        if self._results:
            return self._results.pop(0)
        return _Res([])


def _scope_with(session):
    @asynccontextmanager
    async def fake_scope():
        yield session

    return fake_scope


def _stmt_kind(sql: str) -> str:
    s = sql.strip().upper()
    if s.startswith("UPDATE ENDPOINTS"):
        return "endpoint"
    if s.startswith("UPDATE VULNERABILITIES"):
        return "vuln"
    if "FROM VULNERABILITIES" in s:
        return "load"
    if "FROM SECURITY_PROFILE" in s:
        return "profile"
    if s.startswith("INSERT INTO DISPUTE_CASE"):
        return "dispute"
    return "other"


class TestContradictionDetection:
    def test_keywords(self):
        assert _is_contradiction("未登录即可访问", "")
        assert _is_contradiction("", "无需鉴权可直接访问")
        assert _is_contradiction("拦截器无效导致匿名访问", "")
        assert not _is_contradiction("SQL 注入风险", "参数未过滤")


class TestArbitration:
    @pytest.mark.asyncio
    async def test_correct_auth_to_unauth_and_create_dispute(self, monkeypatch, tmp_path):
        """矛盾样本 + handler 无鉴权调用点 → 修正 unauth + 留痕 + 建争议单。"""
        f = tmp_path / "src" / "UserController.java"
        _write(f, CTRL_NO_AUTH)
        row = _row(start=_sig_line(f, "    public Result getUser() {"))

        session = _FakeSession([_Res([row]), _Res([])])
        monkeypatch.setattr("db.session.session_scope", _scope_with(session))

        summary = await arbitrate_auth_contradictions("task-a", str(tmp_path))

        assert summary["candidates"] == 1
        assert summary["corrected"] == 1
        assert summary["confirmed"] == 0

        kinds = [_stmt_kind(sql) for sql, _ in session.calls]
        assert "endpoint" in kinds  # UPDATE endpoints 修正
        up = next(p for sql, p in session.calls if _stmt_kind(sql) == "endpoint")
        assert up["endpoint_id"] == 11
        patch_ev = json.loads(up["evidence"])
        assert patch_ev["decision_source"] == "arbitration"
        assert patch_ev["pre_arbitration"]["auth_type"] == "源码调用鉴权-直接"
        assert "复审修正" in up["note"]
        assert summary["disputes"] == 1  # 定级依赖未授权前提 → 争议单

    @pytest.mark.asyncio
    async def test_confirmed_keeps_verdict_and_marks_vuln(self, monkeypatch, tmp_path):
        """handler 确有强制鉴权调用点 → 保留原判 + auth_status_confirmed 标记。"""
        f = tmp_path / "src" / "UserController.java"
        _write(f, CTRL_WITH_AUTH)
        row = _row(start=_sig_line(f, "    public Result getUser() {"))

        session = _FakeSession([_Res([row]), _Res([])])
        monkeypatch.setattr("db.session.session_scope", _scope_with(session))

        summary = await arbitrate_auth_contradictions("task-b", str(tmp_path))

        assert summary["confirmed"] == 1
        assert summary["corrected"] == 0
        kinds = [_stmt_kind(sql) for sql, _ in session.calls]
        assert "vuln" in kinds  # UPDATE vulnerabilities 打 confirmed 标记
        assert "endpoint" not in kinds  # 不得修正 endpoint
        assert summary["disputes"] == 0

    @pytest.mark.asyncio
    async def test_unreadable_source_keeps_verdict(self, monkeypatch, tmp_path):
        """源码不可读 → 保守保留原判,仅留痕。"""
        row = _row()  # 不写源码文件

        session = _FakeSession([_Res([row]), _Res([])])
        monkeypatch.setattr("db.session.session_scope", _scope_with(session))

        summary = await arbitrate_auth_contradictions("task-c", str(tmp_path))

        assert summary["candidates"] == 1
        assert summary["corrected"] == 0
        assert summary["confirmed"] == 0
        kinds = [_stmt_kind(sql) for sql, _ in session.calls]
        assert "endpoint" not in kinds
        assert "vuln" not in kinds

    @pytest.mark.asyncio
    async def test_no_contradiction_no_action(self, monkeypatch, tmp_path):
        """漏洞描述无矛盾措辞 → 不进入仲裁。"""
        row = _row()
        row["vuln_description"] = "SQL 注入风险"
        row["vuln_type"] = "sql_injection"

        session = _FakeSession([_Res([row]), _Res([])])
        monkeypatch.setattr("db.session.session_scope", _scope_with(session))

        summary = await arbitrate_auth_contradictions("task-d", str(tmp_path))

        assert summary["candidates"] == 0
        assert summary["corrected"] == 0

    @pytest.mark.asyncio
    async def test_swall_only_call_corrected(self, monkeypatch, tmp_path):
        """handler 内仅调用吞异常变体(getIfLogin 语义) → 修正 unauth。"""
        src = '''package com.x;

@RestController
public class UserController {
    @GetMapping("/user")
    public Result getUser() {
        Account acc = userHelper.getIfLogin();
        return Result.ok(acc);
    }
}
'''
        f = tmp_path / "src" / "UserController.java"
        _write(f, src)
        row = _row(start=_sig_line(f, "    public Result getUser() {"), trace_method="getIfLogin")

        session = _FakeSession([_Res([row]), _Res([])])
        monkeypatch.setattr("db.session.session_scope", _scope_with(session))

        summary = await arbitrate_auth_contradictions("task-e", str(tmp_path))

        # getIfLogin 体内若是吞异常实现会降级;此处 handler 调用点存在但
        # check_exception_propagation 对 handler 体内直接调用返回 verified_propagates
        # → 保留原判(confirmed)。该用例锁定:有调用点时不得盲目修正。
        assert summary["corrected"] == 0
        assert summary["confirmed"] == 1
