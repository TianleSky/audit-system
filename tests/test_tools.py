"""M6 工具系统测试。"""

import asyncio
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from core.tool_executor import (
    ToolExecutor,
    ToolResult,
    _tool_category,
    tool_timeout,
    all_tools,
    gitnexus_tools,
    code_io_tools,
    skill_tools,
)
from core import skill_loader
from core.skill_loader import (
    SkillEntry,
    SkillRegistry,
    scan_skills,
    match_skills,
    inject_initial_skills,
    split_skill_content,
    get_authority_hint,
    format_pending_skills_hint,
)


@pytest.fixture
def enable_all_skills(monkeypatch):
    """强制打开 skill 全局及逐个开关(默认关闭),供依赖匹配/搜索的用例使用。"""
    monkeypatch.setattr(skill_loader, "is_skills_enabled", lambda: True)
    monkeypatch.setattr(skill_loader, "is_skill_enabled", lambda name: True)
    import tools.mcp_servers.skill_mcp as skmcp
    monkeypatch.setattr(skmcp, "is_skill_enabled", lambda name: True)


# ── tool_executor.py ──

class TestToolCategory:
    def test_gitnexus_category(self):
        assert _tool_category("context") == "gitnexus"
        assert _tool_category("cypher") == "gitnexus"
        assert _tool_category("gitnexus_query") == "gitnexus"

    def test_code_io_category(self):
        assert _tool_category("read_file") == "code_io"
        assert _tool_category("search_code") == "code_io"

    def test_skill_category(self):
        assert _tool_category("skill_load") == "skill"
        assert _tool_category("skill_search") == "skill"

    def test_timeout_values(self):
        assert tool_timeout("context") == 30
        assert tool_timeout("read_file") == 30
        assert tool_timeout("skill_load") == 5


class TestToolExecutor:
    @pytest.mark.asyncio
    async def test_success(self):
        async def good_tool(name, inp):
            return "result"
        ex = ToolExecutor()
        r = await ex.execute("read_file", "{}", good_tool)
        assert r.success and r.output == "result"

    @pytest.mark.asyncio
    async def test_timeout_returns_error_string(self):
        async def slow_tool(name, inp):
            await asyncio.sleep(20)
            return "late"
        ex = ToolExecutor()
        # 用 monkeypatch 把 skill 类别超时改到极短来触发超时分支
        import core.tool_executor as te
        orig = te.TOOL_PROFILES["skill"]
        te.TOOL_PROFILES["skill"] = (0.1, 0, 1.0)
        try:
            r = await ex.execute("skill_load", "{}", slow_tool)
            assert not r.success
            assert "超时" in r.output or "失败" in r.output
        finally:
            te.TOOL_PROFILES["skill"] = orig

    @pytest.mark.asyncio
    async def test_no_tool_func(self):
        ex = ToolExecutor()
        r = await ex.execute("read_file", "{}", None)
        assert not r.success
        assert "未提供" in r.output

    @pytest.mark.asyncio
    async def test_retry_then_succeed(self):
        calls = {"n": 0}

        async def flaky(name, inp):
            calls["n"] += 1
            if calls["n"] < 2:
                raise RuntimeError("transient")
            return "ok"
        ex = ToolExecutor()
        # code_io 重试 2 次
        r = await ex.execute("read_file", "{}", flaky)
        assert r.success and r.output == "ok"
        assert calls["n"] == 2


class TestToolDefinitions:
    def test_gitnexus_tools(self):
        tools = gitnexus_tools()
        names = [t["name"] for t in tools]
        assert "context" in names and "cypher" in names and "query" in names

    def test_code_io_tools(self):
        tools = code_io_tools()
        names = [t["name"] for t in tools]
        assert "read_file" in names and "search_code" in names

    def test_skill_tools(self):
        tools = skill_tools()
        names = [t["name"] for t in tools]
        assert "skill_load" in names and "skill_search" in names

    def test_all_tools(self):
        tools = all_tools()
        assert len(tools) >= 8


# ── skill_loader.py ──

class TestSkillLoader:
    def test_scan_seed_skills(self):
        reg = scan_skills(Path("data/seeds/skills"))
        assert reg.count >= 2
        assert "sqli-jdbc" in reg.skills
        assert "idor-rest-api" in reg.skills

    def test_parse_frontmatter(self):
        reg = scan_skills(Path("data/seeds/skills"))
        sqli = reg.skills["sqli-jdbc"]
        assert sqli.vuln_types == ["sqli"]
        assert sqli.languages == ["java"]
        assert sqli.authority == "expert"
        assert sqli.priority == 10
        assert len(sqli.body) > 0

    def test_missing_dir_returns_empty(self, tmp_path):
        reg = scan_skills(tmp_path / "nope")
        assert reg.count == 0
        assert reg.errors

    def test_match_skills_by_type(self, enable_all_skills):
        import core.skill_loader as mod
        reg = scan_skills(Path("data/seeds/skills"))
        mod._registry = reg  # 注入单例
        try:
            matched = match_skills(["sqli"], "java", [])
            names = [s.name for s in matched]
            assert "sqli-jdbc" in names
            # idor 不匹配 sqli
            assert "idor-rest-api" not in names
        finally:
            mod._registry = None

    def test_match_skills_frameworks_filter(self, tmp_path, enable_all_skills):
        # 造一个有 frameworks 限制的 skill
        skill_dir = tmp_path / "skills" / "auth-spring"
        skill_dir.mkdir(parents=True)
        (skill_dir / "SKILL.md").write_text(
            "---\nname: auth-spring\nvuln_types: [auth_bypass]\n"
            "languages: [java]\nframeworks: [spring]\npriority: 9\n"
            "metadata:\n  authority: expert\n---\nbody", encoding="utf-8"
        )
        import core.skill_loader as mod
        reg = scan_skills(tmp_path / "skills")
        mod._registry = reg
        try:
            # tech_stack 含 spring → 匹配
            matched = match_skills(["auth_bypass"], "java", ["spring", "jwt"])
            assert any(s.name == "auth-spring" for s in matched)
            # tech_stack 不含 spring → 不匹配
            matched2 = match_skills(["auth_bypass"], "java", ["shiro"])
            assert not any(s.name == "auth-spring" for s in matched2)
        finally:
            mod._registry = None

    def test_priority_sort(self, enable_all_skills):
        import core.skill_loader as mod
        reg = scan_skills(Path("data/seeds/skills"))
        mod._registry = reg
        try:
            matched = match_skills(["sqli", "idor"], "java", [])
            # sqli-jdbc priority=10 在 idor-rest-api priority=8 前
            if len(matched) >= 2:
                assert matched[0].priority >= matched[1].priority
        finally:
            mod._registry = None


class TestSkillInjection:
    def test_split_content_with_checklist(self):
        body = "## Phase 1\n内容\n## 最低必测自检\n| # | 项 |\n| 1 | a |"
        main, checklist = split_skill_content(body)
        assert "Phase 1" in main
        assert "最低必测自检" in checklist
        assert "Phase 1" not in checklist

    def test_split_no_checklist(self):
        main, checklist = split_skill_content("just body no checklist")
        assert main == "just body no checklist"
        assert checklist == ""

    def test_authority_hint(self):
        assert "严格" in get_authority_hint("expert")
        assert "参考" in get_authority_hint("reference")
        assert get_authority_hint("") == ""

    def test_inject_initial_max_two(self):
        # 造 3 个 skill
        skills = [
            SkillEntry(name=f"s{i}", path=Path(f"/x/s{i}/SKILL.md"),
                       vuln_types=["sqli"], priority=10 - i,
                       body=f"body {i}", authority="expert")
            for i in range(3)
        ]
        injected, pending = inject_initial_skills(skills, config_max_initial=2)
        assert len(injected) == 2
        assert len(pending) == 1
        assert injected[0].name == "s0"  # priority 最高

    def test_inject_truncates_long_body(self):
        long_body = "x" * 20000
        skills = [SkillEntry(name="big", path=Path("/x/"),
                             vuln_types=["sqli"], priority=5, body=long_body)]
        injected, _ = inject_initial_skills(skills)
        assert len(injected) == 1
        assert "已截断" in injected[0].content

    def test_inject_preserves_checklist(self):
        body = "## Phase 1\n内容\n\n## 最低必测自检\n| 1 | 检查拼接 |"
        skills = [SkillEntry(name="s", path=Path("/x/"),
                             vuln_types=["sqli"], priority=5, body=body, authority="expert")]
        injected, _ = inject_initial_skills(skills)
        assert "最低必测自检" in injected[0].content

    def test_format_pending_hint(self):
        pending = [SkillEntry(name="s1", description="desc one", path=Path("/x/"))]
        hint = format_pending_skills_hint(pending)
        assert "s1" in hint and "skill_load" in hint

    def test_format_pending_empty(self):
        assert format_pending_skills_hint([]) == ""


# ── skill_mcp / code_io_mcp(异步函数直测)──

class TestSkillMCP:
    @pytest.mark.asyncio
    async def test_skill_search_finds(self, enable_all_skills):
        import core.skill_loader as mod
        reg = scan_skills(Path("data/seeds/skills"))
        mod._registry = reg
        from tools.mcp_servers.skill_mcp import skill_search
        try:
            result = await skill_search("sqli")
            assert "sqli-jdbc" in result
        finally:
            mod._registry = None

    @pytest.mark.asyncio
    async def test_skill_load_main(self):
        import core.skill_loader as mod
        reg = scan_skills(Path("data/seeds/skills"))
        mod._registry = reg
        from tools.mcp_servers.skill_mcp import skill_load
        try:
            result = await skill_load("sqli-jdbc")
            assert "SQL 注入" in result or "sqli" in result.lower()
        finally:
            mod._registry = None

    @pytest.mark.asyncio
    async def test_skill_load_not_found(self):
        import core.skill_loader as mod
        mod._registry = scan_skills(Path("data/seeds/skills"))
        from tools.mcp_servers.skill_mcp import skill_load
        try:
            result = await skill_load("nonexistent")
            assert "未找到" in result
        finally:
            mod._registry = None


class TestCodeIOMCP:
    @pytest.mark.asyncio
    async def test_read_file(self, tmp_path):
        from tools.mcp_servers.code_io_mcp import read_file
        f = tmp_path / "test.java"
        f.write_text("class A { }")
        result = await read_file(str(f))
        assert "class A" in result

    @pytest.mark.asyncio
    async def test_read_file_missing(self):
        from tools.mcp_servers.code_io_mcp import read_file
        result = await read_file("/nonexistent/path.java")
        assert "不存在" in result

    @pytest.mark.asyncio
    async def test_read_file_line_range(self, tmp_path):
        from tools.mcp_servers.code_io_mcp import read_file
        f = tmp_path / "lines.txt"
        f.write_text("line1\nline2\nline3\nline4")
        result = await read_file(str(f), start_line=2, end_line=3)
        assert "line2" in result and "line3" in result
        assert "line1" not in result

    @pytest.mark.asyncio
    async def test_search_code(self, tmp_path):
        from tools.mcp_servers.code_io_mcp import search_code
        (tmp_path / "A.java").write_text("executeQuery here")
        (tmp_path / "B.java").write_text("nothing")
        result = await search_code("executeQuery", str(tmp_path), "java")
        assert "A.java" in result
        assert "B.java" not in result