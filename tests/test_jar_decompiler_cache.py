"""反编译缓存复用与 decompiled/ 虚拟沙箱路径测试。"""

import os
import time
from pathlib import Path

import pytest

import core.jar_decompiler as jd
from core.jar_decompiler import DecompileResult, read_cached_class
from core.tool_executor import TOOL_PROFILES, _tool_category, tool_timeout
from core.tools.file_tools import (
    DecompileJarTool,
    ListFilesTool,
    ReadFileTool,
    SearchCodeTool,
    _safe_resolve,
)


@pytest.fixture
def cache_root(tmp_path, monkeypatch):
    """把反编译缓存根目录重定向到 tmp_path 下。"""
    d = tmp_path / "decompiled"
    monkeypatch.setattr(jd, "_decompile_cache_dir", lambda: d)
    return d


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    (r / "App.java").write_text("class App { int projectMarker = 1; }", encoding="utf-8")
    return r


def _write(cache_root: Path, artifact: str, rel: str, content: str) -> Path:
    p = cache_root / artifact / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


# ── read_cached_class ──


class TestReadCachedClass:
    def test_no_cache_dir_returns_none(self, cache_root):
        assert read_cached_class("no-such-artifact", "SsoFilter") is None

    def test_empty_cache_returns_none(self, cache_root):
        (cache_root / "art").mkdir(parents=True)
        assert read_cached_class("art", "SsoFilter") is None

    def test_exact_match_priority_over_fuzzy(self, cache_root):
        _write(cache_root, "art", "com/a/SsoFilter.java", "class SsoFilter {}")
        _write(cache_root, "art", "com/a/MySsoFilter.java", "class MySsoFilter {}")
        out = read_cached_class("art", "SsoFilter")
        assert out is not None
        assert "class SsoFilter {}" in out
        assert "MySsoFilter" not in out

    def test_case_insensitive_exact(self, cache_root):
        _write(cache_root, "art", "com/a/SsoFilter.java", "class SsoFilter {}")
        out = read_cached_class("art", "ssofilter")
        assert out is not None and "class SsoFilter {}" in out

    def test_fuzzy_concat_multiple(self, cache_root):
        _write(cache_root, "art", "com/a/SsoFilter.java", "class SsoFilter {}")
        _write(cache_root, "art", "com/a/AuthFilter.java", "class AuthFilter {}")
        out = read_cached_class("art", "Filter")
        assert out is not None
        assert "class SsoFilter {}" in out and "class AuthFilter {}" in out
        assert out.count("// File:") == 2
        assert "// File: art/com/a/" in out


# ── DecompileJarTool class_name 分支 ──


class TestDecompileJarToolClassBranch:
    @pytest.mark.asyncio
    async def test_cache_hit_skips_cfr(self, cache_root, repo, monkeypatch):
        _write(cache_root, "aisp-iam-starter", "com/a/SsoFilter.java", "class SsoFilter {}")
        monkeypatch.setattr(jd, "find_jar", lambda a, g, v, dv=None: repo / "dep.jar")

        def _boom(*args, **kwargs):
            raise AssertionError("CFR must not be invoked on cache hit")

        monkeypatch.setattr(jd, "decompile_class", _boom)
        monkeypatch.setattr(jd, "decompile_jar", _boom)

        tool = DecompileJarTool(str(repo))
        r = await tool._execute(artifact="aisp-iam-starter", class_name="SsoFilter")
        assert r.success
        assert "Served from decompile cache" in r.data
        assert "class SsoFilter {}" in r.data

    @pytest.mark.asyncio
    async def test_cache_miss_triggers_full_decompile_then_reads(self, cache_root, repo, monkeypatch):
        monkeypatch.setattr(jd, "find_jar", lambda a, g, v, dv=None: repo / "dep.jar")

        async def _fake_full(jar_path, artifact_name):
            _write(cache_root, artifact_name, "com/a/SsoFilter.java", "class SsoFilter {}")
            return DecompileResult(
                artifact=artifact_name,
                jar_path=str(jar_path),
                output_dir=str(cache_root / artifact_name),
                file_count=1,
                files=["com/a/SsoFilter.java"],
            )

        def _boom(*args, **kwargs):
            raise AssertionError("--jarfilter fallback must not run when full decompile works")

        monkeypatch.setattr(jd, "decompile_jar", _fake_full)
        monkeypatch.setattr(jd, "decompile_class", _boom)

        tool = DecompileJarTool(str(repo))
        r = await tool._execute(artifact="aisp-iam-starter", class_name="SsoFilter")
        assert r.success
        assert "class SsoFilter {}" in r.data
        assert "Served from decompile cache" in r.data

    @pytest.mark.asyncio
    async def test_class_not_in_decompiled_output(self, cache_root, repo, monkeypatch):
        monkeypatch.setattr(jd, "find_jar", lambda a, g, v, dv=None: repo / "dep.jar")

        async def _fake_full(jar_path, artifact_name):
            _write(cache_root, artifact_name, "com/a/Other.java", "class Other {}")
            return DecompileResult(
                artifact=artifact_name,
                jar_path=str(jar_path),
                output_dir=str(cache_root / artifact_name),
                file_count=1,
                files=["com/a/Other.java"],
            )

        def _boom(*args, **kwargs):
            raise AssertionError("must not fall back to --jarfilter when decompile succeeded")

        monkeypatch.setattr(jd, "decompile_jar", _fake_full)
        monkeypatch.setattr(jd, "decompile_class", _boom)

        tool = DecompileJarTool(str(repo))
        r = await tool._execute(artifact="aisp-iam-starter", class_name="SsoFilter")
        assert not r.success
        assert "not found" in (r.error or "")
        assert "decompiled/aisp-iam-starter/com/a/Other.java" in (r.error or "")

    @pytest.mark.asyncio
    async def test_full_decompile_failure_falls_back_to_jarfilter(self, cache_root, repo, monkeypatch):
        monkeypatch.setattr(jd, "find_jar", lambda a, g, v, dv=None: repo / "dep.jar")

        async def _fail_full(jar_path, artifact_name):
            return DecompileResult(
                artifact=artifact_name,
                jar_path=str(jar_path),
                output_dir="",
                error="CFR timed out after 60s",
            )

        calls = {"n": 0}

        async def _fake_class(jar_path, class_filter):
            calls["n"] += 1
            return "class SsoFilter { /* fallback */ }"

        monkeypatch.setattr(jd, "decompile_jar", _fail_full)
        monkeypatch.setattr(jd, "decompile_class", _fake_class)

        tool = DecompileJarTool(str(repo))
        r = await tool._execute(artifact="aisp-iam-starter", class_name="SsoFilter")
        assert r.success
        assert calls["n"] == 1
        assert "class SsoFilter { /* fallback */ }" in r.data
        assert "fallback" in r.data


# ── _safe_resolve 虚拟前缀 ──


class TestSafeResolveVirtualPrefix:
    def test_virtual_path_resolves_into_cache(self, cache_root, repo):
        p = _write(cache_root, "art", "com/a/SsoFilter.java", "class SsoFilter {}")
        resolved = _safe_resolve(repo, "decompiled/art/com/a/SsoFilter.java")
        assert resolved is not None
        assert Path(resolved) == p
        assert resolved.is_file()

    def test_virtual_path_backslash_form(self, cache_root, repo):
        p = _write(cache_root, "art", "com/a/SsoFilter.java", "class SsoFilter {}")
        resolved = _safe_resolve(repo, "decompiled\\art\\com\\a\\SsoFilter.java")
        assert resolved is not None and Path(resolved) == p

    def test_virtual_root_dir(self, cache_root, repo):
        cache_root.mkdir(parents=True, exist_ok=True)
        resolved = _safe_resolve(repo, "decompiled")
        assert resolved is not None and Path(resolved) == Path(cache_root)

    def test_virtual_traversal_rejected(self, cache_root, repo):
        assert _safe_resolve(repo, "decompiled/../secret.txt") is None
        assert _safe_resolve(repo, "decompiled/art/../../outside.java") is None

    def test_absolute_path_still_rejected(self, cache_root, repo):
        assert _safe_resolve(repo, "/etc/passwd") is None

    def test_normal_project_paths_unchanged(self, cache_root, repo):
        assert _safe_resolve(repo, "App.java") == repo / "App.java"
        assert _safe_resolve(repo, "../outside.txt") is None


# ── 文件工具走 decompiled/ 虚拟路径 ──


class TestFileToolsVirtualPaths:
    @pytest.mark.asyncio
    async def test_read_file_virtual(self, cache_root, repo):
        _write(cache_root, "art", "com/a/SsoFilter.java", "class SsoFilter { void check() {} }")
        tool = ReadFileTool(str(repo))
        r = await tool._execute(path="decompiled/art/com/a/SsoFilter.java")
        assert r.success
        assert "void check()" in r.data

    @pytest.mark.asyncio
    async def test_list_files_virtual_recursive(self, cache_root, repo):
        _write(cache_root, "art", "com/a/SsoFilter.java", "class SsoFilter {}")
        tool = ListFilesTool(str(repo))
        r = await tool._execute(directory="decompiled/art", recursive=True)
        assert r.success
        assert "decompiled/art/com/a/SsoFilter.java" in r.data

    @pytest.mark.asyncio
    async def test_list_files_virtual_root(self, cache_root, repo):
        _write(cache_root, "art", "com/a/SsoFilter.java", "class SsoFilter {}")
        tool = ListFilesTool(str(repo))
        r = await tool._execute(directory="decompiled")
        assert r.success
        assert "decompiled/art/" in r.data

    @pytest.mark.asyncio
    async def test_search_code_scope_decompiled(self, cache_root, repo):
        _write(cache_root, "art", "com/a/SsoFilter.java", "class SsoFilter { int secretMarker = 1; }")
        tool = SearchCodeTool(str(repo))
        r = await tool._execute(pattern="secretMarker", scope="decompiled")
        assert r.success
        assert "decompiled/art/com/a/SsoFilter.java" in r.data

    @pytest.mark.asyncio
    async def test_search_code_default_scope_excludes_cache(self, cache_root, repo):
        _write(cache_root, "art", "com/a/SsoFilter.java", "class SsoFilter { int secretMarker = 1; }")
        tool = SearchCodeTool(str(repo))
        r = await tool._execute(pattern="secretMarker")
        assert r.success
        assert "no matches" in r.data
        # 项目内标记仍可搜到
        r2 = await tool._execute(pattern="projectMarker")
        assert "App.java" in r2.data


# ── tool_executor 类别 ──


class TestDecompileToolProfile:
    def test_decompile_category_and_timeout(self):
        assert _tool_category("decompile_jar") == "decompile"
        assert tool_timeout("decompile_jar") == 120


# ── P8 回归锁定:外层工具超时不得短于 decompile 内层配置 ──


class TestToolTimeoutRegressionLock:
    def test_decompile_jar_timeout_lock(self):
        """P8: _tool_timeout_seconds 必须 >30s 且 == max(profile, jar_decompile_timeout+15)。"""
        from core.agent_base import _tool_timeout_seconds
        from core.config import get_config

        t = _tool_timeout_seconds("decompile_jar")
        expected = max(
            float(TOOL_PROFILES["decompile"][0]),
            float(get_config().jar_decompile_timeout) + 15.0,
        )
        assert t > 30
        assert t == expected


# ── P6: 声明版本解析与 find_jar 回填 ──


GRADLE_BUILD = """
ext {
    iamVersion = '5.4.4'
}
dependencies {
    implementation 'com.x:aisp-iam-starter:${iamVersion}'
    api "com.y:common-utils:1.2.3"
}
"""

POM_XML = """<project>
  <properties>
    <sdk.version>2.0.1</sdk.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>com.z</groupId>
      <artifactId>pay-sdk</artifactId>
      <version>${sdk.version}</version>
    </dependency>
  </dependencies>
</project>
"""


class TestResolveDeclaredVersions:
    def test_gradle_with_placeholder(self, tmp_path):
        (tmp_path / "build.gradle").write_text(GRADLE_BUILD, encoding="utf-8")
        declared = jd.resolve_declared_versions(tmp_path)
        assert declared["aisp-iam-starter"] == "5.4.4"
        assert declared["common-utils"] == "1.2.3"

    def test_pom_with_properties(self, tmp_path):
        (tmp_path / "pom.xml").write_text(POM_XML, encoding="utf-8")
        declared = jd.resolve_declared_versions(tmp_path)
        assert declared["pay-sdk"] == "2.0.1"

    def test_missing_repo_returns_empty(self, tmp_path):
        assert jd.resolve_declared_versions(tmp_path / "nope") == {}


class TestFindJarDeclaredVersionBackfill:
    @pytest.fixture
    def m2(self, tmp_path, monkeypatch):
        """构造临时 Maven local repo 并替换 SEARCH_DIRS。"""
        repo = tmp_path / "m2"
        base = repo / "com" / "x" / "aisp-iam-starter"
        for ver in ("5.4.4", "5.4.0"):
            d = base / ver
            d.mkdir(parents=True)
            (d / f"aisp-iam-starter-{ver}.jar").write_bytes(b"x")
        monkeypatch.setattr(jd, "SEARCH_DIRS", [repo])
        return repo

    def test_backfill_selects_declared_not_newest_mtime(self, m2, tmp_path):
        """未传 version:声明版本回填后精确命中,干扰 jar 的 mtime 更新不影响选择。"""
        # 干扰:把旧版本 5.4.0 的 mtime 调到最新(旧逻辑会误选它)
        old = m2 / "com" / "x" / "aisp-iam-starter" / "5.4.0" / "aisp-iam-starter-5.4.0.jar"
        os.utime(old, (time.time() + 3600, time.time() + 3600))

        (tmp_path / "build.gradle").write_text(GRADLE_BUILD, encoding="utf-8")
        declared = jd.resolve_declared_versions(tmp_path)
        chosen = jd.find_jar("aisp-iam-starter", declared_versions=declared)
        assert chosen is not None
        assert chosen.name == "aisp-iam-starter-5.4.4.jar"

    def test_no_declared_falls_back_to_semver(self, m2):
        """无声明版本 → 既有 semver 兑底选最高。"""
        chosen = jd.find_jar("aisp-iam-starter")
        assert chosen is not None
        assert chosen.name == "aisp-iam-starter-5.4.4.jar"
