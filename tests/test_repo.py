"""M4 代码输入管理测试。"""

import asyncio
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from core.repo_manager import (
    FileTreeNode,
    SKIP_DIRS,
    SKIP_SUFFIXES,
    SOURCE_SUFFIXES,
    build_file_tree,
    clone_repo,
    detect_language,
    file_tree_summary,
    file_tree_to_list,
    has_gitnexus_index,
    is_git_url,
    prepare_repo,
    validate_local_path,
)


class TestGitUrlDetection:
    def test_https_url(self):
        assert is_git_url("https://github.com/foo/bar.git")

    def test_ssh_url(self):
        assert is_git_url("git@github.com:foo/bar.git")

    def test_scp_style_url_with_custom_user(self):
        assert is_git_url("deploy@example.com:foo/bar.git")

    def test_scp_style_url_rejects_traversal(self):
        assert not is_git_url("deploy@example.com:../bar.git")

    def test_ssh_protocol(self):
        assert is_git_url("ssh://git@github.com/foo/bar.git")

    def test_git_protocol(self):
        assert is_git_url("git://github.com/foo/bar.git")

    def test_local_path_not_url(self):
        assert not is_git_url("/path/to/repo")
        assert not is_git_url("./relative/path")
        assert not is_git_url("")
        assert not is_git_url("C:\\Users\\repo")


class TestValidateLocalPath:
    def test_valid_dir(self, tmp_path):
        p = validate_local_path(str(tmp_path))
        assert p == tmp_path.resolve()

    def test_empty_rejected(self):
        with pytest.raises(ValueError):
            validate_local_path("")

    def test_nonexistent_rejected(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            validate_local_path(str(tmp_path / "nope"))

    def test_file_not_dir(self, tmp_path):
        f = tmp_path / "a.txt"
        f.write_text("x")
        with pytest.raises(NotADirectoryError):
            validate_local_path(str(f))

    def test_traversal_rejected(self):
        with pytest.raises(ValueError):
            validate_local_path("../../etc/passwd")


class TestFileTree:
    def test_build_tree_filters_skip_dirs(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "App.java").write_text("class App {}")
        (tmp_path / "node_modules").mkdir()
        (tmp_path / "node_modules" / "x.js").write_text("x")
        (tmp_path / "target").mkdir()
        (tmp_path / "target" / "App.class").write_bytes(b"\x00")
        tree = build_file_tree(tmp_path)
        paths = [item["path"] for item in file_tree_to_list(tree)]
        assert any("src/App.java" in p for p in paths)
        assert not any("node_modules" in p for p in paths)
        assert not any("target" in p for p in paths)

    def test_build_tree_filters_binary(self, tmp_path):
        (tmp_path / "img.png").write_bytes(b"\x89PNG")
        (tmp_path / "app.py").write_text("print(1)")
        tree = build_file_tree(tmp_path)
        names = [n.name for n in tree.children]
        assert "app.py" in names
        assert "img.png" not in names

    def test_file_tree_to_list(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.java").write_text("x")
        tree = build_file_tree(tmp_path)
        lst = file_tree_to_list(tree)
        assert any(item["name"] == "A.java" for item in lst)
        assert any(item["is_dir"] for item in lst)

    def test_file_tree_summary(self, tmp_path):
        (tmp_path / "Main.java").write_text("x")
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Util.java").write_text("x")
        tree = build_file_tree(tmp_path)
        summary = file_tree_summary(tree)
        assert "Main.java" in summary
        assert "src/" in summary
        assert "Util.java" in summary

    def test_max_entries_truncates(self, tmp_path):
        d = tmp_path / "files"
        d.mkdir()
        for i in range(300):
            (d / f"f{i}.java").write_text("x")
        tree = build_file_tree(tmp_path, max_entries=50)
        count = len(file_tree_to_list(tree))
        assert count <= 52  # 截断 + 目录节点

    def test_build_config_files_included(self, tmp_path):
        (tmp_path / "pom.xml").write_text("<project/>")
        (tmp_path / "build.gradle").write_text("apply plugin: 'java'")
        tree = build_file_tree(tmp_path)
        names = [n.name for n in tree.children]
        assert "pom.xml" in names
        assert "build.gradle" in names


class TestDetectLanguage:
    def test_java_project(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.java").write_text("x")
        (tmp_path / "src" / "B.java").write_text("x")
        (tmp_path / "main.py").write_text("x")
        assert detect_language(tmp_path) == "java"

    def test_python_project(self, tmp_path):
        (tmp_path / "a.py").write_text("x")
        (tmp_path / "b.py").write_text("x")
        assert detect_language(tmp_path) == "python"

    def test_empty_returns_unknown(self, tmp_path):
        assert detect_language(tmp_path) == "unknown"


class TestGitnexusIndex:
    def test_no_index(self, tmp_path):
        assert has_gitnexus_index(tmp_path) is False

    def test_has_index(self, tmp_path):
        (tmp_path / ".gitnexus").mkdir()
        assert has_gitnexus_index(tmp_path) is True


class TestCloneRepo:
    @pytest.mark.asyncio
    async def test_clone_rejects_non_url(self):
        with pytest.raises(ValueError):
            await clone_repo("/local/path")

    @pytest.mark.asyncio
    async def test_clone_skips_existing(self, tmp_path):
        """目录已存在且非空 → 跳过 clone。"""
        target = tmp_path / "repo"
        target.mkdir()
        (target / "existing.txt").write_text("x")
        # mock 不实际 clone,验证早返回
        with patch("core.repo_manager.subprocess.run") as mock_exec:
            result = await clone_repo("https://github.com/foo/bar.git", target_dir=target)
            assert result == target.resolve()
            mock_exec.assert_not_called()


class TestPrepareRepo:
    def test_local_repo(self, tmp_path):
        (tmp_path / "Main.java").write_text("x")
        info = prepare_repo(str(tmp_path))
        assert info.repo_type == "local"
        assert info.repo_name == tmp_path.name
        assert info.is_indexed is False
        assert info.repo_path == str(tmp_path.resolve())

    def test_local_with_index(self, tmp_path):
        (tmp_path / ".gitnexus").mkdir()
        info = prepare_repo(str(tmp_path))
        assert info.is_indexed is True

    def test_git_url_in_event_loop_raises(self, tmp_path):
        """在事件循环中调 prepare_repo(git) 应提示用 await clone_repo。"""
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:

            async def _inside_loop():
                with pytest.raises(RuntimeError, match="事件循环"):
                    prepare_repo("https://github.com/foo/bar.git")

            loop.run_until_complete(_inside_loop())
        finally:
            loop.close()
