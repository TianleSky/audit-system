"""GitNexus 索引器: CLI 注册探测与 ensure_gitnexus_index 行为。"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from core.gitnexus_indexer import (
    IndexBuildResult,
    _cli_registered_from_output,
    _should_rebuild_index,
    ensure_gitnexus_index,
    is_gitnexus_cli_registered,
    repo_label,
    resolve_gitnexus_cmd,
)


class TestRepoLabel:
    def test_windows_path(self):
        assert repo_label(r"D:\Tools\WebGoat-2025.3") == "WebGoat-2025.3"


class TestCliRegisteredFromOutput:
    def test_success(self):
        assert _cli_registered_from_output("x", "{}", "", 0) is True

    def test_not_found(self):
        err = 'Error: Repository "WebGoat-2025.3" not found. Available: sample-java'
        assert _cli_registered_from_output("WebGoat-2025.3", "", err, 1) is False


class TestShouldRebuildIndex:
    def test_finalize_error(self):
        assert _should_rebuild_index("Analysis did not finalize: registry entry") is True


class TestResolveGitnexusCmd:
    def test_from_config(self):
        from core.config import AgentConfig

        cfg = AgentConfig(gitnexus_cmd=" /usr/bin/gitnexus ")
        assert resolve_gitnexus_cmd(cfg) == "/usr/bin/gitnexus"


class TestEnsureGitnexusIndex:
    @pytest.mark.asyncio
    async def test_local_index_and_cli_registered(self, tmp_path: Path):
        (tmp_path / ".gitnexus").mkdir()
        with patch(
            "core.gitnexus_indexer.resolve_gitnexus_cmd",
            return_value="gitnexus",
        ), patch(
            "core.gitnexus_indexer.is_gitnexus_cli_registered",
            new_callable=AsyncMock,
            return_value=True,
        ):
            result = await ensure_gitnexus_index(str(tmp_path))
        assert result == IndexBuildResult(success=True, already_indexed=True)

    @pytest.mark.asyncio
    async def test_local_index_cli_missing_reregisters(self, tmp_path: Path):
        (tmp_path / ".gitnexus").mkdir()
        probe = AsyncMock(side_effect=[False, True])
        analyze = AsyncMock(return_value=(True, ""))
        with patch(
            "core.gitnexus_indexer.resolve_gitnexus_cmd",
            return_value="gitnexus",
        ), patch(
            "core.gitnexus_indexer.is_gitnexus_cli_registered",
            probe,
        ), patch(
            "core.gitnexus_indexer._analyze_with_rebuild",
            analyze,
        ):
            result = await ensure_gitnexus_index(str(tmp_path))
        assert result.success is True
        assert result.already_indexed is True
        assert result.cli_reregistered is True
        analyze.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_no_local_index_runs_analyze(self, tmp_path: Path):
        analyze = AsyncMock(return_value=(True, ""))
        with patch(
            "core.gitnexus_indexer.resolve_gitnexus_cmd",
            return_value="gitnexus",
        ), patch(
            "core.gitnexus_indexer.is_gitnexus_cli_registered",
            new_callable=AsyncMock,
            return_value=True,
        ), patch(
            "core.gitnexus_indexer._analyze_with_rebuild",
            analyze,
        ), patch(
            "core.gitnexus_indexer.has_gitnexus_index",
            side_effect=[False, True],
        ):
            result = await ensure_gitnexus_index(str(tmp_path))
        assert result.success is True
        assert result.already_indexed is False
        analyze.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_analyze_rebuilds_on_stale_index(self, tmp_path: Path):
        probe = AsyncMock(side_effect=[False, True])
        with patch(
            "core.gitnexus_indexer.resolve_gitnexus_cmd",
            return_value="gitnexus",
        ), patch(
            "core.gitnexus_indexer.is_gitnexus_cli_registered",
            probe,
        ), patch(
            "core.gitnexus_indexer._analyze_with_rebuild",
            new_callable=AsyncMock,
            return_value=(True, ""),
        ) as analyze:
            (tmp_path / ".gitnexus").mkdir()
            result = await ensure_gitnexus_index(str(tmp_path))
        assert result.success is True
        analyze.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_is_gitnexus_cli_registered_not_found(self, tmp_path: Path):
        from unittest.mock import AsyncMock

        stderr = b'Error: Repository "x" not found. Available: sample-java'

        from unittest.mock import MagicMock

        def fake_subprocess_run(*args, **kwargs):
            result = MagicMock()
            result.stdout = b""
            result.stderr = stderr
            result.returncode = 1
            return result

        with patch(
            "core.gitnexus_indexer.resolve_gitnexus_cmd",
            return_value="gitnexus",
        ), patch(
            "core.gitnexus_indexer.subprocess.run",
            side_effect=fake_subprocess_run,
        ):
            ok = await is_gitnexus_cli_registered(tmp_path)
        assert ok is False
