"""H3 持久化失败质量问题登记测试。"""

from contextlib import asynccontextmanager

import pytest

from agents.recon_common import EndpointData, persist_endpoints
from core.quality_issues import (
    _ISSUES,
    _MAX_PER_TASK,
    clear_persistence_issues,
    get_persistence_issues,
    record_persistence_issue,
)
from core.report_renderer import SEED_TEMPLATES, build_report_context, render_template


@pytest.fixture(autouse=True)
def _clear_issues():
    _ISSUES.clear()
    yield
    _ISSUES.clear()


class TestQualityIssuesRegistry:
    def test_record_get_clear(self):
        record_persistence_issue("t1", "stage_a", "target_x", "err1")
        record_persistence_issue("t1", "stage_b", "target_y", "err2")
        issues = get_persistence_issues("t1")
        assert len(issues) == 2
        assert issues[0] == {"stage": "stage_a", "target": "target_x", "error": "err1"}
        assert issues[1]["stage"] == "stage_b"
        clear_persistence_issues("t1")
        assert get_persistence_issues("t1") == []

    def test_empty_task_id_noop(self):
        record_persistence_issue(None, "s", "t", "e")
        record_persistence_issue("", "s", "t", "e")
        assert get_persistence_issues(None) == []
        assert get_persistence_issues("") == []

    def test_max_per_task_cap(self):
        for i in range(_MAX_PER_TASK + 5):
            record_persistence_issue("t_cap", "s", f"t{i}", f"e{i}")
        issues = get_persistence_issues("t_cap")
        assert len(issues) == _MAX_PER_TASK
        assert issues[0]["target"] == "t0"
        assert issues[-1]["target"] == f"t{_MAX_PER_TASK - 1}"

    def test_error_truncated(self):
        record_persistence_issue("t1", "s", "t", "x" * 600)
        assert len(get_persistence_issues("t1")[0]["error"]) == 500


class TestPersistEndpointsRecordsIssue:
    @pytest.mark.asyncio
    async def test_persist_failure_non_blocking(self, monkeypatch):
        @asynccontextmanager
        async def _boom():
            raise RuntimeError("db down")
            yield  # pragma: no cover

        monkeypatch.setattr("db.session.session_scope", _boom)
        ep = EndpointData(http_method="GET", path="/api/test")
        result = await persist_endpoints("task_x", [ep])
        assert result == {}
        issues = get_persistence_issues("task_x")
        assert len(issues) == 1
        assert issues[0]["stage"] == "persist_endpoints"
        assert "1 endpoints" in issues[0]["target"]
        assert "db down" in issues[0]["error"]


class TestReportPersistenceIssuesSection:
    def test_renders_issues_table(self):
        issues = [
            {"stage": "persist_endpoints", "target": "2 endpoints", "error": "connection refused"},
        ]
        ctx = build_report_context(
            {"repo_path": "/r", "audit_mode": "full", "project_type": "toc"},
            [],
            [],
            None,
            persistence_issues=issues,
        )
        content = render_template(SEED_TEMPLATES["default"]["body"], ctx)
        assert "持久化失败 / 质量问题" in content
        assert "persist_endpoints" in content
        assert "connection refused" in content
        assert ctx.summary["persistence_issue_count"] == 1

    def test_renders_empty_placeholder(self):
        ctx = build_report_context(
            {"repo_path": "/r", "audit_mode": "full", "project_type": "toc"},
            [],
            [],
            None,
            persistence_issues=[],
        )
        content = render_template(SEED_TEMPLATES["default"]["body"], ctx)
        assert "持久化失败 / 质量问题" in content
        assert "_无持久化失败_" in content
        assert ctx.summary["persistence_issue_count"] == 0

    def test_default_summary_has_persistence_fields(self):
        ctx = build_report_context({"repo_path": "/r"}, [], [], None)
        assert "persistence_issues" in ctx.summary
        assert "persistence_issue_count" in ctx.summary
        assert ctx.summary["persistence_issues"] == []
        assert ctx.summary["persistence_issue_count"] == 0
