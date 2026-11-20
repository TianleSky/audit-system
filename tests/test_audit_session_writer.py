"""审计会话 MD 导出单元测试。"""

from __future__ import annotations

from core.audit_session_writer import render_audit_session_markdown


def test_render_audit_session_markdown_includes_scheduler_and_agent_io():
    flow = {
        "task": {
            "repo_path": r"D:\Tools\AI\Aisast\WebGoat-2025.3",
            "status": "awaiting_review",
            "current_phase": "asset_mapping",
            "audit_mode": "full",
        },
        "endpoints_count": 12,
        "endpoints": [
            {"http_method": "GET", "path": "/api/foo", "controller": "FooCtrl", "file_path": "Foo.java"},
        ],
        "agent_runs": [
            {"agent_role": "recon", "rounds": 3, "status": "waiting", "token_usage": {}},
        ],
        "timeline": [
            {"sequence": 1, "event_type": "task_start", "agent_name": "main", "phase": None, "created_at": "2026-07-12"},
            {"sequence": 2, "event_type": "phase_start", "agent_name": "recon", "phase": "recon", "message": "开始资产测绘", "created_at": "2026-07-12"},
            {"sequence": 3, "event_type": "thinking_end", "agent_name": "recon", "phase": "recon",
             "message": "发现 12 个接口", "metadata": {"stage": "asset_mapping"}, "created_at": "2026-07-12"},
            {"sequence": 4, "event_type": "tool_call", "agent_name": "recon", "tool_name": "route_map",
             "metadata": {"stage": "asset_mapping"}, "created_at": "2026-07-12"},
            {"sequence": 5, "event_type": "task_paused", "agent_name": "main", "phase": "recon", "message": "暂停", "created_at": "2026-07-12"},
        ],
        "llm_logs": [],
    }
    md = render_audit_session_markdown(
        "task_test", flow, checkpoint="asset_mapping",
        repo_path=r"D:\Tools\AI\Aisast\WebGoat-2025.3",
    )
    assert "# 审计会话记录 — asset_mapping 阶段" in md
    assert "WebGoat-2025.3" in md
    assert "## 2. 调度器做了什么" in md
    assert "task_start" in md
    assert "task_paused" in md
    assert "## 4. 资产测绘 Agent (AssetMappingAgent)" in md
    assert "/api/foo" in md
    assert "## 5. Agent 运行记录" in md
    assert "recon" in md
    assert "route_map" in md
