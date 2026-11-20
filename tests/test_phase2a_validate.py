# -*- coding: utf-8 -*-
"""validate_auth_scan 结构化校验单测(S4 改造 3,修 P5)。"""

from __future__ import annotations

import uuid

from agents.recon_common import validate_auth_scan
from core.quality_issues import get_persistence_issues


def _tid() -> str:
    return f"t-{uuid.uuid4().hex[:8]}"


class TestAuthMethodsDowngrade:
    def test_doubtful_conclusion_forced_false(self):
        tid = _tid()
        scan = {
            "auth_methods_found": [
                {
                    "type": "interceptor",
                    "location": "X.java:10",
                    "conclusion": "该拦截器疑似生效,无法确认是否覆盖全部路径",
                    "is_effective": True,
                },
                {
                    "type": "filter",
                    "location": "Y.java:20",
                    "conclusion": "已确认注册并覆盖 /api/**",
                    "is_effective": True,
                },
            ]
        }
        out = validate_auth_scan(scan, tid)
        assert out["auth_methods_found"][0]["is_effective"] is False
        assert "phase2a_validate" in out["auth_methods_found"][0]["ineffective_reason"]
        # 无存疑措辞的机制不受影响
        assert out["auth_methods_found"][1]["is_effective"] is True
        # 留痕
        issues = get_persistence_issues(tid)
        assert any(i["stage"] == "phase2a_validate" for i in issues)

    def test_doubtful_in_evidence_also_downgraded(self):
        scan = {
            "auth_methods_found": [
                {
                    "type": "middleware",
                    "conclusion": "生效",
                    "evidence": "存疑:未找到注册点",
                    "is_effective": True,
                }
            ]
        }
        out = validate_auth_scan(scan)
        assert out["auth_methods_found"][0]["is_effective"] is False


class TestUrlCoverageDowngrade:
    def test_empty_protect_patterns_forced_false(self):
        tid = _tid()
        scan = {
            "url_coverage": [
                {"mechanism": "A", "protect_patterns": [], "is_effective": True},
                {
                    "mechanism": "B",
                    "protect_patterns": [{"method": "GET", "path": "/api/**"}],
                    "is_effective": True,
                },
                {"mechanism": "C", "protect_patterns": [], "is_effective": False},
            ]
        }
        out = validate_auth_scan(scan, tid)
        assert out["url_coverage"][0]["is_effective"] is False
        assert out["url_coverage"][1]["is_effective"] is True
        assert out["url_coverage"][2]["is_effective"] is False
        issues = get_persistence_issues(tid)
        assert any(
            i["stage"] == "phase2a_validate" and "url_coverage" in i["target"]
            for i in issues
        )


class TestRobustness:
    def test_none_and_non_dict(self):
        assert validate_auth_scan(None) is None
        assert validate_auth_scan("bad") == "bad"  # type: ignore[arg-type]

    def test_malformed_items_skipped(self):
        scan = {
            "auth_methods_found": ["not-a-dict", None, {"is_effective": True}],
            "url_coverage": [{"is_effective": True}],  # 缺 protect_patterns → 降级
        }
        out = validate_auth_scan(scan)
        assert out["url_coverage"][0]["is_effective"] is False

    def test_no_task_id_no_crash(self):
        scan = {"url_coverage": [{"is_effective": True, "protect_patterns": []}]}
        out = validate_auth_scan(scan, None)
        assert out["url_coverage"][0]["is_effective"] is False
