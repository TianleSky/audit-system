"""M5b report_finding 确定性生成测试。"""

import json

from db.catalog import CatalogEntry
from core.report_finding import (
    _reflection_suggestion,
    build_report_finding,
)


def _catalog_with_hints():
    return CatalogEntry(
        id="sqli",
        description="SQL 注入漏洞",
        check_hints=["使用参数化查询", "校验输入类型"],
    )


def _default_business_config():
    return {
        "is_public": None,
        "gateway_auth": "unknown",
        "project_type": "tob",
    }


def _base_vuln(**overrides):
    vuln = {
        "id": "v-001",
        "endpoint_id": 1,
        "vuln_type": "sqli",
        "severity": "high",
        "final_severity": "high",
        "status": "confirmed",
        "evidence_grade": "complete",
        "sensitive_data_impact": False,
        "evidence": [
            {
                "sink_key": "jdbc.execute",
                "file_path": "Dao.java",
                "line": 23,
                "taint_flow": "id->exec",
            }
        ],
    }
    vuln.update(overrides)
    return vuln


def _base_endpoint():
    return {
        "id": 1,
        "http_method": "DELETE",
        "path": "/api/user/{id}",
        "controller": "UserController",
        "function_name": "delete",
    }


class TestBuildReportFinding:
    def test_push_fix_ready_with_complete_evidence(self):
        vuln = _base_vuln(
            reflection_feedback={"suggestion": "改用 PreparedStatement"},
        )
        result = build_report_finding(
            vuln, _base_endpoint(), _catalog_with_hints(), _default_business_config()
        )

        assert result["push_fix_ready"] is True
        assert result["business_risk_score"] == 75
        assert result["business_risk_level"] == "high"
        assert result["repair_priority"] == "P1"
        assert result["recommended_fix"] == "改用 PreparedStatement"
        assert result["business_impact_summary"] == "改用 PreparedStatement"
        assert result["affected_business_scope"] == (
            "DELETE /api/user/{id} (UserController.delete)"
        )
        assert len(result["evidence_refs"]) == 1
        assert result["evidence_refs"][0]["sink"] == "jdbc.execute"

    def test_recommended_fix_prefers_audit_fix_suggestion(self):
        vuln = _base_vuln(
            fix_suggestion="使用 PreparedStatement 参数绑定",
            reflection_feedback={"suggestion": "复审建议"},
        )
        result = build_report_finding(
            vuln, _base_endpoint(), _catalog_with_hints(), _default_business_config()
        )

        assert result["recommended_fix"] == "使用 PreparedStatement 参数绑定"

    def test_push_fix_not_ready_incomplete_evidence_grade(self):
        vuln = _base_vuln(evidence_grade="partial")
        result = build_report_finding(
            vuln, _base_endpoint(), _catalog_with_hints(), _default_business_config()
        )

        assert result["push_fix_ready"] is False
        assert "evidence_grade=complete" in result["push_fix_reason"]
        assert result["recommended_fix"] == "使用参数化查询；校验输入类型"

    def test_sensitive_data_impact_boosts_score(self):
        vuln = _base_vuln(sensitive_data_impact=True)
        result = build_report_finding(
            vuln, _base_endpoint(), _catalog_with_hints(), _default_business_config()
        )

        assert result["business_risk_score"] == 85
        assert result["repair_priority"] == "P0"
        assert "涉及敏感数据" in result["business_impact_summary"]

    def test_push_fix_ready_unchanged_with_business_config(self):
        vuln = _base_vuln(
            reflection_feedback={"suggestion": "改用 PreparedStatement"},
        )
        baseline = build_report_finding(vuln, _base_endpoint(), _catalog_with_hints())
        high_exposure = build_report_finding(
            vuln,
            {**_base_endpoint(), "auth_effective": False},
            _catalog_with_hints(),
            {
                "is_public": True,
                "gateway_auth": "unauthenticated",
                "project_type": "toc",
            },
        )

        assert baseline["push_fix_ready"] is True
        assert high_exposure["push_fix_ready"] is True
        assert baseline["push_fix_reason"] == high_exposure["push_fix_reason"]


class TestBusinessRiskScoreMatrix:
    def test_high_exposure_scores_higher_than_internal_authenticated(self):
        vuln = _base_vuln()
        catalog = _catalog_with_hints()

        high_exposure_endpoint = {
            **_base_endpoint(),
            "auth_effective": False,
        }
        internal_endpoint = {
            **_base_endpoint(),
            "auth_effective": True,
            "auth_bypass_risk": False,
            "auth_status": "authenticated",
        }

        high_exposure_config = {
            "is_public": True,
            "gateway_auth": "unauthenticated",
            "project_type": "toc",
        }
        internal_config = {
            "is_public": False,
            "gateway_auth": "authenticated",
            "project_type": "tob",
        }

        high_result = build_report_finding(
            vuln, high_exposure_endpoint, catalog, high_exposure_config
        )
        internal_result = build_report_finding(
            vuln, internal_endpoint, catalog, internal_config
        )

        assert high_result["business_risk_score"] > internal_result["business_risk_score"]
        priority_order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
        assert (
            priority_order[high_result["repair_priority"]]
            <= priority_order[internal_result["repair_priority"]]
        )
        assert high_result["business_risk_level"] == "high"
        assert internal_result["business_risk_level"] == "high"

        assert high_result["business_risk_score"] == 100
        assert internal_result["business_risk_score"] == 60
        assert high_result["repair_priority"] == "P0"
        assert internal_result["repair_priority"] == "P2"


class TestReflectionSuggestion:
    def test_from_dict(self):
        vuln = {"reflection_feedback": {"suggestion": "修复建议A"}}
        assert _reflection_suggestion(vuln) == "修复建议A"

    def test_from_json_string(self):
        vuln = {"reflection_feedback": json.dumps({"suggestion": "修复建议B"})}
        assert _reflection_suggestion(vuln) == "修复建议B"

    def test_invalid_returns_empty(self):
        assert _reflection_suggestion({"reflection_feedback": "not-json"}) == ""
        assert _reflection_suggestion({}) == ""
