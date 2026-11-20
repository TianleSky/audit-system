"""phase2a 鉴权清单提示词、组装与落库参数测试。"""

import json

from agents.arch_audit_agent import build_auth_scan_prompt
from agents.recon_common import (
    EndpointData,
    SecurityProfileData,
    build_auth_inventory,
    profile_to_params,
    security_profile_upsert_sql,
)


class TestAuthScanPrompt:
    def test_prompt_contains_new_contract(self):
        p = build_auth_scan_prompt(
            [EndpointData(http_method="GET", path="/api/x")],
            {"project_type": "toc"},
            {"spring-boot": "2.7"},
        )
        for keyword in (
            "auth_annotations",
            "url_coverage",
            "method_security_enabled",
            "auth_methods_found",
        ):
            assert keyword in p, f"缺少契约字段 {keyword}"
        assert "多机制" in p and "逐条列全" in p
        assert "is_effective" in p
        assert "protect_patterns" in p
        assert "whitelist_patterns" in p


class TestBuildAuthInventory:
    def test_full_scan(self):
        scan = {
            "auth_framework": "Spring Security",
            "auth_methods_found": [{"type": "filter", "location": "SecurityConfig.java:42"}],
            "auth_annotations": [
                {
                    "annotation_names": ["RequireLogin"],
                    "enforced_by": "LoginAspect",
                    "is_effective": True,
                }
            ],
            "url_coverage": [
                {
                    "mechanism": "SpringSecurity-JWT",
                    "protect_patterns": ["/api/**"],
                    "whitelist_patterns": ["/api/login"],
                    "is_effective": True,
                }
            ],
            "method_security_enabled": True,
        }
        inv = build_auth_inventory(scan)
        assert len(inv["auth_methods_found"]) == 1
        assert inv["auth_annotations"][0]["annotation_names"] == ["RequireLogin"]
        assert inv["url_coverage"][0]["protect_patterns"] == ["/api/**"]
        assert inv["method_security_enabled"] is True

    def test_missing_fields_fallback(self):
        inv = build_auth_inventory({"auth_framework": "none"})
        assert inv["auth_methods_found"] == []
        assert inv["auth_annotations"] == []
        assert inv["url_coverage"] == []
        assert inv["method_security_enabled"] is False

    def test_none_scan(self):
        inv = build_auth_inventory(None)
        assert inv == {
            "auth_methods_found": [],
            "auth_annotations": [],
            "url_coverage": [],
            "method_security_enabled": False,
            "auth_primitives": [],
        }


class TestProfileToParamsAuthMethods:
    def test_auth_methods_serialized(self):
        sp = SecurityProfileData(
            auth_framework="Spring Security",
            auth_methods={
                "auth_methods_found": [{"type": "filter"}],
                "auth_annotations": [],
                "url_coverage": [],
                "method_security_enabled": False,
            },
        )
        params = profile_to_params("task_1", sp)
        assert "auth_methods" in params
        parsed = json.loads(params["auth_methods"])
        assert parsed["auth_methods_found"] == [{"type": "filter"}]
        assert parsed["auth_annotations"] == []

    def test_upsert_sql_includes_auth_methods(self):
        sql = security_profile_upsert_sql()
        assert "auth_methods" in sql
        assert "auth_methods = EXCLUDED.auth_methods" in sql
