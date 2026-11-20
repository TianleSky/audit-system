"""WebGoat 2025.3 scan-input regression tests.

These tests exercise the audit-system inputs that matter when a user selects
single endpoints, multiple endpoints, and custom vulnerability catalog/type
inputs.  They use the local WebGoat checkout as a realistic Spring codebase
without starting WebGoat or calling an LLM.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from agents.asset_mapping_agent import AssetMappingAgent
from agents.recon_common import EndpointData, parse_endpoints_from_route_map
from core.intent import AuditIntent, normalize_vuln_types, pre_parse
from core.llm import LLMResponse, Message
from core.tools import build_tools
from core.tools.file_tools import scan_spring_endpoints
from db.catalog import CatalogEntry, VulnCatalog
from orchestration.orchestrator import Orchestrator
from orchestration.stages.audit import _vuln_catalog
from orchestration.support.converters import filter_endpoints_for_interface_mode


DEFAULT_WEBGOAT_REPO = r"D:\Tools\AI\Aisast\WebGoat-2025.3"


def _webgoat_repo() -> Path:
    repo = Path(os.environ.get("WEBGOAT_REPO_PATH", DEFAULT_WEBGOAT_REPO))
    if not repo.exists():
        pytest.skip(f"WebGoat repo not found: {repo}")
    return repo


@pytest.fixture(scope="module")
def webgoat_repo() -> Path:
    return _webgoat_repo()


@pytest.fixture(scope="module")
def webgoat_route_data(webgoat_repo: Path) -> list[dict]:
    return scan_spring_endpoints(str(webgoat_repo))


@pytest.fixture(scope="module")
def webgoat_endpoints(webgoat_route_data: list[dict]) -> list[EndpointData]:
    endpoints = parse_endpoints_from_route_map(webgoat_route_data)
    assert endpoints
    return endpoints


@pytest.fixture(scope="module")
def webgoat_endpoint_dicts(webgoat_endpoints: list[EndpointData]) -> list[dict]:
    return [
        {
            "id": idx,
            "http_method": ep.http_method,
            "path": ep.path,
            "controller": ep.controller,
            "function_name": ep.function_name,
            "file_path": ep.file_path,
            "start_line": ep.start_line,
            "end_line": ep.end_line,
            "auth_status": ep.auth_status,
            "inputs": ep.inputs,
            "outputs": ep.outputs,
            "description": ep.description,
        }
        for idx, ep in enumerate(webgoat_endpoints, start=1)
    ]


def _keys(endpoints) -> set[tuple[str, str]]:
    return {(ep.http_method, ep.path) for ep in endpoints}


def _dict_keys(endpoints: list[dict]) -> set[tuple[str, str]]:
    return {(ep.get("http_method", ""), ep.get("path", "")) for ep in endpoints}


def _mock_llm_with_json(final_answer: str = "[]"):
    async def fake_chat(messages, tools=None, temperature=0.2, max_tokens=16384):
        return LLMResponse(
            message=Message(role="assistant", content=f"Final Answer: {final_answer}"),
            input_tokens=1,
            output_tokens=1,
            model="mock",
        )

    mock = MagicMock()
    mock.chat = fake_chat
    return mock


def _simulated_config_card_body(
    *,
    repo_path: str,
    audit_mode: str,
    interface_field: str = "",
    vuln_types_field: str = "",
) -> dict:
    """Mirror the real web/static/app.js config-card payload construction."""
    body = {
        "repo_path": repo_path,
        "repo_type": "local",
        "audit_mode": audit_mode,
        "project_type": "toc",
        "is_public": True,
        "gateway_auth": "unauthenticated",
        "max_iterations": 2000,
        "timeout_seconds": 7200,
        "hard_deadline_seconds": 28800,
        "max_endpoints": 5000,
        "max_llm_calls": 100000,
        "max_tool_calls": 500000,
        "max_tool_calls_per_endpoint": 2000,
        "max_cost_cents": 500000,
    }
    if interface_field.strip():
        body["target_interfaces"] = [
            item.strip() for item in interface_field.split(",") if item.strip()
        ]
    if vuln_types_field.strip():
        body["vuln_types"] = [
            item.strip() for item in re.split(r"[;\uff1b]+", vuln_types_field) if item.strip()
        ]
    return body


def _intent_from_simulated_body(body: dict):
    orch = Orchestrator(llm=MagicMock(), task_id="simulated-user-input")
    return orch._intent_from_task(body)


class TestWebGoatRouteMap:
    def test_discovers_large_realistic_endpoint_set(self, webgoat_endpoints):
        assert len(webgoat_endpoints) >= 120

    def test_contains_representative_scan_targets(self, webgoat_endpoints):
        keys = _keys(webgoat_endpoints)
        assert ("POST", "/register.mvc") in keys
        assert ("POST", "/IDOR/login") in keys
        assert ("POST", "/PathTraversal/profile-upload") in keys
        assert ("POST", "/SSRF/task1") in keys
        assert ("POST", "/SqlInjection/attack2") in keys
        assert ("POST", "/CrossSiteScriptingStored/stored-xss") in keys

    def test_supports_mapping_value_arrays(self, webgoat_endpoints):
        # 共享 AST 路由库(SpringAstRouteProvider)已修复数组 value 解析
        assert ("GET", "/*.lesson") in _keys(webgoat_endpoints)

    def test_discovers_request_mapping_path_attribute(self, webgoat_endpoints):
        # 共享 AST 路由库已支持 @RequestMapping(path=...) 属性解析
        assert ("GET", "/JWT/secret/gettoken") in _keys(webgoat_endpoints)

    def test_extracts_function_name_after_response_body_return_annotation(self, webgoat_endpoints):
        # 共享 AST 路由库基于 tree-sitter 方法声明节点,不再受注解顺序影响
        match = [
            ep
            for ep in webgoat_endpoints
            if ep.http_method == "POST" and ep.path == "/VulnerableComponents/attack1"
        ]
        assert match and match[0].function_name == "completed"

    def test_extracts_function_names_under_class_request_mapping(self, webgoat_endpoints):
        # 共享 AST 路由库按方法声明精确绑定,不会错绑到后续方法签名
        by_path = {ep.path: ep.function_name for ep in webgoat_endpoints}
        assert by_path["/JWT/jku/follow/{user}"] == "follow"
        assert by_path["/JWT/jku/delete"] == "resetVotes"
        assert by_path["/JWT/kid/follow/{user}"] == "follow"
        assert by_path["/JWT/kid/delete"] == "resetVotes"


class TestSingleAndMultipleInterfaceFiltering:
    def test_single_interface_scan_register_mvc(self, webgoat_endpoint_dicts):
        intent = AuditIntent(audit_mode="interface", target_interfaces=["/register.mvc"])
        out = filter_endpoints_for_interface_mode(webgoat_endpoint_dicts, intent)
        assert _dict_keys(out) == {("POST", "/register.mvc")}

    def test_single_interface_scan_idor_login(self, webgoat_endpoint_dicts):
        intent = AuditIntent(audit_mode="interface", target_interfaces=["/IDOR/login"])
        out = filter_endpoints_for_interface_mode(webgoat_endpoint_dicts, intent)
        assert _dict_keys(out) == {("POST", "/IDOR/login")}

    @pytest.mark.xfail(
        reason="exact target_interfaces are currently treated as prefixes even without a trailing *",
        strict=True,
    )
    def test_single_interface_scan_exact_path_does_not_include_prefix_siblings(
        self, webgoat_endpoint_dicts
    ):
        intent = AuditIntent(audit_mode="interface", target_interfaces=["/PathTraversal/profile-upload"])
        out = filter_endpoints_for_interface_mode(webgoat_endpoint_dicts, intent)
        assert _dict_keys(out) == {("POST", "/PathTraversal/profile-upload")}

    @pytest.mark.xfail(
        reason="exact target_interfaces are currently treated as prefixes even without a trailing *",
        strict=True,
    )
    def test_multiple_interface_scan_mixed_vulnerability_families(self, webgoat_endpoint_dicts):
        targets = [
            "/register.mvc",
            "/IDOR/login",
            "/PathTraversal/profile-upload",
            "/SSRF/task1",
            "/SqlInjection/attack2",
        ]
        intent = AuditIntent(audit_mode="interface", target_interfaces=targets)
        out = filter_endpoints_for_interface_mode(webgoat_endpoint_dicts, intent)
        assert _dict_keys(out) == {
            ("POST", "/register.mvc"),
            ("POST", "/IDOR/login"),
            ("POST", "/PathTraversal/profile-upload"),
            ("POST", "/SSRF/task1"),
            ("POST", "/SqlInjection/attack2"),
        }

    def test_wildcard_interface_scan_keeps_only_jwt_lesson_routes(self, webgoat_endpoint_dicts):
        intent = AuditIntent(audit_mode="interface", target_interfaces=["/JWT/*"])
        out = filter_endpoints_for_interface_mode(webgoat_endpoint_dicts, intent)
        assert out
        assert all(ep["path"].startswith("/JWT/") for ep in out)
        assert ("GET", "/JWT/votings") in _dict_keys(out)
        assert ("GET", "/jwt") not in _dict_keys(out)

    def test_wildcard_interface_scan_keeps_path_traversal_family(self, webgoat_endpoint_dicts):
        intent = AuditIntent(audit_mode="interface", target_interfaces=["/PathTraversal/*"])
        out = filter_endpoints_for_interface_mode(webgoat_endpoint_dicts, intent)
        assert len(out) >= 8
        assert all(ep["path"].startswith("/PathTraversal/") for ep in out)

    def test_non_matching_single_interface_scan_is_empty(self, webgoat_endpoint_dicts):
        intent = AuditIntent(audit_mode="interface", target_interfaces=["/does-not-exist"])
        assert filter_endpoints_for_interface_mode(webgoat_endpoint_dicts, intent) == []

    def test_full_project_mode_ignores_target_interfaces(self, webgoat_endpoint_dicts):
        intent = AuditIntent(audit_mode="full_project", target_interfaces=["/register.mvc"])
        out = filter_endpoints_for_interface_mode(webgoat_endpoint_dicts, intent)
        assert len(out) == len(webgoat_endpoint_dicts)

    @pytest.mark.asyncio
    async def test_asset_mapping_restricted_single_interface_uses_real_webgoat_routes(
        self, monkeypatch, webgoat_repo
    ):
        import agents.asset_mapping_agent as asset_mod

        async def fake_persist(task_id, endpoints):
            return {(ep.http_method, ep.path): idx for idx, ep in enumerate(endpoints, start=1)}

        monkeypatch.setattr(asset_mod, "persist_discovery_endpoints", fake_persist)

        llm = _mock_llm_with_json("[]")
        agent = AssetMappingAgent(
            llm=llm,
            task_id="webgoat-single",
            repo_path=str(webgoat_repo),
            tools=build_tools(str(webgoat_repo)),
            task_attrs={"target_interfaces": ["/register.mvc"]},
        )
        async def no_gitnexus():
            return None

        monkeypatch.setattr(agent, "_discover_via_gitnexus", no_gitnexus)

        async def no_supplement(existing):
            return existing

        monkeypatch.setattr(agent, "run_llm_discovery_supplement", no_supplement)

        endpoints = await agent.run(mode="restricted")
        assert [(ep.http_method, ep.path) for ep in endpoints] == [("POST", "/register.mvc")]

    @pytest.mark.asyncio
    async def test_asset_mapping_restricted_multiple_interfaces_uses_real_webgoat_routes(
        self, monkeypatch, webgoat_repo
    ):
        import agents.asset_mapping_agent as asset_mod

        async def fake_persist(task_id, endpoints):
            return {(ep.http_method, ep.path): idx for idx, ep in enumerate(endpoints, start=1)}

        monkeypatch.setattr(asset_mod, "persist_discovery_endpoints", fake_persist)

        targets = ["/IDOR/login", "/SSRF/task1", "/SqlInjection/attack2"]
        agent = AssetMappingAgent(
            llm=_mock_llm_with_json("[]"),
            task_id="webgoat-multi",
            repo_path=str(webgoat_repo),
            tools=build_tools(str(webgoat_repo)),
            task_attrs={"target_interfaces": targets},
        )
        async def no_gitnexus():
            return None

        monkeypatch.setattr(agent, "_discover_via_gitnexus", no_gitnexus)

        async def no_supplement(existing):
            return existing

        monkeypatch.setattr(agent, "run_llm_discovery_supplement", no_supplement)

        endpoints = await agent.run(mode="restricted")
        assert _keys(endpoints) == {
            ("POST", "/IDOR/login"),
            ("POST", "/SSRF/task1"),
            ("POST", "/SqlInjection/attack2"),
        }

    @pytest.mark.xfail(
        reason="AssetMappingAgent exact target_interfaces also use prefix matching without requiring *",
        strict=True,
    )
    @pytest.mark.asyncio
    async def test_asset_mapping_restricted_exact_path_does_not_include_prefix_siblings(
        self, monkeypatch, webgoat_repo
    ):
        import agents.asset_mapping_agent as asset_mod

        async def fake_persist(task_id, endpoints):
            return {(ep.http_method, ep.path): idx for idx, ep in enumerate(endpoints, start=1)}

        monkeypatch.setattr(asset_mod, "persist_discovery_endpoints", fake_persist)

        agent = AssetMappingAgent(
            llm=_mock_llm_with_json("[]"),
            task_id="webgoat-prefix-issue",
            repo_path=str(webgoat_repo),
            tools=build_tools(str(webgoat_repo)),
            task_attrs={"target_interfaces": ["/PathTraversal/profile-upload"]},
        )

        async def no_gitnexus():
            return None

        async def no_supplement(existing):
            return existing

        monkeypatch.setattr(agent, "_discover_via_gitnexus", no_gitnexus)
        monkeypatch.setattr(agent, "run_llm_discovery_supplement", no_supplement)

        endpoints = await agent.run(mode="restricted")
        assert _keys(endpoints) == {("POST", "/PathTraversal/profile-upload")}


class TestSimulatedUserConfigCardInput:
    def test_simulated_user_single_interface_body_reaches_orchestrator_intent(self, webgoat_repo):
        body = _simulated_config_card_body(
            repo_path=str(webgoat_repo),
            audit_mode="interface",
            interface_field="/register.mvc",
            vuln_types_field="sqli；idor",
        )
        intent = _intent_from_simulated_body(body)
        assert intent.repo_path == str(webgoat_repo)
        assert intent.audit_mode == "interface"
        assert intent.target_interfaces == ["/register.mvc"]
        assert intent.vuln_types == ["sqli", "idor"]

    def test_simulated_user_multiple_interface_body_reaches_orchestrator_intent(self, webgoat_repo):
        body = _simulated_config_card_body(
            repo_path=str(webgoat_repo),
            audit_mode="interface",
            interface_field="/IDOR/login, /SSRF/task1, /SqlInjection/attack2",
            vuln_types_field="idor；ssrf；sqli",
        )
        intent = _intent_from_simulated_body(body)
        assert intent.audit_mode == "interface"
        assert intent.target_interfaces == ["/IDOR/login", "/SSRF/task1", "/SqlInjection/attack2"]
        assert intent.vuln_types == ["idor", "ssrf", "sqli"]

    def test_simulated_user_wildcard_interface_body_reaches_orchestrator_intent(self, webgoat_repo):
        body = _simulated_config_card_body(
            repo_path=str(webgoat_repo),
            audit_mode="interface",
            interface_field="/PathTraversal/*",
            vuln_types_field="path_traversal",
        )
        intent = _intent_from_simulated_body(body)
        assert intent.target_interfaces == ["/PathTraversal/*"]
        assert intent.vuln_types == ["path_traversal"]

    def test_simulated_user_full_project_body_preserves_user_vuln_types(self, webgoat_repo):
        body = _simulated_config_card_body(
            repo_path=str(webgoat_repo),
            audit_mode="full_project",
            vuln_types_field="SQLI；IDOR",
        )
        intent = _intent_from_simulated_body(body)
        assert intent.audit_mode == "full_project"
        assert intent.target_interfaces == []
        assert intent.vuln_types == ["SQLI", "IDOR"]
        assert [entry["id"] for entry in _vuln_catalog(intent.vuln_types)] == ["sqli", "idor"]


class TestUserVulnerabilityCatalogInput:
    def test_normalizes_user_vuln_type_string_with_chinese_semicolons(self):
        assert normalize_vuln_types("sqli；idor; xss, sqli\nssrf") == [
            "sqli",
            "idor",
            "xss",
            "ssrf",
        ]

    def test_user_vuln_types_filter_catalog_case_insensitive(self):
        selected = _vuln_catalog("SQLI；IDOR; made_up")
        assert [entry["id"] for entry in selected] == ["sqli", "idor", "made_up"]
        assert selected[-1]["source"] == "user_input"

    def test_user_vuln_types_filter_catalog_deduplicates(self):
        selected = _vuln_catalog(["path_traversal", "ssrf", "path_traversal"])
        assert [entry["id"] for entry in selected] == ["path_traversal", "ssrf"]

    def test_invalid_only_user_vuln_types_become_adhoc_catalog(self):
        selected = _vuln_catalog(["not_a_real_type"])
        assert len(selected) == 1
        assert selected[0]["id"] == "not_a_real_type"
        assert selected[0]["source"] == "user_input"
        assert len(_vuln_catalog()) > 1

    @pytest.mark.xfail(
        reason="intent parser currently truncates dotted paths such as /register.mvc to /register",
        strict=True,
    )
    def test_pre_parse_keeps_webgoat_dotted_interface_path(self, webgoat_repo):
        intent = pre_parse(f"审计 {webgoat_repo} 单接口 /register.mvc 漏洞类型: sqli；idor")
        assert intent.audit_mode == "interface"
        assert intent.target_interfaces == ["/register.mvc"]
        assert intent.vuln_types == ["sqli", "idor"]

    def test_catalog_entry_keeps_user_supplied_maturity_and_mass_flag(self):
        entry = CatalogEntry.from_dict(
            {
                "id": "custom_webgoat_case",
                "name": "Custom WebGoat Case",
                "maturity": "experimental",
                "mass_exploitable": True,
            }
        )
        assert entry.maturity == "experimental"
        assert entry.mass_exploitable is True

    def test_user_catalog_add_delete_roundtrip_without_touching_repo_catalog(self, monkeypatch):
        import db.catalog as catalog_mod

        saved_snapshots: list[list[str]] = []
        monkeypatch.setattr(catalog_mod, "_catalog", VulnCatalog())

        def fake_save(catalog=None, path=catalog_mod.CATALOG_PATH):
            cat = catalog or catalog_mod.get_catalog()
            saved_snapshots.append(sorted(cat.entries))

        monkeypatch.setattr(catalog_mod, "save_catalog", fake_save)

        ok, entry_id = catalog_mod.add_catalog_entry(
            {
                "id": "webgoat_custom_test",
                "name": "WebGoat custom test",
                "maturity": "experimental",
            }
        )
        assert ok is True
        assert entry_id == "webgoat_custom_test"
        assert catalog_mod.get_catalog().entries[entry_id].maturity == "experimental"

        ok, deleted_id = catalog_mod.delete_catalog_entry(entry_id)
        assert ok is True
        assert deleted_id == entry_id
        assert entry_id not in catalog_mod.get_catalog().entries
        assert saved_snapshots == [["webgoat_custom_test"], []]
