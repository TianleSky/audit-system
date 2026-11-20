"""接口继承路由扫描改造回归测试。

覆盖场景：
1. GitNexus 图关联接口和实现类
2. 本地 route_map 支持接口继承
3. 直接路由优先
4. GitNexus 漏索引时本地源码兜底
5. 标准化导出能被资产映射解析
6. Security IR 嵌套解析
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest


# ---------------------------------------------------------------------------
# 测试样例源码
# ---------------------------------------------------------------------------


def _write_interface_controller(tmp_path: Path) -> tuple[Path, Path]:
    impl = tmp_path / "src" / "TreeApiImpl.java"
    contract = tmp_path / "src" / "TreeApi.java"
    impl.parent.mkdir(parents=True)

    contract.write_text(
        """\
@RequestMapping("/api/tree")
public interface TreeApi {
    @GetMapping("/{id}")
    Response getById(@PathVariable("id") Integer id);
}
""",
        encoding="utf-8",
    )

    impl.write_text(
        """\
@RestController
@Secured
public class TreeApiImpl implements TreeApi {
    @Override
    @PreAuthorize("hasRole('ADMIN')")
    public Response getById(Integer id) {
        return service.get(id);
    }
}
""",
        encoding="utf-8",
    )
    return impl, contract


# ---------------------------------------------------------------------------
# 场景一：GitNexus 图能够关联接口和实现类
# ---------------------------------------------------------------------------


def test_gitnexus_inherited_route_extraction(tmp_path: Path):
    """验证 GitNexus 继承路由查询结果能被正确解析。"""
    impl, contract = _write_interface_controller(tmp_path)

    # 模拟 GitNexus 继承路由查询返回
    inherited_row = {
        "uid": "m-001",
        "controller": "TreeApiImpl",
        "function": "getById",
        "start_line": 5,
        "end_line": 8,
        "file_path": "src/TreeApiImpl.java",
        "param_count": 1,
        "mapping_start_line": 2,
        "mapping_end_line": 4,
        "mapping_file_path": "src/TreeApi.java",
        "mapping_owner": "TreeApi",
    }

    with patch(
        "tools.gitnexus_audit.extract_api.run_cypher",
        side_effect=[
            [],  # GET_CONTROLLER_METHODS 直接路由为空
            [inherited_row],  # GET_INHERITED_CONTROLLER_METHODS
            [],  # 分页第二次为空
        ],
    ):
        from tools.gitnexus_audit.extract_api import extract_apis

        apis = extract_apis(tmp_path, include_data_flow=False)

    assert len(apis) >= 1
    api = apis[0]
    assert api["controller"] == "TreeApiImpl"
    assert api["http_method"] == "GET"
    assert api["path"] == "/api/tree/{id}"
    assert api["file_path"] == "src/TreeApiImpl.java"
    assert "mapping_source" in api
    assert api["mapping_source"]["owner"] == "TreeApi"
    assert api["mapping_source"]["file_path"] == "src/TreeApi.java"
    # 参数从接口侧解析
    assert any(p["name"] == "id" for p in api["parameters"])
    # 安全注解合并
    ann_names = {a.get("name") for a in api["security_annotations"]}
    assert "Secured" in ann_names or "PreAuthorize" in ann_names


# ---------------------------------------------------------------------------
# 场景二：本地 route_map 同样支持接口继承
# ---------------------------------------------------------------------------


def test_local_route_map_inherited_route(tmp_path: Path):
    """验证本地 scan_spring_endpoints 能发现接口继承路由。"""
    _write_interface_controller(tmp_path)

    from core.tools.file_tools import scan_spring_endpoints

    endpoints = scan_spring_endpoints(tmp_path)
    assert len(endpoints) >= 1

    ep = endpoints[0]
    assert ep["controller"] == "TreeApiImpl"
    assert ep["method"] == "GET"
    assert ep["path"] == "/api/tree/{id}"
    assert ep["function"] == "getById"
    # Handler 指向实现类
    assert "TreeApiImpl.java" in ep["file_path"]
    # mapping_source 指向接口
    assert "mapping_source" in ep
    assert ep["mapping_source"]["owner"] == "TreeApi"
    assert "TreeApi.java" in ep["mapping_source"]["file_path"]
    # 安全注解合并
    ann_names = {a.get("name") for a in ep["security_annotations"]}
    assert "Secured" in ann_names or "PreAuthorize" in ann_names


# ---------------------------------------------------------------------------
# 场景三：直接路由优先
# ---------------------------------------------------------------------------


def test_direct_route_takes_priority(tmp_path: Path):
    """同一方法同时有直接路由和继承路由时，只保留直接路由。"""
    impl = tmp_path / "src" / "DirectController.java"
    contract = tmp_path / "src" / "DirectApi.java"
    impl.parent.mkdir(parents=True)

    contract.write_text(
        """\
@RequestMapping("/api/direct")
public interface DirectApi {
    @GetMapping("/list")
    Response list();
}
""",
        encoding="utf-8",
    )

    impl.write_text(
        """\
@RestController
@RequestMapping("/api/direct")
public class DirectController implements DirectApi {
    @GetMapping("/list")
    @Override
    public Response list() {
        return ok();
    }
}
""",
        encoding="utf-8",
    )

    from core.tools.file_tools import scan_spring_endpoints

    endpoints = scan_spring_endpoints(tmp_path)
    # 直接路由方法不应产生继承路由重复
    list_eps = [e for e in endpoints if e["function"] == "list"]
    assert len(list_eps) == 1
    # 应该是直接路由（没有 mapping_source）
    assert "mapping_source" not in list_eps[0]


# ---------------------------------------------------------------------------
# 场景四：GitNexus 漏索引时本地源码兜底
# ---------------------------------------------------------------------------


def test_local_source_fallback(tmp_path: Path):
    """模拟 GitNexus 返回空，验证本地源码兜底仍能发现接口。"""
    _write_interface_controller(tmp_path)

    with patch(
        "tools.gitnexus_audit.extract_api.run_cypher",
        return_value=[],  # GitNexus 完全无结果
    ):
        from tools.gitnexus_audit.extract_api import extract_apis

        apis = extract_apis(tmp_path, include_data_flow=False)

    assert len(apis) >= 1
    api = apis[0]
    assert api["path"] == "/api/tree/{id}"
    assert api["controller"] == "TreeApiImpl"
    assert api.get("discovery_source") == "local_source_fallback"


# ---------------------------------------------------------------------------
# 场景五：标准化导出能够被资产映射解析
# ---------------------------------------------------------------------------


def test_export_and_parse_roundtrip(tmp_path: Path):
    """验证 export_java_apis -> parse_endpoints_from_route_map 整条链路。"""
    _write_interface_controller(tmp_path)

    with patch(
        "tools.gitnexus_audit.extract_api.run_cypher",
        return_value=[],
    ):
        from tools.gitnexus_audit.java.export import export_java_apis

        rows = export_java_apis(tmp_path, include_data_flow=False)

    assert len(rows) >= 1

    from agents.recon_common import parse_endpoints_from_route_map

    endpoints = parse_endpoints_from_route_map(rows)
    assert len(endpoints) >= 1
    ep = endpoints[0]
    assert ep.path == "/api/tree/{id}"
    assert ep.controller == "TreeApiImpl"
    assert ep.function_name == "getById"
    assert ep.http_method == "GET"
    assert ep.file_path != ""


# ---------------------------------------------------------------------------
# 场景六：Security IR 嵌套解析
# ---------------------------------------------------------------------------


def test_security_ir_nested_parsing():
    """验证 parse_endpoints_from_route_map 能解析 GitNexus Security IR 嵌套结构。"""
    from agents.recon_common import parse_endpoints_from_route_map

    data = [
        {
            "api": {
                "method": "POST",
                "path": "/api/save",
                "controller": "SaveController",
                "function": "save",
            },
            "_file_path": "src/SaveController.java",
            "_start_line": 20,
            "_end_line": 25,
            "inputs": [{"name": "body", "type": "SaveForm", "source": "USER_INPUT"}],
            "security_annotations": [{"name": "PreAuthorize", "level": "method"}],
        }
    ]

    endpoints = parse_endpoints_from_route_map(data)
    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep.http_method == "POST"
    assert ep.path == "/api/save"
    assert ep.controller == "SaveController"
    assert ep.function_name == "save"
    assert ep.file_path == "src/SaveController.java"
    assert ep.start_line == 20
    assert ep.end_line == 25
    assert len(ep.inputs) == 1
    assert len(ep.security_annotations) == 1
