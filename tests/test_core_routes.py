"""core.routes 共享 AST 路由库验证(方案 §6.2 / §6.3 / §6.4 / §6.5)。"""
from __future__ import annotations

from pathlib import Path

import pytest

from core.routes import (
    RouteCandidate,
    build_completeness_report,
    discover_repo_routes,
    reconcile_route_sets,
)
from core.routes.coordinator import build_default_providers, detect_frameworks
from core.routes.providers import (
    CxfSoapAstRouteProvider,
    GitnexusRouteProvider,
    JaxRsAstRouteProvider,
    ServletAstRouteProvider,
    SpringAstRouteProvider,
)

# ─────────────────────────────────────────────────────────────────────────────
# 样例仓库(覆盖 §6.2 全部形式)
# ─────────────────────────────────────────────────────────────────────────────

SPRING_CTRL = """\
package com.demo.web;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class DemoController {

    // 1. 裸 @GetMapping
    @GetMapping
    public String bare() { return "bare"; }

    // 2. 空括号
    @PostMapping()
    public String emptyParens() { return "empty"; }

    // 3. 单值字符串
    @GetMapping("/x")
    public String single() { return "x"; }

    // 4. value= / path=
    @GetMapping(value = "/v")
    public String valueForm() { return "v"; }

    @GetMapping(path = "/p")
    public String pathForm() { return "p"; }

    // 5. 数组
    @GetMapping({"/a", "/b"})
    public String array() { return "ab"; }

    // 6. @RequestMapping(method = RequestMethod.GET)
    @RequestMapping(value = "/rm", method = RequestMethod.GET)
    public String reqMethod() { return "rm"; }

    // 7. 多 HTTP Method 数组
    @RequestMapping(value = "/multi", method = {RequestMethod.GET, RequestMethod.POST})
    public String multi() { return "multi"; }

    // 8. 无 method= 的 @RequestMapping → 全部 HTTP 方法
    @RequestMapping("/allmethods")
    public String allMethods() { return "all"; }

    // 9. 注解与方法签名之间多行 Swagger 注解
    @GetMapping("/swagger")
    @Operation(summary = "demo")
    @ApiResponse(code = 200, message = "ok")
    @Tag(name = "t")
    public String swaggerGap() { return "swagger"; }

    // 10. 泛型、数组、换行参数
    @PostMapping("/generic")
    public ResponseEntity<List<String>> generic(
            @RequestBody List<Map<String, Object>> body,
            String[] tags,
            Pageable page) {
        return null;
    }

    // 11. package-private handler(无修饰符)
    @GetMapping("/pkg")
    String packagePrivate() { return "pkg"; }
}
"""

SPRING_CTRL_NOBASE = """\
package com.demo.web;

import org.springframework.web.bind.annotation.*;

@RestController
public class PlainController {

    @DeleteMapping("/del")
    public void del() {}

    @PutMapping("/put")
    public void put() {}

    @PatchMapping("/patch")
    public void patch() {}

    // 自定义组合注解(§6.2 custom_mapping_registry)
    @VersionMapping("/versioned")
    public String versioned() { return "v"; }
}
"""

IFACE_ROUTE = """\
package com.demo.web;

import org.springframework.web.bind.annotation.*;

@RequestMapping("/iface")
public interface FaceApi {

    @GetMapping("/list")
    String list();

    // 声明了路由但没有实现 → 必须暴露为未消费
    @PostMapping("/ghost")
    String ghost();
}
"""

IFACE_IMPL = """\
package com.demo.web;

import org.springframework.web.bind.annotation.*;

@RestController
public class FaceImpl implements FaceApi {

    @Override
    public String list() { return "list"; }
}
"""


@pytest.fixture()
def spring_repo(tmp_path: Path) -> Path:
    src = tmp_path / "src" / "main" / "java" / "com" / "demo" / "web"
    src.mkdir(parents=True)
    (src / "DemoController.java").write_text(SPRING_CTRL, encoding="utf-8")
    (src / "PlainController.java").write_text(SPRING_CTRL_NOBASE, encoding="utf-8")
    (src / "FaceApi.java").write_text(IFACE_ROUTE, encoding="utf-8")
    (src / "FaceImpl.java").write_text(IFACE_IMPL, encoding="utf-8")
    return tmp_path


def _mp(cands: list[RouteCandidate]) -> set[tuple[str, str]]:
    return {(c.http_method, c.normalized_path) for c in cands}


# ─────────────────────────────────────────────────────────────────────────────
# §6.2 SpringAstRouteProvider
# ─────────────────────────────────────────────────────────────────────────────

def test_spring_ast_covers_all_required_forms(spring_repo: Path):
    provider = SpringAstRouteProvider(
        custom_mapping_registry={"VersionMapping": ["GET"]}
    )
    cands = provider.scan(spring_repo)
    mp = _mp(cands)

    # 1-3 裸/空括号/单值(带类级 /api 前缀)
    assert ("GET", "/api") in mp
    assert ("POST", "/api") in mp
    assert ("GET", "/api/x") in mp
    # 4. value= / path=
    assert ("GET", "/api/v") in mp
    assert ("GET", "/api/p") in mp
    # 5. 数组笛卡尔积
    assert ("GET", "/api/a") in mp
    assert ("GET", "/api/b") in mp
    # 6. method=RequestMethod.GET
    assert ("GET", "/api/rm") in mp
    # 7. 多 method 数组
    assert ("GET", "/api/multi") in mp
    assert ("POST", "/api/multi") in mp
    # 8. 无 method= → 全部 7 种方法
    for m in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
        assert (m, "/api/allmethods") in mp
    # 9. Swagger 注解间隙
    assert ("GET", "/api/swagger") in mp
    # 10. 泛型换行参数
    assert ("POST", "/api/generic") in mp
    # 11. package-private handler
    assert ("GET", "/api/pkg") in mp
    # 无类级前缀
    assert ("DELETE", "/del") in mp
    assert ("PUT", "/put") in mp
    assert ("PATCH", "/patch") in mp
    # 自定义组合注解
    assert ("GET", "/versioned") in mp
    # 接口路由 + 实现 handler
    assert ("GET", "/iface/list") in mp
    impl = [c for c in cands if c.normalized_path == "/iface/list"][0]
    assert impl.function_name == "list"
    assert impl.controller_fqn.endswith("FaceImpl")
    assert impl.extra.get("route_source") == "interface"


def test_spring_ast_gateway_inputs(spring_repo: Path):
    provider = SpringAstRouteProvider(
        custom_mapping_registry={"VersionMapping": ["GET"]}
    )
    provider.scan(spring_repo)

    # raw 注册数必须覆盖全部 Mapping 注解(含类级与接口)
    raw = provider.raw_registration_count(spring_repo)
    assert raw >= 18, raw

    unconsumed = provider.unconsumed_annotations(spring_repo)
    reasons = {u.get("annotation") for u in unconsumed}
    # 接口上声明了路由却无实现的 /ghost 注解必须暴露
    assert any(
        u.get("annotation") == "PostMapping" and u.get("reason") == "not_consumed"
        for u in unconsumed
    ), unconsumed
    assert reasons


def test_spring_ast_unresolvable_constant_reported(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "ConstCtrl.java").write_text(
        """\
package x;
@RestController
public class ConstCtrl {
    @GetMapping(PATH_CONST)
    public String c() { return "c"; }
}
""",
        encoding="utf-8",
    )
    provider = SpringAstRouteProvider()
    cands = provider.scan(tmp_path)
    unconsumed = provider.unconsumed_annotations(tmp_path)
    # 不可解析常量不得静默丢弃
    assert any(
        u.get("reason") == "unresolvable_constant_reference" for u in unconsumed
    ), unconsumed
    assert not any(c.normalized_path for c in cands if c.normalized_path == "PATH_CONST")


def test_endpoint_key_formula_stability(spring_repo: Path):
    provider = SpringAstRouteProvider(
        custom_mapping_registry={"VersionMapping": ["GET"]}
    )
    cands = provider.scan(spring_repo)
    keys = {c.endpoint_key for c in cands}
    # endpoint_key 唯一(无静默覆盖)
    assert len(keys) == len(cands)
    for c in cands:
        assert len(c.endpoint_key) == 64
        assert c.source_sha256, "每个候选必须有 handler 源码 hash"


# ─────────────────────────────────────────────────────────────────────────────
# §6.3 reconcile_route_sets 四规则
# ─────────────────────────────────────────────────────────────────────────────

def _mk(method: str, path: str, ctrl: str, fn: str, provider: str = "spring_ast") -> RouteCandidate:
    return RouteCandidate.build(
        http_method=method,
        path=path,
        controller_fqn=ctrl,
        function_name=fn,
        signature=f"{ctrl}.{fn}()",
        file_path=f"/repo/{ctrl}.java",
        start_line=1,
        end_line=2,
        annotation_line=1,
        annotation_text="",
        source_sha256="0" * 64,
        provider=provider,
    )


def test_reconcile_rule1_agreement():
    a = _mk("GET", "/same", "com.A", "h")
    g = RouteCandidate.build(
        http_method="GET", path="/same", controller_fqn="com.A", function_name="h",
        signature=f"com.A.h()", file_path="/repo/com/A.java", start_line=1, end_line=2,
        annotation_line=1, annotation_text="", source_sha256="0" * 64, provider="gitnexus",
    )
    m = reconcile_route_sets([a], [g])
    assert a.endpoint_key in m.provider_agreement_keys
    assert len(m.candidates) == 1


def test_reconcile_rule2_ast_only_marked_graph_missing():
    a = _mk("GET", "/ast-only", "com.A", "h")
    m = reconcile_route_sets([a], [])
    assert a.endpoint_key in m.graph_missing_route_keys
    assert len(m.candidates) == 1
    assert m.candidates[0].extra.get("graph_missing_route") is True


def test_reconcile_rule3_graph_only_not_real_route():
    g = _mk("GET", "/ghost", "com.G", "h", provider="gitnexus")
    m = reconcile_route_sets([], [g])
    assert len(m.candidates) == 0
    assert len(m.graph_only_unresolved) == 1
    assert m.graph_only_unresolved[0]["reason"] == "graph_route_not_located_in_source"


def test_reconcile_rule4_duplicate_registration_no_silent_overwrite():
    a = _mk("GET", "/dup", "com.A", "hA")
    g = _mk("GET", "/dup", "com.B", "hB", provider="gitnexus")
    m = reconcile_route_sets([a], [g])
    assert len(m.duplicate_registrations) == 1
    assert m.duplicate_registrations[0]["flag"] == "duplicate_route_registration"
    assert len(m.candidates) >= 1  # AST 候选保留,禁止静默覆盖


def test_reconcile_accepts_exceptions():
    m = reconcile_route_sets(RuntimeError("ast boom"), ValueError("graph boom"))
    assert "ast boom" in m.ast_exception
    assert "graph boom" in m.graph_exception
    assert m.candidates == []


def test_gitnexus_provider_normalizes_entries():
    entries = [
        {"method": "get", "path": "x/", "controller": "com.X", "function": "f"},
        {"http_method": "POST", "path": "/y", "handler_fqn": "com.Y", "function_name": "g"},
        {"http_method": "PUT"},  # 无 path → 丢弃
    ]
    cands = GitnexusRouteProvider(entries).scan()
    assert len(cands) == 2
    assert cands[0].http_method == "GET"
    assert cands[0].normalized_path == "/x"
    assert cands[1].controller_fqn == "com.Y"


# ─────────────────────────────────────────────────────────────────────────────
# §6.4 build_completeness_report 四条件
# ─────────────────────────────────────────────────────────────────────────────

def test_completeness_complete_when_all_conditions_met():
    c = _mk("GET", "/ok", "com.A", "h")
    rep = build_completeness_report(
        candidates=[c],
        raw_mapping_annotation_count=1,
        persisted_endpoint_count=1,
    )
    assert rep.status == "complete"
    assert rep.is_complete
    assert rep.source_manifest_hash


def test_completeness_partial_on_raw_mismatch():
    c = _mk("GET", "/ok", "com.A", "h")
    rep = build_completeness_report(
        candidates=[c],
        raw_mapping_annotation_count=2,
        persisted_endpoint_count=1,
    )
    assert rep.status == "partial"
    assert any("raw(2) != parsed(1)" in r for r in rep.reasons)


def test_completeness_partial_on_unconsumed():
    c = _mk("GET", "/ok", "com.A", "h")
    rep = build_completeness_report(
        candidates=[c],
        raw_mapping_annotation_count=1,
        persisted_endpoint_count=1,
        unconsumed_annotation_locations=[{"file": "x", "line": 1}],
    )
    assert rep.status == "partial"


def test_completeness_partial_on_persisted_mismatch():
    c = _mk("GET", "/ok", "com.A", "h")
    rep = build_completeness_report(
        candidates=[c],
        raw_mapping_annotation_count=1,
        persisted_endpoint_count=0,
    )
    assert rep.status == "partial"


def test_completeness_partial_when_handler_evidence_missing():
    c = RouteCandidate.build(
        http_method="GET", path="/noevidence", controller_fqn="com.A",
        function_name="h", signature="", file_path="", start_line=0, end_line=0,
        annotation_line=0, annotation_text="", source_sha256="", provider="gitnexus",
    )
    rep = build_completeness_report(
        candidates=[c],
        raw_mapping_annotation_count=1,
        persisted_endpoint_count=1,
    )
    assert rep.status == "partial"
    assert any("handler_evidence_missing" in r for r in rep.reasons)


def test_completeness_failed_when_nothing_parsed():
    rep = build_completeness_report(
        candidates=[],
        raw_mapping_annotation_count=5,
        persisted_endpoint_count=0,
    )
    assert rep.status == "failed"


def test_completeness_partial_when_framework_provider_disabled():
    c = _mk("GET", "/ok", "com.A", "h")
    rep = build_completeness_report(
        candidates=[c],
        raw_mapping_annotation_count=1,
        persisted_endpoint_count=1,
        detected_frameworks=["spring", "servlet"],
        enabled_frameworks=["spring"],
    )
    assert rep.status == "partial"
    assert rep.disabled_detected_frameworks == ["servlet"]


# ─────────────────────────────────────────────────────────────────────────────
# §6.5 多框架:Servlet / JAX-RS / CXF
# ─────────────────────────────────────────────────────────────────────────────

def test_servlet_provider_web_servlet_and_do_methods(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "MyServlet.java").write_text(
        """\
package s;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.*;

@WebServlet(urlPatterns = {"/sv", "/sv2"})
public class MyServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) {}
    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) {}
}
""",
        encoding="utf-8",
    )
    cands = ServletAstRouteProvider().scan(tmp_path)
    mp = _mp(cands)
    assert ("GET", "/sv") in mp
    assert ("POST", "/sv") in mp
    assert ("GET", "/sv2") in mp
    assert ("POST", "/sv2") in mp


def test_jaxrs_provider_class_and_method_path_combo(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "Res.java").write_text(
        """\
package r;
import javax.ws.rs.*;

@Path("/rs")
public class Res {
    @GET
    @Path("/item")
    public String item() { return "i"; }

    @POST
    public String create() { return "c"; }
}
""",
        encoding="utf-8",
    )
    cands = JaxRsAstRouteProvider().scan(tmp_path)
    mp = _mp(cands)
    assert ("GET", "/rs/item") in mp
    assert ("POST", "/rs") in mp


def test_cxf_provider_per_operation_candidates(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "Svc.java").write_text(
        """\
package c;
import javax.jws.WebService;
import javax.jws.WebMethod;

@WebService
public class Svc {
    public String opA(String x) { return x; }
    @WebMethod(exclude = true)
    public String hidden() { return ""; }
}
""",
        encoding="utf-8",
    )
    cands = CxfSoapAstRouteProvider().scan(tmp_path)
    assert len(cands) == 1
    assert "opA" in cands[0].signature
    assert "hidden" not in "".join(c.signature for c in cands)
    # operation 名参与 endpoint_key,不同 operation 不冲突
    assert cands[0].endpoint_key


def test_detect_frameworks_and_default_providers(spring_repo: Path):
    (spring_repo / "pom.xml").write_text(
        "<project><dependency>spring-web</dependency></project>", encoding="utf-8"
    )
    detected = detect_frameworks(spring_repo)
    assert "spring" in detected
    providers, detected2, enabled = build_default_providers(spring_repo)
    names = {p.name for p in providers}
    assert "spring_ast" in names
    assert detected2 == detected


def test_discover_repo_routes_end_to_end(spring_repo: Path):
    (spring_repo / "pom.xml").write_text(
        "<project><dependency>spring-web</dependency></project>", encoding="utf-8"
    )
    result = discover_repo_routes(
        spring_repo,
        custom_mapping_registry={"VersionMapping": ["GET"]},
    )
    assert result["candidates"]
    assert "spring_ast" in result["providers"]
    assert result["raw_counts"].get("spring_ast", 0) > 0
    # /ghost 接口注解未消费 → 必须出现在 unconsumed
    assert result["unconsumed"], result["unconsumed"]
    assert result["manifest"] is None  # 无图输入时不做 reconcile


def test_discover_repo_routes_with_graph_reconcile(spring_repo: Path):
    (spring_repo / "pom.xml").write_text(
        "<project><dependency>spring-web</dependency></project>", encoding="utf-8"
    )
    graph_entries = [
        {"method": "GET", "path": "/api/x", "controller": "com.demo.web.DemoController",
         "function": "single"},
        {"method": "GET", "path": "/nowhere", "controller": "com.Ghost", "function": "g"},
    ]
    result = discover_repo_routes(
        spring_repo,
        custom_mapping_registry={"VersionMapping": ["GET"]},
        graph_entries=graph_entries,
    )
    manifest = result["manifest"]
    assert manifest is not None
    assert len(manifest.graph_only_unresolved) == 1
    assert manifest.graph_only_unresolved[0]["path"] == "/nowhere"
    # AST 候选保留
    assert any(c.normalized_path == "/api/x" for c in result["candidates"])
