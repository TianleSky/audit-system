"""临时调试脚本: 检查 DemoController 的 tree-sitter 解析。"""
import tempfile
from pathlib import Path

from core.routes.providers.base import build_java_file_model

SRC = '''
package com.demo.web;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class DemoController {

    @GetMapping
    public String bare() { return "bare"; }

    @PostMapping()
    public String emptyParens() { return "empty"; }

    @GetMapping("/x")
    public String single() { return "x"; }

    @GetMapping(value = "/v")
    public String valueForm() { return "v"; }

    @GetMapping(path = "/p")
    public String pathForm() { return "p"; }

    @GetMapping({"/a", "/b"})
    public String array() { return "ab"; }

    @RequestMapping(value = "/rm", method = RequestMethod.GET)
    public String reqMethod() { return "rm"; }

    @RequestMapping(value = "/multi", method = {RequestMethod.GET, RequestMethod.POST})
    public String multi() { return "multi"; }

    @RequestMapping("/allmethods")
    public String allMethods() { return "all"; }

    @GetMapping("/swagger")
    @Operation(summary = "demo")
    @ApiResponse(code = 200, message = "ok")
    @Tag(name = "t")
    public String swaggerGap() { return "swagger"; }

    @PostMapping("/generic")
    public ResponseEntity<List<String>> generic(
            @RequestBody List<Map<String, Object>> body,
            String[] tags,
            Pageable page) {
        return null;
    }

    @GetMapping("/pkg")
    String packagePrivate() { return "pkg"; }
}
'''

model = build_java_file_model(Path("Demo.java"), SRC)
print("classes:", len(model.classes))
for cls in model.classes:
    print("class:", cls.name, "kind:", cls.kind,
          "anns:", [(a.name, a.line) for a in cls.annotations])
    for m in cls.methods:
        print("  method:", m.name, "anns:", [(a.name, a.line) for a in m.annotations])

import sys
sys.path.insert(0, "tests")
from core.routes.providers import SpringAstRouteProvider
from test_core_routes import SPRING_CTRL, SPRING_CTRL_NOBASE, IFACE_ROUTE, IFACE_IMPL

tmp = Path(tempfile.mkdtemp())
src_dir = tmp / "src"
src_dir.mkdir()
(src_dir / "DemoController.java").write_text(SPRING_CTRL, encoding="utf-8")
(src_dir / "PlainController.java").write_text(SPRING_CTRL_NOBASE, encoding="utf-8")
(src_dir / "FaceApi.java").write_text(IFACE_ROUTE, encoding="utf-8")
(src_dir / "FaceImpl.java").write_text(IFACE_IMPL, encoding="utf-8")

p = SpringAstRouteProvider(custom_mapping_registry={"VersionMapping": ["GET"]})
from core.routes.providers.base import iter_java_files, build_java_file_model as bjfm
models = [bjfm(jf, s) for jf, s in iter_java_files(tmp)]
print("models:", [(Path(m.file_path).name, [c.name for c in m.classes]) for m in models])
for m in models:
    for c in m.classes:
        print("  ctrl?", c.name, c.has_annotation("RestController", "Controller"),
              "methods:", [x.name for x in c.methods], "interfaces:", c.interfaces)
try:
    cands = p.scan(tmp)
    for c in cands:
        print("CAND", c.http_method, c.normalized_path, c.controller_fqn, c.function_name)
    print("unconsumed:", p.unconsumed_annotations(tmp))
except Exception as e:
    import traceback; traceback.print_exc()

