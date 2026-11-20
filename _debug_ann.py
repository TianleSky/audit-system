"""临时调试脚本: 定位 test_auth_discovery_scan 失败根因。"""
import pathlib
import tempfile

from core.tools.file_tools import (
    _class_decl_pos,
    _collect_security_annotations,
    _line_offset,
    scan_spring_endpoints,
)
from core.routes.providers.spring_ast import SpringAstRouteProvider

SRC = """\
package com.example;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
@RequireLogin
public class TestController {

    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/x")
    public String getX() {
        return "x";
    }
}
"""

d = pathlib.Path(tempfile.mkdtemp())
(d / "TestController.java").write_text(SRC, encoding="utf-8")

cs = SpringAstRouteProvider().scan(d)
print("candidates:", [
    (c.http_method, c.normalized_path, c.controller_fqn, c.function_name,
     c.annotation_line, c.start_line, c.file_path)
    for c in cs
])

for c in cs:
    text = pathlib.Path(c.file_path).read_text(encoding="utf-8")
    cls_pos = _class_decl_pos(text, c.controller_fqn.split(".")[-1])
    ann_off = _line_offset(text, c.annotation_line)
    print("cls_pos:", cls_pos, "ann_off:", ann_off, "annotation_line:", c.annotation_line)
    from core.annotation_extractor import annotation_block_before, extract_annotations
    blk, st = annotation_block_before(text, cls_pos)
    print("class block:", repr(blk), "start:", st)
    print("class anns:", extract_annotations(blk, text, st, "class"))
    print("collect:", _collect_security_annotations(text, ann_off, cls_pos))

print("scan result:")
for ep in scan_spring_endpoints(str(d)):
    print(ep)
