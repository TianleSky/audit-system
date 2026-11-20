"""Tests for security annotation extraction during endpoint discovery scan."""

from core.tools.file_tools import scan_spring_endpoints


JAVA_CONTROLLER = """\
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


def test_scan_extracts_security_annotations(tmp_path):
    java_file = tmp_path / "TestController.java"
    java_file.write_text(JAVA_CONTROLLER, encoding="utf-8")

    endpoints = scan_spring_endpoints(str(tmp_path))
    assert len(endpoints) == 1

    ep = endpoints[0]
    assert ep["method"] == "GET"
    assert ep["path"] == "/api/x"

    anns = ep.get("security_annotations", [])
    names = {a["name"] for a in anns}
    levels = {a["name"]: a["level"] for a in anns}

    assert "PreAuthorize" in names
    assert "RequireLogin" in names
    assert levels["PreAuthorize"] == "method"
    assert levels["RequireLogin"] == "class"

    pre_auth = next(a for a in anns if a["name"] == "PreAuthorize")
    assert "hasRole" in pre_auth["args"]

    routing_names = {"GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping"}
    assert not (names & routing_names)
