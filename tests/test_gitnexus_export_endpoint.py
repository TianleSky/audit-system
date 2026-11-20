"""Tests for tools.gitnexus_audit.export_endpoint — disambiguation, coverage, slim_for_audit."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch, MagicMock

import pytest

from tools.gitnexus_audit.export_endpoint import (
    EndpointAmbiguousError,
    EndpointNotFoundError,
    _traverse_call_graph,
    slim_for_audit,
)


# ---------------------------------------------------------------------------
# slim_for_audit — handler marking and stable sort
# ---------------------------------------------------------------------------


def _full_payload(
    handler_name: str = "updateExpire",
    handler_file: str = "src/Ctrl.java",
    callee_name: str = "doService",
    callee_file: str = "src/Svc.java",
    coverage_status: str = "complete",
) -> dict[str, Any]:
    return {
        "api": {
            "id": f"Ctrl.{handler_name}",
            "path": "/api/expire",
            "method": "POST",
            "controller": "Ctrl",
            "function": handler_name,
            "file": handler_file,
            "description": "",
            "auth": {"has_auth_check": False, "auth_methods": []},
            "risk_tags": [],
        },
        "inputs": [],
        "outputs": None,
        "gitnexus": {
            "meta": {},
            "communities": [],
            "data_access": [],
            "symbols": {
                "uid:callee": {
                    "symbol": {
                        "uid": "uid:callee",
                        "name": callee_name,
                        "filePath": callee_file,
                        "startLine": 20,
                        "endLine": 30,
                        "content": "callee source code",
                    },
                    "outgoing": {"calls": []},
                    "_audit_depth": 1,
                },
                "uid:handler": {
                    "symbol": {
                        "uid": "uid:handler",
                        "name": handler_name,
                        "filePath": handler_file,
                        "startLine": 10,
                        "endLine": 15,
                        "content": "handler source code",
                    },
                    "outgoing": {"calls": []},
                    "_audit_depth": 0,
                },
            },
            "edges": [
                {"from": "uid:handler", "to": "uid:callee", "type": "CALLS"}
            ],
            "coverage": {
                "status": coverage_status,
                "epistemic": "exact",
                "boundaries": [],
                "max_depth": 8,
                "reached_depth": 1,
                "visited_count": 2,
                "resolved_count": 2,
                "unresolved_count": 0,
                "truncated_count": 0,
                "unresolved": [],
                "truncated": [],
            },
        },
    }


class TestSlimForAudit:
    def test_handler_marked_and_sorted_first(self):
        full = _full_payload()
        result = slim_for_audit(full)
        contents = result["content"]
        assert len(contents) == 2
        assert contents[0]["kind"] == "handler"
        assert contents[0]["name"] == "updateExpire"
        assert contents[0]["depth"] == 0
        assert contents[1]["kind"] == "callee"
        assert contents[1]["name"] == "doService"
        assert contents[1]["depth"] == 1

    def test_handler_uid_included(self):
        full = _full_payload()
        result = slim_for_audit(full)
        handler = result["content"][0]
        assert handler["uid"] == "uid:handler"

    def test_edges_and_coverage_included(self):
        full = _full_payload()
        result = slim_for_audit(full)
        assert len(result["edges"]) == 1
        assert result["edges"][0]["type"] == "CALLS"
        assert result["coverage"]["status"] == "complete"
        assert result["coverage"]["resolved_count"] == 2

    def test_partial_coverage_preserved(self):
        full = _full_payload(coverage_status="partial")
        result = slim_for_audit(full)
        assert result["coverage"]["status"] == "partial"

    def test_empty_symbols(self):
        full = _full_payload()
        full["gitnexus"]["symbols"] = {}
        result = slim_for_audit(full)
        assert result["content"] == []

    def test_no_content_skipped(self):
        full = _full_payload()
        full["gitnexus"]["symbols"]["uid:handler"]["symbol"]["content"] = ""
        result = slim_for_audit(full)
        assert len(result["content"]) == 1
        assert result["content"][0]["kind"] == "callee"

    def test_backward_compat_fields(self):
        full = _full_payload()
        result = slim_for_audit(full)
        assert "api" in result
        assert "inputs" in result
        assert "outputs" in result
        assert "content" in result


# ---------------------------------------------------------------------------
# _traverse_call_graph — coverage tracking
# ---------------------------------------------------------------------------


class TestTraverseCallGraphCoverage:
    def test_coverage_complete(self, tmp_path: Path):
        src = tmp_path / "src" / "A.java"
        src.parent.mkdir(parents=True)
        src.write_text("line\n" * 5 + "public void entry() {}\n", encoding="utf-8")

        ctx_response = {
            "status": "found",
            "epistemic": "exact",
            "symbol": {
                "uid": "Method:A.entry#1",
                "name": "entry",
                "filePath": "src/A.java",
                "startLine": 5,
                "endLine": 5,
                "content": "public void entry() {}",
            },
            "outgoing": {"calls": []},
            "incoming": {},
        }

        with patch(
            "tools.gitnexus_audit.export_endpoint.run_gitnexus",
            return_value=ctx_response,
        ):
            symbols, edges, coverage = _traverse_call_graph(
                "entry", "src/A.java", tmp_path, max_depth=8
            )

        assert coverage["status"] == "complete"
        assert coverage["epistemic"] == "exact"
        assert coverage["visited_count"] == 1
        assert coverage["resolved_count"] == 1
        assert coverage["unresolved_count"] == 0
        assert coverage["truncated_count"] == 0
        assert coverage["reached_depth"] == 0
        assert len(symbols) == 1

    def test_coverage_unresolved_on_error(self, tmp_path: Path):
        with patch(
            "tools.gitnexus_audit.export_endpoint.run_gitnexus",
            side_effect=RuntimeError("gitnexus crashed"),
        ):
            symbols, edges, coverage = _traverse_call_graph(
                "missing", "src/X.java", tmp_path, max_depth=8
            )

        assert coverage["status"] == "partial"
        assert coverage["unresolved_count"] == 1
        assert coverage["resolved_count"] == 0
        assert len(coverage["unresolved"]) == 1
        assert "context_error" in coverage["unresolved"][0]["reason"]
        assert len(symbols) == 0

    def test_coverage_unresolved_on_not_found(self, tmp_path: Path):
        with patch(
            "tools.gitnexus_audit.export_endpoint.run_gitnexus",
            return_value={"status": "not_found"},
        ):
            symbols, edges, coverage = _traverse_call_graph(
                "ghost", "src/G.java", tmp_path, max_depth=8
            )

        assert coverage["status"] == "partial"
        assert coverage["unresolved_count"] == 1
        assert "status:not_found" in coverage["unresolved"][0]["reason"]

    def test_coverage_truncated_at_max_depth(self, tmp_path: Path):
        src = tmp_path / "src" / "A.java"
        src.parent.mkdir(parents=True)
        src.write_text("line\n" * 5 + "public void entry() {}\n", encoding="utf-8")

        ctx_response = {
            "status": "found",
            "epistemic": "exact",
            "symbol": {
                "uid": "Method:A.entry#1",
                "name": "entry",
                "filePath": "src/A.java",
                "startLine": 5,
                "endLine": 5,
                "content": "public void entry() {}",
            },
            "outgoing": {
                "calls": [
                    {"name": "deep", "filePath": "src/Deep.java", "uid": ""},
                ]
            },
            "incoming": {},
        }

        with patch(
            "tools.gitnexus_audit.export_endpoint.run_gitnexus",
            return_value=ctx_response,
        ):
            symbols, edges, coverage = _traverse_call_graph(
                "entry", "src/A.java", tmp_path, max_depth=0
            )

        assert coverage["status"] == "partial"
        assert coverage["truncated_count"] == 1
        assert len(coverage["truncated"]) == 1
        assert coverage["truncated"][0]["name"] == "deep"
        assert coverage["resolved_count"] == 1

    def test_coverage_lower_bound_epistemic(self, tmp_path: Path):
        src = tmp_path / "src" / "A.java"
        src.parent.mkdir(parents=True)
        src.write_text("line\n" * 5 + "public void entry() {}\n", encoding="utf-8")

        ctx_response = {
            "status": "found",
            "epistemic": "lower-bound",
            "boundaries": [{"type": "interface_dispatch"}],
            "symbol": {
                "uid": "Method:A.entry#1",
                "name": "entry",
                "filePath": "src/A.java",
                "startLine": 5,
                "endLine": 5,
                "content": "public void entry() {}",
            },
            "outgoing": {"calls": []},
            "incoming": {},
        }

        with patch(
            "tools.gitnexus_audit.export_endpoint.run_gitnexus",
            return_value=ctx_response,
        ):
            symbols, edges, coverage = _traverse_call_graph(
                "entry", "src/A.java", tmp_path, max_depth=8
            )

        assert coverage["status"] == "partial"
        assert coverage["epistemic"] == "lower-bound"
        assert len(coverage["boundaries"]) == 1

    def test_self_loop_filtered(self, tmp_path: Path):
        src = tmp_path / "src" / "A.java"
        src.parent.mkdir(parents=True)
        src.write_text("line\n" * 5 + "public void entry() {}\n", encoding="utf-8")

        ctx_response = {
            "status": "found",
            "epistemic": "exact",
            "symbol": {
                "uid": "Method:A.entry#1",
                "name": "entry",
                "filePath": "src/A.java",
                "startLine": 5,
                "endLine": 5,
                "content": "public void entry() {}",
            },
            "outgoing": {
                "calls": [
                    {"name": "entry", "filePath": "src/A.java", "uid": ""},
                ]
            },
            "incoming": {},
        }

        with patch(
            "tools.gitnexus_audit.export_endpoint.run_gitnexus",
            return_value=ctx_response,
        ):
            symbols, edges, coverage = _traverse_call_graph(
                "entry", "src/A.java", tmp_path, max_depth=8
            )

        # Self-loop should not cause infinite recursion or extra visits
        assert coverage["visited_count"] == 1
        assert coverage["resolved_count"] == 1


# ---------------------------------------------------------------------------
# Typed errors
# ---------------------------------------------------------------------------


class TestTypedErrors:
    def test_not_found_is_value_error(self):
        exc = EndpointNotFoundError("no match")
        assert isinstance(exc, ValueError)
        assert exc.code == "api_not_found"

    def test_ambiguous_is_value_error(self):
        candidates = [{"a": 1}, {"b": 2}]
        exc = EndpointAmbiguousError("2 hits", candidates)
        assert isinstance(exc, ValueError)
        assert exc.code == "ambiguous_api_match"
        assert exc.candidates == candidates

    def test_ambiguous_caught_by_value_error(self):
        with pytest.raises(ValueError):
            raise EndpointAmbiguousError("x", [])
