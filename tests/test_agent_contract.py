"""Tests for the unified agent contract (P2-1)."""

from core.agent_contract import contract_error, AgentArtifact, EvidenceRef
from orchestration.support.contracts import validate_audit_inputs


class TestContractError:
    def test_basic(self):
        e = contract_error("code1", "msg1", source="test")
        assert e["code"] == "code1"
        assert e["message"] == "msg1"
        assert e["recoverable"] is True
        assert e["source"] == "test"

    def test_non_recoverable(self):
        e = contract_error("code2", "msg2", recoverable=False)
        assert e["recoverable"] is False


class TestAgentArtifact:
    def test_defaults(self):
        a = AgentArtifact()
        assert a.schema_version == "agent_io_v1"
        assert a.status == "success"
        assert a.next_action == "continue"
        assert a.result == {}

    def test_to_dict(self):
        a = AgentArtifact(
            task_id="t1",
            phase="audit",
            agent="audit",
            artifact_type="audit_plan",
            status="blocked",
            errors=[contract_error("e1", "m1")],
        )
        d = a.to_dict()
        assert d["status"] == "blocked"
        assert d["errors"][0]["code"] == "e1"


class TestEvidenceRef:
    def test_to_dict(self):
        r = EvidenceRef(file_path="Foo.java", line=42, vulnerability_id="sqli")
        d = r.to_dict()
        assert d["file_path"] == "Foo.java"
        assert d["line"] == 42
        assert d["vulnerability_id"] == "sqli"


class TestValidateAuditInputs:
    def test_valid_inputs(self):
        r = validate_audit_inputs(
            [{"id": 1, "http_method": "GET", "path": "/x"}],
        )
        assert r["status"] == "success"
        assert r["allowed_action"] == "continue"

    def test_empty_endpoints_blocked(self):
        r = validate_audit_inputs([])
        assert r["status"] == "partial"
        assert r["allowed_action"] == "blocked"
        assert "endpoints" in r["missing_fields"]

    def test_missing_fields(self):
        r = validate_audit_inputs([{"id": 1}])
        assert "endpoint.http_method" in r["missing_fields"]
        assert "endpoint.path" in r["missing_fields"]
