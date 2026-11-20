"""TaskHandoff structured context tests (P1-2)."""

from core.handoff import TaskHandoff


class TestTaskHandoffFields:
    def test_defaults(self):
        h = TaskHandoff(from_phase="audit", to_phase="reflection")
        assert h.status == "success"
        assert h.artifact_refs == []
        assert h.evidence_refs == []
        assert h.known_gaps == []
        assert h.next_action == "continue"

    def test_roundtrip(self):
        h = TaskHandoff(
            from_phase="audit",
            to_phase="reflection",
            summary="found 2 vulns",
            status="partial",
            artifact_refs=[{"artifact_type": "audit_plan", "artifact_key": "global"}],
            evidence_refs=[{"file_path": "Dao.java", "line": 42}],
            known_gaps=["audit_plan blocked"],
            next_action="manual_review",
        )
        d = h.to_dict()
        assert d["status"] == "partial"
        assert d["next_action"] == "manual_review"
        h2 = TaskHandoff.from_dict(d)
        assert h2.status == "partial"
        assert h2.artifact_refs == h.artifact_refs
        assert h2.known_gaps == h.known_gaps


class TestPromptContext:
    def test_evidence_refs_not_collapsed(self):
        """evidence_refs should show real paths, not N-items placeholder."""
        h = TaskHandoff(
            from_phase="audit",
            to_phase="reflection",
            evidence_refs=[
                {"file_path": "Dao.java", "line": 42, "vulnerability_id": "sqli"},
                {"file_path": "Ctrl.java", "line": 10},
            ],
        )
        text = h.to_prompt_context()
        assert "Dao.java:42" in text
        assert "Ctrl.java:10" in text
        assert "<" not in text

    def test_status_shown_when_not_success(self):
        h = TaskHandoff(from_phase="audit", to_phase="reflection", status="blocked")
        text = h.to_prompt_context()
        assert "blocked" in text

    def test_artifact_refs_shown(self):
        h = TaskHandoff(
            from_phase="asset_mapping",
            to_phase="arch_audit",
            artifact_refs=[
                {"artifact_type": "endpoint_collection", "artifact_key": "default",
                 "description": "30 endpoints"},
            ],
        )
        text = h.to_prompt_context()
        assert "endpoint_collection" in text
        assert "30 endpoints" in text

    def test_known_gaps_shown(self):
        h = TaskHandoff(
            from_phase="arch_audit",
            to_phase="reflection_auth",
            known_gaps=["phase3 filter profile failed"],
        )
        text = h.to_prompt_context()
        assert "Known gaps" in text
        assert "phase3 filter profile failed" in text

    def test_context_data_prompt_is_compact_summary(self):
        """context_data should not expand raw dict/list payloads into prompts."""
        h = TaskHandoff(
            from_phase="audit",
            to_phase="reflection",
            context_data={"audit_plan": {"selected_types": ["sqli"]}, "endpoints": [1, 2, 3]},
        )
        text = h.to_prompt_context()
        assert "Context summary" in text
        assert '"count": 3' in text
        assert "selected_types" in text  # key name only, not the full list payload
        assert '"sqli"' not in text
        assert "<" not in text
