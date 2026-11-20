"""H2: db.repository 集中读查询结构性测试。"""
from __future__ import annotations

from contextlib import asynccontextmanager

import pytest


ENDPOINT_KEYS = {
    "id", "http_method", "path", "controller", "function_name", "file_path",
    "start_line", "end_line", "auth_status", "auth_type", "auth_methods",
    "auth_evidence", "inputs", "outputs", "description", "security_annotations",
    # V2 鉴权决策摘要(§5.2)
    "auth_analysis_state", "auth_mode", "auth_reason_code", "auth_evidence_grade",
    "auth_decision_source", "auth_decision_id", "auth_analyzer_version",
    "auth_source_commit", "auth_analyzed_at",
}

SECURITY_PROFILE_KEYS = {
    "auth_framework", "auth_mechanism", "tech_stack", "has_global_input_filter",
    "has_global_output_filter", "input_filter_conclusion", "output_filter_conclusion",
    "summary", "auth_methods",
}

BLACKBOARD_KEYS = {
    "fact_id", "kind", "name", "written_by", "conclusion",
    "scope_endpoint_ids", "scope_vuln_types", "evidence_grade",
}


class _FakeResult:
    def __init__(self, rows, *, first_row=None, mappings_rows=None):
        self._rows = rows
        self._first = first_row
        self._mappings = mappings_rows

    def fetchall(self):
        return self._rows

    def first(self):
        return self._first

    def mappings(self):
        return self

    def all(self):
        return self._mappings or []


class _FakeSession:
    def __init__(self, *, endpoint_rows=None, security_row=None, blackboard_rows=None):
        self._endpoint_rows = endpoint_rows or []
        self._security_row = security_row
        self._blackboard_rows = blackboard_rows or []

    async def execute(self, stmt, params=None):
        sql = str(stmt)
        if "FROM endpoints" in sql:
            return _FakeResult(self._endpoint_rows)
        if "FROM security_profile" in sql:
            return _FakeResult([], first_row=self._security_row)
        if "FROM blackboard_facts" in sql:
            return _FakeResult([], mappings_rows=self._blackboard_rows)
        raise AssertionError(f"unexpected SQL: {sql}")


def _patch_session(monkeypatch, session: _FakeSession):
    @asynccontextmanager
    async def fake_scope():
        yield session

    monkeypatch.setattr("db.repository.session_scope", fake_scope)


@pytest.mark.asyncio
async def test_load_endpoints_keys_defaults_and_json_parsing(monkeypatch):
    from db.repository import load_endpoints

    rows = [(
        1, "GET", "/api/x", "Ctrl", "fn", "src/Ctrl.java",
        10, 20, "required", "jwt",
        '["Bearer"]', '{"note": "ok"}', '["id"]', '["result"]', "desc",
        '[{"type": "csrf"}]',
        "proved", "mandatory", "filter_chain_hit", "complete",
        "rule_engine", "dec-1", "v2.0", "abc123", "2026-08-04T00:00:00Z",
    )]
    _patch_session(monkeypatch, _FakeSession(endpoint_rows=rows))

    eps = await load_endpoints("t1")
    assert len(eps) == 1
    assert set(eps[0].keys()) == ENDPOINT_KEYS
    assert eps[0]["auth_status"] == "unauth"
    assert eps[0]["auth_methods"] == ["Bearer"]
    assert eps[0]["auth_evidence"] == {"note": "ok"}
    assert eps[0]["inputs"] == ["id"]
    assert eps[0]["security_annotations"] == [{"type": "csrf"}]
    assert eps[0]["auth_analysis_state"] == "proved"
    assert eps[0]["auth_mode"] == "mandatory"
    assert eps[0]["auth_reason_code"] == "filter_chain_hit"
    assert eps[0]["auth_evidence_grade"] == "complete"
    assert eps[0]["auth_decision_source"] == "rule_engine"
    assert eps[0]["auth_decision_id"] == "dec-1"


@pytest.mark.asyncio
async def test_load_endpoints_null_jsonb_defaults_to_empty(monkeypatch):
    from db.repository import load_endpoints

    rows = [(
        2, "POST", "/y", None, None, None,
        None, None, None, None,
        None, None, None, None, None, None,
        None, None, None, None, None, None, None, None, None,
    )]
    _patch_session(monkeypatch, _FakeSession(endpoint_rows=rows))

    ep = (await load_endpoints("t2"))[0]
    assert ep["auth_status"] == "unauth"
    assert ep["auth_methods"] == []
    assert ep["inputs"] == []
    assert ep["security_annotations"] == []
    assert ep["description"] == ""
    # V2 摘要字段全部落默认值
    assert ep["auth_analysis_state"] == "incomplete"
    assert ep["auth_mode"] == "none"
    assert ep["auth_reason_code"] == "analysis_not_completed"
    assert ep["auth_evidence_grade"] == "none"
    assert ep["auth_decision_source"] == "default_unauth"
    assert ep["auth_decision_id"] is None
    assert ep["auth_analyzer_version"] == ""
    assert ep["auth_source_commit"] == ""
    assert ep["auth_analyzed_at"] is None


@pytest.mark.asyncio
async def test_load_security_profile_none_when_missing(monkeypatch):
    from db.repository import load_security_profile

    _patch_session(monkeypatch, _FakeSession(security_row=None))
    assert await load_security_profile("t-none") is None


@pytest.mark.asyncio
async def test_load_security_profile_keys_defaults_and_json(monkeypatch):
    from db.repository import load_security_profile

    row = (
        "Spring Security", "JWT", '["java", "spring"]',
        True, False,
        '{"has_filter": true}', '{"has_filter": false}',
        "summary text", '{"jwt": {"enabled": true}}',
    )
    _patch_session(monkeypatch, _FakeSession(security_row=row))

    sp = await load_security_profile("t3")
    assert sp is not None
    assert set(sp.keys()) == SECURITY_PROFILE_KEYS
    assert sp["tech_stack"] == ["java", "spring"]
    assert sp["input_filter_conclusion"] == {"has_filter": True}
    assert sp["auth_methods"] == {"jwt": {"enabled": True}}


@pytest.mark.asyncio
async def test_load_security_profile_auth_methods_defaults_empty_dict(monkeypatch):
    from db.repository import load_security_profile

    row = ("fw", "mech", None, None, None, None, None, None, None)
    _patch_session(monkeypatch, _FakeSession(security_row=row))

    sp = await load_security_profile("t4")
    assert sp is not None
    assert sp["auth_methods"] == {}
    assert sp["tech_stack"] == []


@pytest.mark.asyncio
async def test_load_blackboard_facts_structure_and_defaults(monkeypatch):
    from db.repository import load_blackboard_facts

    bb_rows = [
        {
            "id": 10, "kind": "filter", "name": "XSSFilter",
            "written_by": "arch_audit", "conclusion": "global",
            "scope_endpoint_ids": [1, 2], "scope_vuln_types": ["xss"],
            "evidence_grade": "complete",
        },
        {
            "id": 11, "kind": "sanitizer", "name": None,
            "written_by": None, "conclusion": None,
            "scope_endpoint_ids": None, "scope_vuln_types": None,
            "evidence_grade": None,
        },
    ]
    _patch_session(monkeypatch, _FakeSession(blackboard_rows=bb_rows))

    facts = await load_blackboard_facts("t5")
    assert len(facts) == 2
    assert set(facts[0].keys()) == BLACKBOARD_KEYS
    assert facts[0]["fact_id"] == 10
    assert facts[1]["name"] == ""
    assert facts[1]["scope_endpoint_ids"] == []
    assert facts[1]["scope_vuln_types"] == []
    assert facts[1]["evidence_grade"] == "weak"
