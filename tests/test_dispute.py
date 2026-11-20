"""M3a 争议补证契约层 + 数据层测试。"""

from __future__ import annotations

import json
import uuid

import pytest
from sqlalchemy import text

from agents.reflection_agent import ReflectionResult, parse_reflection_result
from db.migrate import run_migrations
from db.session import get_engine
from orchestration.dispute import create_dispute_cases, plan_reproof, resolve_or_escalate


class TestParseDisputeFields:
    def test_parse_dispute_fields(self):
        output = json.dumps({
            "conclusion": "insufficient_evidence",
            "evidence": [],
            "requires_dispute_case": True,
            "conflict_type": "call_chain_gap",
            "missing_evidence": ["handler callee"],
            "required_action": "missing_call_chain",
        })
        r = parse_reflection_result(output, "vuln", 42)
        assert r is not None
        assert r.requires_dispute_case is True
        assert r.conflict_type == "call_chain_gap"
        assert r.missing_evidence == ["handler callee"]
        assert r.required_action == "missing_call_chain"

    def test_parse_invalid_required_action_normalized(self):
        output = json.dumps({
            "conclusion": "agree",
            "required_action": "bogus_action",
        })
        r = parse_reflection_result(output, "vuln", 1)
        assert r is not None
        assert r.required_action == ""


class TestPlanReproof:
    def test_missing_call_chain(self):
        assert plan_reproof({"required_action": "missing_call_chain"}) == "reproof_audit"

    def test_missing_auth_evidence(self):
        assert plan_reproof({"required_action": "missing_auth_evidence"}) == "reproof_auth"

    def test_protection_conflict_manual(self):
        assert plan_reproof({"required_action": "protection_conflict"}) is None

    def test_business_impact_unclear_manual(self):
        assert plan_reproof({"required_action": "business_impact_unclear"}) is None


async def _db_reachable() -> bool:
    try:
        engine = get_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


@pytest.mark.asyncio
async def test_create_and_resolve_dispute_cases():
    if not await _db_reachable():
        pytest.skip("PostgreSQL 不可达")

    engine = get_engine()
    await run_migrations(engine)

    task_id = str(uuid.uuid4())
    async with engine.begin() as conn:
        await conn.execute(text(
            "INSERT INTO tasks (id, repo_path, repo_type, audit_mode) "
            "VALUES (:id, '/tmp', 'local', 'full_project')"
        ), {"id": task_id})
        await conn.execute(text(
            "INSERT INTO endpoints (task_id, http_method, path) VALUES (:tid, 'GET', '/a')"
        ), {"tid": task_id})
        row = (await conn.execute(text(
            "SELECT id FROM endpoints WHERE task_id = :tid"
        ), {"tid": task_id})).first()
        endpoint_id = row[0]

    review_results = [
        ReflectionResult(
            target_type="vuln",
            target_id="v1",
            endpoint_id=endpoint_id,
            requires_dispute_case=True,
            required_action="missing_call_chain",
            conflict_type="call_chain_gap",
            original_conclusion={"vuln_type": "sqli"},
            feedback={"conclusion": "insufficient_evidence"},
        ),
        ReflectionResult(
            target_type="vuln",
            target_id="v2",
            endpoint_id=endpoint_id,
            requires_dispute_case=True,
            required_action="protection_conflict",
            conflict_type="filter_mismatch",
            original_conclusion={"vuln_type": "xss"},
            feedback={"conclusion": "disagree"},
        ),
        ReflectionResult(
            target_type="vuln",
            target_id="v3",
            requires_dispute_case=False,
        ),
    ]

    summaries = await create_dispute_cases(task_id, review_results)
    assert len(summaries) == 2

    result = await resolve_or_escalate(task_id, summaries, round_=0, max_round=2)
    assert len(result["open"]) == 1
    assert result["open"][0]["required_action"] == "missing_call_chain"
    assert "reproof_audit" in result["targets"]
    assert len(result["manual"]) == 1

    async with engine.connect() as conn:
        rows = (await conn.execute(text(
            "SELECT dispute_id, status, required_action FROM dispute_case "
            "WHERE task_id = :tid ORDER BY required_action"
        ), {"tid": task_id})).fetchall()
        assert len(rows) == 2
        statuses = {r[2]: r[1] for r in rows}
        assert statuses["missing_call_chain"] == "resolving"
        assert statuses["protection_conflict"] == "manual_review"
