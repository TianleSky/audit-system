import pytest

from orchestration.support.review_enrichment import enrich_endpoints_with_review


class _FakeResult:
    def __init__(self, rows):
        self._rows = rows

    def fetchall(self):
        return self._rows


class _FakeSession:
    def __init__(self, rows):
        self.rows = rows
        self.statement = None
        self.params = None

    async def execute(self, statement, params):
        self.statement = statement
        self.params = params
        return _FakeResult(self.rows)


class _FakeSessionScope:
    def __init__(self, session):
        self.session = session

    async def __aenter__(self):
        return self.session

    async def __aexit__(self, exc_type, exc, tb):
        return False


@pytest.mark.asyncio
async def test_enrich_endpoints_with_review_updates_matching_endpoints():
    session = _FakeSession([
        (1, False, True, "confirmed"),
        (3, True, False, "rejected"),
    ])

    def session_scope():
        return _FakeSessionScope(session)

    endpoints = [{"id": 1, "path": "/a"}, {"id": 2, "path": "/b"}]

    updated = await enrich_endpoints_with_review(
        "task-1", endpoints, session_scope_factory=session_scope
    )

    assert updated == 1
    assert session.params == {"tid": "task-1"}
    assert "FROM endpoints" in str(session.statement)
    assert endpoints[0]["auth_effective"] is False
    assert endpoints[0]["auth_bypass_risk"] is True
    assert endpoints[0]["auth_review_status"] == "confirmed"
    assert "auth_effective" not in endpoints[1]

