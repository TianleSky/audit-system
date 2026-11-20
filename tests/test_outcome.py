from db.enums import TaskStatus
from langgraph.graph import END
from orchestration.graph import _route_after_audit
from orchestration.outcome import evaluate_task_outcome


def test_phase_errors_make_degraded_not_failed():
    outcome = evaluate_task_outcome(
        cancelled=False,
        error="",
        phase_errors={"asset_mapping": "route_map failed"},
    )

    assert outcome.status == TaskStatus.DEGRADED
    assert outcome.success is True
    assert outcome.degraded is True
    assert outcome.warnings == ["asset_mapping: route_map failed"]


def test_blocked_phase_error_is_failed():
    outcome = evaluate_task_outcome(
        cancelled=False,
        error="",
        phase_errors={"audit": "blocked:vuln_catalog: empty catalog"},
    )

    assert outcome.status == TaskStatus.FAILED
    assert outcome.success is False
    assert outcome.error == "audit: blocked:vuln_catalog: empty catalog"


def test_route_after_audit_stops_on_blocked_error():
    route = _route_after_audit({
        "cancelled": False,
        "enable_reflection": True,
        "need_report": True,
        "phases": ["reflection_vuln", "report"],
        "phase_errors": {"audit": "blocked:vuln_catalog: empty catalog"},
    })

    assert route == END


def test_fatal_error_wins_over_phase_errors():
    outcome = evaluate_task_outcome(
        cancelled=False,
        error="graph exploded",
        phase_errors={"report": "missing template"},
    )

    assert outcome.status == TaskStatus.FAILED
    assert outcome.success is False
    assert outcome.error == "graph exploded"


def test_clean_run_is_completed():
    outcome = evaluate_task_outcome(cancelled=False, error="", phase_errors={})

    assert outcome.status == TaskStatus.COMPLETED
    assert outcome.success is True
    assert outcome.degraded is False
