from agents.recon_common import EndpointData
from core.intent import AuditIntent
from orchestration.support.endpoint_state import absorb_agent_endpoints


def test_absorb_agent_endpoints_merges_db_ids_and_filters_interfaces():
    intent = AuditIntent(
        audit_mode="interface",
        target_interfaces=["/api/user/*"],
    )
    endpoints = [
        EndpointData(http_method="GET", path="/api/user/list"),
        EndpointData(http_method="POST", path="/api/login"),
    ]

    out = absorb_agent_endpoints(
        endpoints,
        {("GET", "/api/user/list"): 42, ("POST", "/api/login"): 99},
        intent,
    )

    assert len(out) == 1
    assert out[0]["id"] == 42
    assert out[0]["path"] == "/api/user/list"


def test_vuln_catalog_filters_user_types():
    from orchestration.stages.audit import _vuln_catalog

    full = _vuln_catalog()
    selected = _vuln_catalog("sqli；idor")

    assert len(full) > len(selected)
    assert [item["id"] for item in selected] == ["sqli", "idor"]


def test_vuln_catalog_passthrough_unknown_user_types():
    from orchestration.stages.audit import _vuln_catalog

    selected = _vuln_catalog(["custom_audit_target"])
    assert len(selected) == 1
    assert selected[0]["id"] == "custom_audit_target"
    assert selected[0]["source"] == "user_input"
