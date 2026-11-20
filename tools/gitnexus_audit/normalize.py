"""Normalize raw API records into Security IR for LLM consumption."""

from __future__ import annotations

from typing import Any

USER_INPUT_TYPES = {"String", "int", "Integer", "long", "Long", "double", "Double", "float", "Float"}
SENSITIVE_PARAM_NAMES = {"vin", "accountid", "userid", "deviceid", "phone", "mobile", "id"}
RESOURCE_ID_NAMES = {"vin", "accountid", "userid", "id", "txid"}


def _infer_source(param: dict[str, str]) -> str:
    name = param["name"].lower()
    ptype = param.get("type", "")

    if name in {"tokencontext", "request", "response", "model", "bindingresult"}:
        return "SYSTEM"

    if ptype in USER_INPUT_TYPES or name in SENSITIVE_PARAM_NAMES:
        return "USER_INPUT"

    return "SYSTEM"


def _risk_tags(api: dict[str, Any], inputs: list[dict[str, str]], auth: dict[str, Any]) -> list[str]:
    tags: list[str] = []

    user_inputs = [i for i in inputs if i["source"] == "USER_INPUT"]
    resource_ids = [
        i for i in user_inputs if i["name"].lower().replace("_", "") in RESOURCE_ID_NAMES
    ]

    if resource_ids and not auth.get("has_auth_check"):
        tags.append("POTENTIAL_BOLA")

    sensitive = [
        i
        for i in user_inputs
        if i["name"].lower().replace("_", "") in SENSITIVE_PARAM_NAMES
    ]
    if sensitive:
        tags.append("SENSITIVE_INPUT")

    if user_inputs and not auth.get("has_auth_check"):
        tags.append("NO_AUTH")

    return sorted(set(tags))


def risk_tags_from_fields(
    fields: list[dict[str, Any]],
    auth: dict[str, Any],
) -> list[str]:
    """Compute risk tags from expanded input fields + auth."""
    tags: list[str] = []
    user_fields = [f for f in fields if f.get("source") == "USER_INPUT"]
    resource_ids = [
        f for f in user_fields
        if f.get("name", "").lower().replace("_", "") in RESOURCE_ID_NAMES
    ]
    sensitive = [
        f for f in user_fields
        if f.get("sensitive") or f.get("name", "").lower().replace("_", "") in SENSITIVE_PARAM_NAMES
    ]

    if resource_ids and not auth.get("has_auth_check"):
        tags.append("POTENTIAL_BOLA")
    if sensitive:
        tags.append("SENSITIVE_INPUT")
    if user_fields and not auth.get("has_auth_check"):
        tags.append("NO_AUTH")
    return sorted(set(tags))


def normalize_api(api: dict[str, Any]) -> dict[str, Any]:
    """Convert extracted API structure into stable Security IR."""
    inputs = []
    for param in api.get("parameters", []):
        inputs.append(
            {
                "name": param["name"],
                "source": _infer_source(param),
                "type": param.get("type", "String"),
            }
        )

    auth = api.get("auth") or {"has_auth_check": False, "auth_methods": []}
    data_flow = api.get("data_flow") or {"service_calls": [], "dao_calls": []}

    return {
        "api": {
            "id": f"{api['controller']}.{api['function']}",
            "path": api.get("path"),
            "method": api.get("http_method", "UNKNOWN"),
            "controller": api["controller"],
            "function": api["function"],
            "description": api.get("description") or "",
        },
        "inputs": inputs,
        "auth": {
            "has_auth_check": bool(auth.get("has_auth_check")),
            "auth_methods": list(auth.get("auth_methods") or []),
        },
        "data_flow": {
            "service_calls": list(data_flow.get("service_calls") or []),
            "dao_calls": list(data_flow.get("dao_calls") or []),
        },
        "risk_tags": _risk_tags(api, inputs, auth),
    }