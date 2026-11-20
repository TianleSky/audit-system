"""Strip empty / default noise from expanded inputs and outputs."""

from __future__ import annotations

from typing import Any

WRAPPER_TYPES = {"ReturnVo", "Result", "ApiResult", "ResponseEntity"}
_GENERIC_DESCRIPTION_SUFFIX = " data object"


def compact_input_field(field: dict[str, Any]) -> dict[str, Any]:
    """Keep only audit-useful keys on a DTO/scalar input field."""
    out: dict[str, Any] = {
        "name": field["name"],
        "type": field.get("type", "String"),
    }
    binding = field.get("binding")
    if binding:
        out["binding"] = binding
    if field.get("sensitive"):
        out["sensitive"] = True
    if field.get("risk_hint"):
        out["risk_hint"] = field["risk_hint"]
    validations = field.get("validations") or []
    if validations:
        out["validations"] = validations
    description = (field.get("description") or "").strip()
    if description:
        out["description"] = description
    if field.get("used_in_query"):
        out["used_in_query"] = True
        if field.get("query_role"):
            out["query_role"] = field["query_role"]
        if field.get("db_column"):
            out["db_column"] = field["db_column"]
    default = field.get("default")
    if default is not None:
        out["default"] = default
    return out


def compact_input_param(param: dict[str, Any]) -> dict[str, Any]:
    """Compact a top-level request parameter."""
    out: dict[str, Any] = {
        "name": param["name"],
        "type": param.get("type", "String"),
        "binding": param.get("binding", "unknown"),
    }
    binding_ann = (param.get("binding_annotation") or "").strip()
    if binding_ann:
        out["binding_annotation"] = binding_ann
    if param.get("is_dto"):
        out["is_dto"] = True
        fields = param.get("fields") or []
        if fields:
            out["fields"] = [compact_input_field(f) for f in fields if f.get("name")]
    else:
        if param.get("sensitive"):
            out["sensitive"] = True
        validations = param.get("validations") or []
        if validations:
            out["validations"] = validations
        description = (param.get("description") or "").strip()
        if description and not description.endswith(_GENERIC_DESCRIPTION_SUFFIX):
            out["description"] = description
    return out


def compact_inputs(inputs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [compact_input_param(p) for p in inputs if p.get("name")]


def compact_output_field(field: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": field["name"],
        "type": field.get("type", "String"),
    }
    if field.get("sensitive"):
        out["sensitive"] = True
    if field.get("risk_hint"):
        out["risk_hint"] = field["risk_hint"]
    description = (field.get("description") or "").strip()
    if description:
        out["description"] = description
    nested = field.get("fields")
    if nested:
        out["fields"] = [compact_output_field(f) for f in nested if f.get("name")]
    item_type = field.get("item_type")
    if item_type:
        out["item_type"] = item_type
    return out


def compact_outputs(outputs: dict[str, Any] | None) -> dict[str, Any]:
    """Drop wrapper boilerplate; keep return type + meaningful payload fields."""
    if not outputs:
        return {}

    # Already compact (from expand_response or prior pass)
    if outputs.get("data_fields") is not None or outputs.get("fields") is not None:
        out: dict[str, Any] = {}
        if outputs.get("return_type"):
            out["return_type"] = outputs["return_type"]
        if outputs.get("data_type"):
            out["data_type"] = outputs["data_type"]
        if outputs.get("data_fields") is not None:
            out["data_fields"] = [
                compact_output_field(f) for f in outputs["data_fields"] if f.get("name")
            ]
        if outputs.get("fields") is not None:
            out["fields"] = [
                compact_output_field(f) for f in outputs["fields"] if f.get("name")
            ]
        return out

    return_type = outputs.get("return_type")
    body = outputs.get("body") or {}
    body_fields = body.get("fields") or []
    body_name = body.get("name") or body.get("raw")

    out: dict[str, Any] = {}
    if return_type:
        out["return_type"] = return_type

    # Envelope types (ReturnVo / Result) — only when body itself is a wrapper
    if body_name in WRAPPER_TYPES:
        data_field = next((f for f in body_fields if f.get("name") == "data"), None)
        if data_field:
            data_type = data_field.get("type")
            if data_type and data_type != "T":
                out["data_type"] = data_type
            nested = data_field.get("fields") or []
            if nested:
                out["data_fields"] = [compact_output_field(f) for f in nested if f.get("name")]
            return out

    # Already unwrapped inner type (PagerModel, ModelInfo, …)
    if body_fields:
        if body_name:
            out["data_type"] = body_name
        out["data_fields"] = [compact_output_field(f) for f in body_fields if f.get("name")]
        return out

    return out