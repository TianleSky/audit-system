"""Tests for event display mappings."""

from core.event_display import HOOK_EVENTS, HOOK_NEXT_START, emit_fields_for_stage, stage_db


def test_recon_done_maps_to_asset_mapping_agent():
    sse_type, msg, stage = HOOK_EVENTS["recon_done"]
    assert sse_type == "phase_complete"
    assert "资产测绘" in msg
    assert stage == "asset_mapping"
    agent, db_phase = emit_fields_for_stage(stage)
    assert agent == "asset_mapping"
    assert db_phase == "recon"


def test_recon_done_next_is_arch_audit():
    next_msg, next_stage = HOOK_NEXT_START["recon_done"]
    assert "架构" in next_msg
    assert next_stage == "arch_audit"
    agent, db_phase = emit_fields_for_stage(next_stage)
    assert agent == "arch_audit"


def test_arch_audit_stage_fields():
    agent, db_phase, stage = stage_db("arch_audit")
    assert agent == "arch_audit"
    assert db_phase == "recon"
    assert stage == "arch_audit"
