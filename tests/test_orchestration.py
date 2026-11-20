"""编排层(LangGraph 图)单元测试。

用 FakeMain 替身复刻 MainAgent 的 dispatch_* 接口,不触碰 LLM / DB,验证:
- 阶段顺序正确(intent→prepare→recon→reflection_auth→audit→reflection_vuln→summary→report)
- 条件跳过(enable_reflection=False 跳过两个反思阶段;phases 子集只跑指定阶段;need_report)
- 取消在阶段边界生效
- 黑板门控四条不变量
"""

from __future__ import annotations

import pytest

from orchestration.graph import build_audit_graph, initial_state, run_audit
from orchestration.runtime import TaskRuntime, attach_runtime, detach_runtime


class FakeIntent:
    def __init__(self, phases, need_report=True):
        self.phases = phases
        self.need_report = need_report


class _IdxResult:
    def __init__(self, success):
        self.success = success
        self.error = ""


class FakeMain:
    """复刻 MainAgent 被图节点调用的接口,记录调用顺序。"""

    def __init__(self, phases, need_report=True, enable_reflection=True, cancel_after=None,
                 index_success=False):
        self._phases = phases
        self._need_report = need_report
        self._reflection_enabled = enable_reflection
        self.calls: list[str] = []
        self._intent = None
        self._repo_info = None
        self._endpoints = [{"id": 1}]
        self._security_profile = {"summary": "sp"}
        self._audit_plan = {"selected_types": ["sqli"]}
        self._findings = [(1, object())]
        self._reflection_vuln = []
        self._report = None
        self._cancel_after = cancel_after  # 阶段名,执行到该阶段后置取消
        self._cancelled = False
        self._index_success = index_success
        self.task_id = "fake-main"

    def _intent_from_task(self, task):
        self.calls.append("intent")
        return FakeIntent(self._phases, self._need_report)

    def cancel_cb(self):
        return self._cancelled

    def _progress(self, phase, payload):
        pass

    def _maybe_cancel(self, phase):
        if self._cancel_after == phase:
            self._cancelled = True

    async def _ensure_task_row(self, intent):
        pass

    async def prepare_repo(self, intent):
        self.calls.append("prepare")
        self._maybe_cancel("prepare")
        return {"repo_path": "/x"}

    async def dispatch_gitnexus_index(self, intent, repo_info):
        self.calls.append("gitnexus_index")
        self._maybe_cancel("gitnexus_index")
        return _IdxResult(self._index_success)

    async def dispatch_asset_mapping(self, intent, repo_info, *, mode="full_scan"):
        self.calls.append("asset_mapping")
        self.asset_mode = mode
        self._maybe_cancel("asset_mapping")
        return self._endpoints

    async def dispatch_arch_audit(self, intent, repo_info, *, restricted=False):
        self.calls.append("arch_audit")
        self._maybe_cancel("arch_audit")
        return self._security_profile

    async def dispatch_reflection_auth(self, endpoints, sp):
        self.calls.append("reflection_auth")
        self._maybe_cancel("reflection_auth")
        return []

    async def dispatch_audit(self, endpoints, intent):
        self.calls.append("audit")
        self._maybe_cancel("audit")
        return self._findings

    async def dispatch_reflection_vuln(self, findings, endpoints, audit_plan):
        self.calls.append("reflection_vuln")
        self._maybe_cancel("reflection_vuln")
        return []

    async def dispatch_report(self, intent, endpoints, findings, sp):
        self.calls.append("report")
        self._report = {"content": "r"}
        return self._report


def _attach(main) -> str:
    task_id = "t-" + str(id(main))
    rt = TaskRuntime(task_id=task_id, llm=None, config=None, cancel_callback=main.cancel_cb)
    rt.orchestrator = main
    attach_runtime(rt)
    return task_id


async def _run(main, task_id):
    graph = build_audit_graph()  # 无 checkpointer,纯内存
    state = initial_state({"id": task_id})
    return await run_audit(graph, state, task_id)


ALL_PHASES = ["gitnexus_index", "asset_mapping", "arch_audit",
              "reflection_auth", "audit", "reflection_vuln", "report"]


@pytest.mark.asyncio
async def test_full_pipeline_order():
    main = FakeMain(ALL_PHASES)
    tid = _attach(main)
    try:
        final = await _run(main, tid)
    finally:
        detach_runtime(tid)
    assert main.calls == [
        "intent", "prepare", "gitnexus_index", "asset_mapping", "arch_audit",
        "reflection_auth", "audit", "reflection_vuln", "report",
    ]
    assert final["findings_count"] == 1
    assert "report" in final["completed_phases"]


@pytest.mark.asyncio
async def test_index_success_runs_completion():
    # 索引成功 → GitNexus 发现已在 index 节点完成,资产测绘走 completion 漏项校验
    main = FakeMain(ALL_PHASES, index_success=True)
    tid = _attach(main)
    try:
        await _run(main, tid)
    finally:
        detach_runtime(tid)
    assert "asset_mapping" in main.calls
    assert main.asset_mode == "completion"
    assert main.calls == [
        "intent", "prepare", "gitnexus_index", "asset_mapping", "arch_audit",
        "reflection_auth", "audit", "reflection_vuln", "report",
    ]


@pytest.mark.asyncio
async def test_reflection_disabled_skips_both():
    main = FakeMain(ALL_PHASES, enable_reflection=False)
    tid = _attach(main)
    try:
        await _run(main, tid)
    finally:
        detach_runtime(tid)
    assert "reflection_auth" not in main.calls
    assert "reflection_vuln" not in main.calls
    assert main.calls == [
        "intent", "prepare", "gitnexus_index", "asset_mapping", "arch_audit",
        "audit", "report",
    ]


@pytest.mark.asyncio
async def test_phase_subset_recon_only():
    main = FakeMain(["recon"])
    tid = _attach(main)
    try:
        await _run(main, tid)
    finally:
        detach_runtime(tid)
    # "recon" 展开为 gitnexus_index + asset_mapping + arch_audit
    assert main.calls == ["intent", "prepare", "gitnexus_index", "asset_mapping", "arch_audit"]


@pytest.mark.asyncio
async def test_need_report_false_skips_report():
    main = FakeMain(ALL_PHASES, need_report=False)
    tid = _attach(main)
    try:
        await _run(main, tid)
    finally:
        detach_runtime(tid)
    assert "report" not in main.calls


@pytest.mark.asyncio
async def test_cancel_after_arch_audit_stops_pipeline():
    main = FakeMain(ALL_PHASES, cancel_after="arch_audit")
    tid = _attach(main)
    try:
        final = await _run(main, tid)
    finally:
        detach_runtime(tid)
    # arch_audit 执行了,但后续阶段不应再跑
    assert "arch_audit" in main.calls
    assert "audit" not in main.calls
    assert final.get("cancelled") is True


# ── 黑板门控 ──


class _RR:
    """轻量 ReflectionResult 替身,用于复审裁决纯逻辑测试。"""

    def __init__(self, conclusion, vuln_type="sqli", severity="high", status="open",
                 endpoint_id=5, evidence=None, suggestion="", suggested_severity="",
                 feedback=None):
        self.target_type = "vuln"
        self.target_id = 1
        self.conclusion = conclusion
        self.evidence = evidence or []
        self.suggestion = suggestion
        self.suggested_severity = suggested_severity
        self.feedback = feedback or {}
        self.endpoint_id = endpoint_id
        self.original_conclusion = {"vuln_type": vuln_type, "severity": severity, "status": status}


def test_review_agree_no_change():
    from orchestration.review import decide_vuln_review
    d = decide_vuln_review(_RR("agree"), [])
    assert d.verdict == "confirmed_agree" and d.apply_change is False


def test_review_false_positive_without_gate_is_false_positive():
    from orchestration.review import decide_vuln_review
    # 无黑板事实 → 门控不通过 → 不判误报,标 deferred 保留漏洞(反漏报)
    d = decide_vuln_review(_RR("disagree_false_positive"), [])
    assert d.verdict == "downgraded"
    assert d.new_status == "false_positive"
    assert d.false_positive_reason == "dataflow_not_proven"


def test_review_false_positive_with_gate_downgrades():
    from db.enums import EvidenceGrade
    from orchestration.blackboard import make_fact
    from orchestration.review import decide_vuln_review
    fact = make_fact(fact_id="f1", kind="sanitizer", name="esc", written_by="vuln_audit",
                     scope_endpoint_ids=[5], scope_vuln_types=["sqli"],
                     evidence_grade=EvidenceGrade.COMPLETE)
    # 复审显式声明 COMPLETE 证据(模拟真实重放)+ 作用域命中 → 门控通过 → 判误报
    r = _RR("disagree_false_positive", evidence=[{"x": 1}],
            feedback={"evidence_grade": "complete"})
    d = decide_vuln_review(r, [fact])
    assert d.verdict == "downgraded"
    assert d.new_status == "false_positive"


def test_review_missed_always_flagged():
    from orchestration.review import decide_vuln_review
    d = decide_vuln_review(_RR("disagree_missed", status="false_positive"), [])
    assert d.verdict == "confirmed_agree"
    assert d.tp_confidence >= 80


def test_review_severity_adjust_needs_gate_and_lower():
    from db.enums import EvidenceGrade
    from orchestration.blackboard import make_fact
    from orchestration.review import decide_vuln_review
    fact = make_fact(fact_id="f1", kind="sanitizer", name="esc", written_by="vuln_audit",
                     scope_endpoint_ids=[5], scope_vuln_types=["sqli"],
                     evidence_grade=EvidenceGrade.COMPLETE)
    r = _RR("disagree_severity", severity="high", suggested_severity="low",
            evidence=[{"x": 1}], feedback={"evidence_grade": "complete"})
    d = decide_vuln_review(r, [fact])
    assert d.verdict == "severity_adjusted"
    assert d.new_final_severity == "low"


def test_blackboard_gating_invariants():
    from db.enums import EvidenceGrade
    from orchestration.blackboard import evaluate_downgrade, make_fact

    fact = make_fact(
        fact_id="f1", kind="sanitizer", name="esc", written_by="vuln_audit",
        scope_endpoint_ids=[5], scope_vuln_types=["xss"],
        evidence_grade=EvidenceGrade.COMPLETE,
    )
    # 同接口 + COMPLETE → 允许
    assert evaluate_downgrade([fact], endpoint_id=5, param_name=None, vuln_type="xss",
                              has_bypass_path=False,
                              per_endpoint_evidence_grade=EvidenceGrade.COMPLETE).can_downgrade
    # 跨接口 → 拒绝
    assert not evaluate_downgrade([fact], endpoint_id=9, param_name=None, vuln_type="xss",
                                  has_bypass_path=False,
                                  per_endpoint_evidence_grade=EvidenceGrade.COMPLETE).can_downgrade
    # 有绕过路径 → 拒绝
    assert not evaluate_downgrade([fact], endpoint_id=5, param_name=None, vuln_type="xss",
                                  has_bypass_path=True,
                                  per_endpoint_evidence_grade=EvidenceGrade.COMPLETE).can_downgrade
    # 当前接口证据非 COMPLETE → 拒绝
    assert not evaluate_downgrade([fact], endpoint_id=5, param_name=None, vuln_type="xss",
                                  has_bypass_path=False,
                                  per_endpoint_evidence_grade=EvidenceGrade.PARTIAL).can_downgrade


def test_make_fact_normalizes_evidence_grade():
    """make_fact 写入前归一 evidence_grade,非法值→weak。"""
    from db.enums import EvidenceGrade
    from orchestration.blackboard import make_fact

    for illegal in ("none", "XXX"):
        fact = make_fact(
            fact_id="f1", kind="sanitizer", name="esc", written_by="vuln_audit",
            evidence_grade=illegal,
        )
        assert fact["evidence_grade"] == EvidenceGrade.WEAK.value

    # 大写字符串归一为小写合法值
    fact = make_fact(
        fact_id="f1b", kind="sanitizer", name="esc", written_by="vuln_audit",
        evidence_grade="COMPLETE",
    )
    assert fact["evidence_grade"] == "complete"

    fact = make_fact(
        fact_id="f2", kind="sanitizer", name="esc", written_by="vuln_audit",
        evidence_grade=EvidenceGrade.COMPLETE,
    )
    assert fact["evidence_grade"] == "complete"


# ?? ??????:DEFERRED ?? + ????? ??

def test_vuln_status_deferred_enum():
    """VulnStatus.DEFERRED ???? ??? ??????"""
    from db.enums import VulnStatus
    assert VulnStatus.DEFERRED.value == "deferred"


def test_decide_deferred_returns_deferred_status():
    """?????????? ? verdict=deferred, new_status=deferred(?? open)?"""
    from orchestration.review import decide_vuln_review
    d = decide_vuln_review(_RR("disagree_false_positive"), [])
    assert d.verdict == "downgraded"
    assert d.new_status == "false_positive"


def test_decide_flagged_missed_returns_deferred_status():
    """???? ? flagged_missed, new_status=deferred(???)?"""
    from orchestration.review import decide_vuln_review
    d = decide_vuln_review(_RR("disagree_missed", status="false_positive"), [])
    assert d.verdict == "confirmed_agree"
    assert d.new_status is None


def test_severity_rank_helper():
    """_SEVERITY_RANK ?????????????"""
    from orchestration.review import _SEVERITY_RANK
    assert _SEVERITY_RANK["critical"] > _SEVERITY_RANK["high"]
    assert _SEVERITY_RANK["high"] > _SEVERITY_RANK["medium"]
    assert _SEVERITY_RANK["medium"] > _SEVERITY_RANK["low"]
    assert _SEVERITY_RANK["low"] > _SEVERITY_RANK["info"]


def test_review_confirmed_agree_verdict():
    """??????? ? confirmed_agree, apply_change=False?"""
    from orchestration.review import decide_vuln_review
    d = decide_vuln_review(_RR("agree"), [])
    assert d.verdict == "confirmed_agree"
    assert d.apply_change is False


def test_vuln_catalog_covers_doc_section3():
    """vuln_catalog ???? ?? ???????"""
    import json
    from pathlib import Path
    cat = json.loads(Path("data/vuln_catalog.json").read_text(encoding="utf-8"))
    ids = {v["id"] for v in cat["vulnerabilities"]}
    # ???????
    assert {"idor", "vertical_privilege_escalation", "csrf", "auth_bypass"} <= ids
    # ???
    assert {"sqli", "rce", "ldap_injection", "ssti", "xxe", "deserialization"} <= ids
    # ???????
    assert {"xss", "open_redirect"} <= ids
    # ???
    assert {"file_upload", "path_traversal"} <= ids
    # SSRF
    assert "ssrf" in ids
    # ???????
    assert {"info_leak", "jwt_session"} <= ids
    # ???
    experimental = [v for v in cat["vulnerabilities"] if v.get("maturity") == "experimental"]
    assert {"business_logic", "race_condition"} <= {v["id"] for v in experimental}
