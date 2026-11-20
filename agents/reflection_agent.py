"""反思 Agent — 结论二次确认。

对应文档 §6.6。对资产测绘和漏洞审计的核心判定结论进行独立二次验证。

核心原则:
- 独立重读源码验证:不接收原 Agent 预提取的源码(自己调工具读);上游 handoff 的高层摘要(summary/key_findings)仅作知情参考,不得据此直接下判
- 不覆盖原结论,只产出异议反馈
- 原 Agent 保留最终决定权,看到异议后自行决定是否修改

三步法:
  Step 1: 反思 Agent 独立验证(调工具读源码,不接收预提取源码)
  Step 2: 结果分流(agree → confirmed / disagree → 产出 feedback)
  Step 3: 原 Agent 决定(采纳 modify / 不采纳 keep)

反思对象:
  - auth: 每个 endpoint 的 auth_status
  - filter: security_profile 全部字段
  - vuln: 每个 vulnerability finding
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any

from agents.prompt_safety import UNTRUSTED_CODE_NOTICE
from agents.severity_rubric import SEVERITY_RUBRIC
from core.agent_base import BaseAgent, RunRecorder
from core.config import AgentConfig, RoleLimits, get_config
from core.handoff import TaskHandoff
from core.context import ContextManager
from core.llm import LLMClient
from db.enums import EvidenceGrade, ReflectionStatus, ReflectionVerdict

_LEGAL_GRADES = {g.value for g in EvidenceGrade}

log = logging.getLogger("audit.reflection")


# ── 反思结论类型 ──

# agree: 一致
# disagree_false_positive: 不认为是漏洞
# disagree_severity: 漏洞真实但 severity 应调整
# disagree_missed: 原结论标 not_vuln 但有漏洞
# disagree: 通用异议(鉴权/过滤)
REFLECTION_CONCLUSIONS = {
    "agree",
    "disagree",
    "disagree_false_positive",
    "disagree_severity",
    "disagree_missed",
    "insufficient_evidence",
}

VULN_CONFIDENCE_REVIEW_SCHEMA = """

## Final-report confidence decision (required for vuln/access_control targets)
You are deciding whether this finding is reportable without human review.
Return a JSON object that keeps the legacy `conclusion` field, and also includes:
- review_verdict: confirmed | false_positive | severity_adjusted
- tp_confidence: integer 0-100, confidence that the finding is a true positive
- fp_confidence: integer 0-100, confidence that the finding is a false positive / not reportable
- false_positive_reason: one of claim_mismatch | no_attacker_controlled_source |
  dataflow_not_proven | safe_sink | effective_protection | unreachable_endpoint |
  insufficient_evidence_to_report | ""
- metric_scores: object with integer 0-100 scores for claim_accuracy,
  source_controllability, dataflow_integrity, sink_danger, protection_analysis,
  triggerability, impact_severity, evidence_quality.
- core_gates: object with booleans has_source, has_sink, has_complete_flow,
  has_effective_protection, is_triggerable.

Scoring weights for tp_confidence:
10 claim_accuracy, 12 source_controllability, 24 dataflow_integrity,
12 sink_danger, 18 protection_analysis, 12 triggerability,
7 impact_severity, 5 evidence_quality.

Important policy:
- Evidence not sufficient to prove the finding is reportable means review_verdict=false_positive
  and false_positive_reason=insufficient_evidence_to_report.
- If source is not attacker-controlled, source-to-sink flow is not proven, sink is safe,
  endpoint is unreachable, or an effective protection covers the current flow, mark false_positive.
- Do not output uncertain/deferred/manual-review as the business verdict.

Output JSON shape:
{"conclusion":"agree|disagree_false_positive|disagree_severity|disagree_missed|insufficient_evidence",
"review_verdict":"confirmed|false_positive|severity_adjusted",
"tp_confidence":0,"fp_confidence":0,
"false_positive_reason":"",
"metric_scores":{"claim_accuracy":0,"source_controllability":0,"dataflow_integrity":0,"sink_danger":0,"protection_analysis":0,"triggerability":0,"impact_severity":0,"evidence_quality":0},
"core_gates":{"has_source":false,"has_sink":false,"has_complete_flow":false,"has_effective_protection":false,"is_triggerable":false},
"evidence":[{"tool":"...","query":"...","finding":"..."}],
"suggestion":"...","suggested_severity":"high|medium|low|critical","evidence_grade":"complete|partial|weak"}
"""


@dataclass
class ReflectionTarget:
    """待验证的结论。"""

    target_type: str  # auth / filter / vuln
    target_id: int | str
    endpoint_id: int | str | None = None
    # 原结论(只给结论+证据摘要,不给源码)
    original_conclusion: dict = field(default_factory=dict)
    # 证据摘要(不含完整源码)
    evidence_summary: str = ""


@dataclass
class ReflectionResult:
    """反思 Agent 的一次验证结果。"""

    target_type: str
    target_id: int | str
    conclusion: str = "agree"  # agree / disagree_*
    evidence: list[dict] = field(default_factory=list)
    suggestion: str = ""
    suggested_severity: str = ""
    # 证据完整度自评:complete/partial/weak/conflict。复审据实声明,门控用于降级裁决。
    evidence_grade: str = ""
    feedback: dict = field(default_factory=dict)
    # ── 关联元数据(复审留痕/落库用,由 reflect_batch 从 target 回填)──
    endpoint_id: int | str | None = None
    original_conclusion: dict = field(default_factory=dict)
    requires_dispute_case: bool = False
    conflict_type: str = ""
    missing_evidence: list = field(default_factory=list)
    required_action: str = ""
    review_verdict: str = ""
    tp_confidence: int = 0
    fp_confidence: int = 0
    false_positive_reason: str = ""
    confidence_breakdown: dict = field(default_factory=dict)


# ── Prompt 构建(文档 §6.6)──


def build_reflection_prompt(
    target_type: str,
    target_data: dict,
    audit_plan: dict | None = None,
    security_profile: dict | None = None,
) -> str:
    """构建反思 Agent 的初始 prompt。

    关键: 只给原结论和证据摘要,不给预提取源码。
    迫使反思 Agent 自己调工具读源码,独立验证。
    """
    if target_type == "auth":
        return _build_auth_prompt(target_data)
    if target_type == "filter":
        return _build_filter_prompt(target_data, security_profile)
    if target_type == "vuln":
        return _build_vuln_prompt(target_data, audit_plan) + VULN_CONFIDENCE_REVIEW_SCHEMA
    return f"未知反思类型: {target_type}"


def _build_auth_prompt(target_data: dict) -> str:
    auth_methods = target_data.get("auth_methods") or {}
    import json as _json
    methods_text = _json.dumps(auth_methods, ensure_ascii=False, indent=2) if auth_methods else "(无)"
    return f"""
你是独立复审审计员。这是对**项目全局鉴权结论**的架构后复审(第一阶段)。
只校验架构审计 Agent 识别的全局鉴权体系是否正确,不逐接口审查。

## 待验证结论(架构审计 Agent 产出)
- auth_framework: {target_data.get("auth_framework", "")}
- auth_mechanism: {target_data.get("auth_mechanism", "")}
- 接口总数: {target_data.get("endpoint_count", "")}
- 鉴权清单(auth_methods_found / auth_annotations / url_coverage / method_security_enabled):
{methods_text}

## 你的任务(独立调工具取证,不要复用原 Agent 的上下文)
需要独立验证以下事实:
1. Phase 2a 是否列全所有并行鉴权机制(含自研 JWT、Session、API Key、网关或并行链路)。
2. 每个组件是否真实接入请求链(注册/装配),而非仅有类或函数定义。
3. is_effective 是否满足:装配 + 覆盖 + 无放行绕过,三者同时满足。
4. location/source_code 是否来自真实源码。
5. url_coverage 是否符合源码并正确归一为 Ant 模式(* 单段、** 跨段)。
6. 声明式鉴权标记是否真实存在,enforced_by 是否准确。
7. method_security_enabled 是否准确表达处理函数级声明已经运行时启用。

## 参考范围(非穷举,不限于以下框架)
- Java: Spring Security、Shiro、Servlet Filter、HandlerInterceptor、JAX-RS Filter、AOP/注解
- PHP: Laravel middleware/gate/policy、Symfony firewall/access_control/voter、ThinkPHP middleware
- Python: Django middleware/decorator/permission、Flask before_request/decorator、
  FastAPI/Starlette dependency/middleware、DRF authentication/permission

## 反漏报纪律
- 区分「组件存在」与「组件生效」:仅有类定义不等于生效,必须读到注册+覆盖证据
- permitAll() / anon / 公开路由 是合法的放行,但意味着该范围无鉴权,要如实反映
- 拿不准鉴权是否覆盖时一律视为 unauth,绝不乐观假设为已鉴权
- 读不到关键源码时标 insufficient_evidence 并说明缺什么

## 证据完整度自评(evidence_grade,据实声明)
- complete: 已独立确认全部鉴权机制的注册/覆盖/生效状态
- partial: 部分确认  weak: 仅间接迹象
- 关键源码读不到 / 无法验证时,evidence_grade 落 weak,conclusion 置 insufficient_evidence

输出 JSON(字段名固定):
{{"conclusion":"agree|disagree|insufficient_evidence","evidence":[{{"tool":"...","query":"...","finding":"..."}}],"suggestion":"结论说明:鉴权机制识别是否正确、生效判定是否准确、有无遗漏","evidence_grade":"complete|partial|weak","auth_effective":true,"has_bypass_path":false}}
"""


def _build_filter_prompt(target_data: dict, security_profile: dict | None = None) -> str:
    sp_text = json.dumps(security_profile, ensure_ascii=False, indent=2) if security_profile else ""
    return f"""
你是独立复审审计员。这是对**项目级全局输入/输出过滤结论**的架构后复审。
这些结论会作为「防护事实」写入黑板,直接影响后续漏洞终审的降级门控——因此复审必须极其严谨,宁可保守。

## 待验证结论(架构审计 Agent 产出)
- auth_framework: {target_data.get("auth_framework", "")}
- auth_mechanism: {target_data.get("auth_mechanism", "")}
- has_global_input_filter: {target_data.get("has_global_input_filter", "")}
- has_global_output_filter: {target_data.get("has_global_output_filter", "")}
- 输入过滤结论: {target_data.get("input_filter_conclusion", "")}
- 输出过滤结论: {target_data.get("output_filter_conclusion", "")}
- 技术栈: {target_data.get("tech_stack", "")}

{f"## security_profile 完整数据{chr(10)}{sp_text}" if sp_text else ""}

## 你的任务(独立调工具取证)
需要独立确认以下事实:
1. 组件是否存在(独立搜索确认,不依赖原结论)。
2. 组件是否已注册或装配(真正接入请求处理链)。
3. 真实覆盖范围是什么(global / 部分路径 / 部分 method / 部分输入类型)。
4. 声称的 global 是否真的覆盖整个项目,是否存在绕过缺口。
5. 是否只覆盖部分 method、路径、输入类型或输出上下文。

## 参考范围(非穷举,不限于以下框架)
- Java: Filter、HandlerInterceptor、@ControllerAdvice、Validator、ResponseBodyAdvice
- PHP: middleware、event subscriber/listener、request/response transformer、模板配置
- Python: middleware、before/after request、dependency、validator、renderer、模板配置

## 反漏报纪律(关键)
- 若原结论把「部分覆盖」夸大为「全局生效」,应 disagree 并给出真实范围——误判会导致真实漏洞被误降级。
- 无法确认「注册生效 + 全局覆盖 + 无绕过」时,filter_effective 置 false 或标 partial,不得乐观确认。

## 证据完整度自评(evidence_grade,据实声明)
- complete: 已独立确认组件注册、覆盖范围与有无绕过  partial: 部分确认  weak: 仅间接迹象
- 关键源码读不到 / 无法验证时,evidence_grade 落 weak,conclusion 置 insufficient_evidence(不要再用 none)。

输出 JSON(字段名固定):
{{"conclusion":"agree|disagree","evidence":[{{"tool":"...","query":"...","finding":"..."}}],"suggestion":"结论说明与真实覆盖范围","evidence_grade":"complete|partial|weak","filter_effective":true}}
"""


def _build_access_control_prompt(target_data: dict) -> str:
    """访问控制风险终审 prompt(方案 §十二:无漏洞但鉴权缺失/无效/可绕过/公网可达)。"""
    return f"""
你是独立复审审计员。这是对某接口**访问控制风险**的漏洞后终审(第二阶段)。
背景:该接口本轮未扫出注入类漏洞,但存在「无鉴权 / 鉴权无效 / 鉴权可绕过 / 公网可达」的高危迹象——
无鉴权本身就是高危,绝不能因为「没扫到注入」就放过。

## 待验证结论
- 接口: {target_data.get("method", "")} {target_data.get("path", "")}
- 风险类型: access_control(访问控制风险)
- 鉴权状态: {target_data.get("auth_status", "unauth")}
- 鉴权有效性: {target_data.get("auth_effective", "(未复审)")}
- 鉴权可绕过: {target_data.get("auth_bypass_risk", False)}
- 公网可访问: {target_data.get("is_public", True)}
- 证据摘要: {target_data.get("evidence_summary", "")}

## 你的任务(独立调 read_file / search_code / list_files 取证)
1. 读源码确认该接口真实访问控制状态:
   - 鉴权组件是否注册生效(Filter / Interceptor / AOP / 注解),用 search_code 查配置、read_file 读实现
   - URL pattern / HTTP method 是否覆盖该接口
   - 是否存在白名单误放行 / 网关后端直连绕过
2. 独立判定访问控制风险是否真实:
   - agree: 风险真实(无鉴权 / 鉴权无效 / 可绕过且可达)
   - disagree_false_positive: 不存在访问控制风险(已鉴权且确认有效)——需 complete 证据
   - disagree_severity: 风险真实但等级应调整(建议新 severity)
3. 结合公网可达性 + 业务属性由你独立判定最终风险等级(suggested_severity)，不得依据漏洞类型默认值推断。
4. 反漏报:证据不足以证明「已鉴权且有效」时,不得判 false_positive,应 agree 或标 insufficient_evidence。

{SEVERITY_RUBRIC}

## 证据完整度自评(evidence_grade,据实声明,勿夸大)
- complete: 已独立确认鉴权缺失/无效/可绕过且可达
- partial: 部分确认(如鉴权缺失但可达性未确认)
- weak: 仅间接迹象
- 关键源码读不到 / 无法验证时,evidence_grade 落 weak,conclusion 置 insufficient_evidence(不要再用 none)。

输出 JSON:
{{"conclusion":"agree|disagree_false_positive|disagree_severity|insufficient_evidence","evidence":[{{"tool":"...","query":"...","finding":"..."}}],"suggestion":"...","suggested_severity":"high|medium|low|critical","evidence_grade":"complete|partial|weak","has_bypass_path":false,"requires_dispute_case":false,"conflict_type":"","missing_evidence":[],"required_action":""}}
当证据不足/调用链断裂/与既有结论冲突而无法独立定论时,置 requires_dispute_case=true,并给出 conflict_type 与 required_action(missing_call_chain=调用链证据缺失需补扫; missing_auth_evidence=鉴权覆盖证据缺失; protection_conflict=与防护结论冲突; business_impact_unclear=业务影响不明)。默认 requires_dispute_case=false,不确定就不要置 true。
"""
def _audit_plan_scope_text(audit_plan: dict | None) -> str:
    """Only expose selected_types — no catalog severity/priority."""
    if not audit_plan:
        return ""
    selected = audit_plan.get("selected_types") or []
    if not selected:
        return ""
    return "本次任务审计类型: " + ", ".join(str(t) for t in selected)


def _build_vuln_prompt(target_data: dict, audit_plan: dict | None = None) -> str:
    if target_data.get("vuln_type") == "access_control":
        return _build_access_control_prompt(target_data)
    plan_text = _audit_plan_scope_text(audit_plan)
    severity_rationale = target_data.get("severity_rationale", "")
    return f"""
你是独立复审审计员。这是对某**漏洞发现**的漏洞后终审(第二阶段),逐条做最终风险裁决。

## 待验证结论(漏洞审计 Agent 产出)
- 接口: {target_data.get("method", "")} {target_data.get("path", "")}
- vuln_type: {target_data.get("vuln_type", "")}
- severity: {target_data.get("severity", "")}
- 定级依据: {severity_rationale or "(未提供)"}
- 证据摘要: {target_data.get("evidence_summary", "")}

## 审计范围
{plan_text or "(无)"}

{SEVERITY_RUBRIC}

## 你的任务(独立调 read_file / search_code / list_files 取证,不复用原 Agent 上下文)
1. 独立追踪污点链:从 handler 参数(source)一路跟到危险操作点(sink)
   - search_code 定位 handler 方法与被调方法,read_file 读 Controller/Service/DAO/Mapper 源码与配置
2. 独立判定:
   a) 漏洞是否真实(污点能否真正到达 sink)
   b) 是否存在被原 Agent 遗漏的 sanitization,或原判为漏但实际已被有效防护
   c) severity 是否合理
3. 产出结论:
   - agree: 漏洞真实,severity 合理
   - disagree_false_positive: 不认为是漏洞(必须给出 complete 证据证明其安全)
   - disagree_severity: 漏洞真实但 severity 应调整(建议新 severity)
   - disagree_missed: 原判 not_vuln 但你认为有漏洞(给出证据,绝不放过)
   - insufficient_evidence: 读不到关键源码,无法独立定论

## 注意(反漏报 + 门控意识)
- 独立读源码,不被原结论带偏。
- MyBatis #{{}} 是参数绑定(安全),${{}} 是字符串拼接(危险),不要混淆。
- **只有 evidence_grade=complete 时,disagree_false_positive / disagree_severity 才可能通过黑板降级门控;**
  夸大等级会导致真实漏洞被误降级放过,证据不足时请如实标 partial/weak 并倾向保留漏洞。
- 黑板上「存在防护事实」不等于当前接口安全:必须验证防护是否真正命中当前接口的当前参数、无绕过路径。

## 证据完整度自评(evidence_grade,据实声明,勿夸大)
- complete: 已独立追通 source→sink 完整污点链,且确认无有效 sanitizer/绕过缺口
- partial: 读到关键源码但链路未完全闭合(如 sink 已确认、污点传播存在断点未验证)
- weak: 仅间接迹象(命名/注释/局部片段),未追通链路
- 关键源码读不到 / 无法验证时,evidence_grade 落 weak,conclusion 置 insufficient_evidence(不要再用 none)。
注意:仅当 evidence_grade=complete 时,降级/判误报才可能通过黑板门控;夸大等级会导致误降级放过真实漏洞。

输出 JSON:
{{"conclusion":"agree|disagree_false_positive|disagree_severity|disagree_missed|insufficient_evidence","evidence":[{{"tool":"...","query":"...","finding":"..."}}],"suggestion":"...","suggested_severity":"high|medium|low|critical","evidence_grade":"complete|partial|weak","has_bypass_path":false,"requires_dispute_case":false,"conflict_type":"","missing_evidence":[],"required_action":""}}
当证据不足/调用链断裂/与既有结论冲突而无法独立定论时,置 requires_dispute_case=true,并给出 conflict_type 与 required_action(missing_call_chain=调用链证据缺失需补扫; missing_auth_evidence=鉴权覆盖证据缺失; protection_conflict=与防护结论冲突; business_impact_unclear=业务影响不明)。默认 requires_dispute_case=false,不确定就不要置 true。
"""


# ── 输出解析 ──


def _clamp_confidence(value: Any) -> int:
    try:
        score = int(round(float(value)))
    except (TypeError, ValueError):
        return 0
    return max(0, min(100, score))


def _clean_review_verdict(value: Any) -> str:
    verdict = str(value or "").strip().lower()
    if verdict in {"confirmed", "true_positive", "tp"}:
        return "confirmed"
    if verdict in {"false_positive", "fp", "not_reportable"}:
        return "false_positive"
    if verdict in {"severity_adjusted", "adjust_severity"}:
        return "severity_adjusted"
    return ""


def _clean_false_positive_reason(value: Any) -> str:
    reason = str(value or "").strip().lower()
    allowed = {
        "claim_mismatch",
        "no_attacker_controlled_source",
        "dataflow_not_proven",
        "safe_sink",
        "effective_protection",
        "unreachable_endpoint",
        "insufficient_evidence_to_report",
        "",
    }
    return reason if reason in allowed else ""


def parse_reflection_result(
    llm_output: str,
    target_type: str,
    target_id: int | str,
) -> ReflectionResult | None:
    """解析反思 Agent 的 LLM 输出。"""
    try:
        data = json.loads(llm_output)
    except json.JSONDecodeError:
        import re
        m = re.search(r"\{.*\}", llm_output, re.DOTALL)
        if m:
            try:
                data = json.loads(m.group(0))
            except json.JSONDecodeError:
                return None
        else:
            return None
    if not isinstance(data, dict):
        return None
    conclusion = data.get("conclusion", "agree")
    if conclusion not in REFLECTION_CONCLUSIONS:
        conclusion = "agree"
    declared_grade = data.get("evidence_grade", "")
    if not isinstance(declared_grade, str):
        declared_grade = ""
    declared_grade = declared_grade.strip().lower()
    if declared_grade and declared_grade not in _LEGAL_GRADES:
        declared_grade = EvidenceGrade.WEAK.value
    requires_dispute_case = bool(data.get("requires_dispute_case", False))
    conflict_type = data.get("conflict_type", "")
    if not isinstance(conflict_type, str):
        conflict_type = ""
    missing_evidence = data.get("missing_evidence", [])
    if not isinstance(missing_evidence, list):
        missing_evidence = []
    required_action = data.get("required_action", "")
    if not isinstance(required_action, str):
        required_action = ""
    _valid_actions = {
        "missing_call_chain", "missing_auth_evidence",
        "protection_conflict", "business_impact_unclear", "",
    }
    if required_action not in _valid_actions:
        required_action = ""
    metric_scores = data.get("metric_scores")
    core_gates = data.get("core_gates")
    confidence_breakdown = {
        "metric_scores": metric_scores if isinstance(metric_scores, dict) else {},
        "core_gates": core_gates if isinstance(core_gates, dict) else {},
    }
    return ReflectionResult(
        target_type=target_type,
        target_id=target_id,
        conclusion=conclusion,
        evidence=data.get("evidence", []) if isinstance(data.get("evidence"), list) else [],
        suggestion=data.get("suggestion", ""),
        suggested_severity=data.get("suggested_severity", ""),
        evidence_grade=declared_grade,
        feedback=data,
        requires_dispute_case=requires_dispute_case,
        conflict_type=conflict_type,
        missing_evidence=missing_evidence,
        required_action=required_action,
        review_verdict=_clean_review_verdict(data.get("review_verdict")),
        tp_confidence=_clamp_confidence(data.get("tp_confidence")),
        fp_confidence=_clamp_confidence(data.get("fp_confidence")),
        false_positive_reason=_clean_false_positive_reason(data.get("false_positive_reason")),
        confidence_breakdown=confidence_breakdown,
    )


# ── 反思反馈数据结构(文档 §6.6)──


def build_reflection_feedback(
    result: ReflectionResult,
    original_conclusion: dict,
    reflected_at: str = "",
) -> dict:
    """构建 reflection_feedback jsonb(写入 endpoints/vulnerabilities/security_profile)。"""
    return {
        "reflection_conclusion": result.conclusion,
        "evidence": result.evidence,
        "suggestion": result.suggestion,
        "suggested_severity": result.suggested_severity,
        "review_verdict": result.review_verdict,
        "tp_confidence": result.tp_confidence,
        "fp_confidence": result.fp_confidence,
        "false_positive_reason": result.false_positive_reason,
        "confidence_breakdown": result.confidence_breakdown,
        "original_conclusion": original_conclusion,
        "reflected_at": reflected_at,
    }


# ── 跳过反思判定(文档 §6.6)──


def should_reflect(
    target_type: str,
    target_data: dict,
    enable_reflection: bool = True,
) -> bool:
    """是否需要反思。"""
    if not enable_reflection:
        return False
    # 两态制:auth 反思不再跳过(无 unknown 态)
    if target_type == "vuln" and target_data.get("status") == "false_positive":
        return False
    return True


# ── 原 Agent 决定(文档 §6.6 Step 3)──


def apply_reflection_verdict(
    result: ReflectionResult,
    original_agent_decision: str,  # "modify" / "keep" / "agree"
) -> tuple[str, str]:
    """根据原 Agent 决定,返回 (reflection_status, reflection_verdict)。

    - agree → (confirmed, agree)
    - disagree + modify → (confirmed, disagree_modify)
    - disagree + keep → (confirmed, disagree_keep)
    """
    if result.conclusion == "agree" or original_agent_decision == "agree":
        return (ReflectionStatus.CONFIRMED.value, ReflectionVerdict.AGREE.value)
    if original_agent_decision == "modify":
        return (ReflectionStatus.CONFIRMED.value, ReflectionVerdict.DISAGREE_MODIFY.value)
    # keep
    return (ReflectionStatus.CONFIRMED.value, ReflectionVerdict.DISAGREE_KEEP.value)


# ── 反思 Agent ──


class ReflectionAgent(BaseAgent):
    """反思 / 复审 Agent。

    对鉴权/过滤/漏洞/访问控制结论做二次确认。
    复审会收到上游阶段的 handoff 高层上下文(summary / key_findings 等)作为参考,
    但必须独立调工具(read_file/search_code/list_files)读源码取证,不得被原结论带偏;
    是否改判由下游黑板门控与调度中心决定(仅 COMPLETE 证据可支持降级)。
    """

    def __init__(
        self,
        llm: LLMClient,
        tool_executor=None,
        tools: dict | None = None,
        config: AgentConfig | None = None,
        limits: RoleLimits | None = None,
        cancel_callback=None,
        task_id: str | None = None,
        run_recorder: RunRecorder | None = None,
    ) -> None:
        ctx = ContextManager()
        ctx.add_system(
            "你是白盒代码审计流水线的独立复审 / 反思审计员(复审 Agent)。\n"
            "你的职责是对其他 Agent 的结论(鉴权、全局过滤、漏洞、访问控制风险)做**独立二次验证**,消除幻觉与误判。\n\n"
            "你在 ReAct 循环中工作:先 Thought 规划验证点,再调工具(read_file/search_code/list_files)独立读源码取证,"
            "再据真实观测下结论。\n\n"
            "关键原则:\n"
            "1. 独立取证:自己调工具读源码,不依赖原 Agent 喂的预提取上下文,避免被其结论带偏。\n"
            "2. 中立:不预设原结论对错,只依据你亲自读到的证据判断。\n"
            "3. 你只产出结构化的 agree / disagree 反馈,不直接覆盖原结论;是否改判由下游门控与调度中心决定。\n"
            "4. 证据完整度(evidence_grade)必须据实声明:只有真正追通完整证据链才写 complete。\n"
            "   夸大 complete 会让门控误判、把真实漏洞降级放过——这是最严重的错误。\n"
            "5. 反漏报优先:证据不足以推翻原漏洞结论时,标 insufficient_evidence 或据实标低 grade,绝不轻易判误报。\n"
            "6. 无法独立定论(证据缺失/调用链断裂/与既有结论冲突)时,置 requires_dispute_case=true 并给出 required_action,交调度中心补证。\n"
            "7. 只输出结论 JSON,字段名固定。\n"
            f"{UNTRUSTED_CODE_NOTICE}"
        )
        super().__init__(
            role="reflection",
            llm=llm,
            context=ctx,
            tools=tools,
            tool_executor=tool_executor,
            config=config,
            limits=limits or _default_limits(config),
            cancel_callback=cancel_callback,
            task_id=task_id,
            run_recorder=run_recorder,
        )

    async def reflect(
        self,
        target_type: str,
        target_data: dict,
        target_id: int | str,
        audit_plan: dict | None = None,
        security_profile: dict | None = None,
        handoff: TaskHandoff | None = None,
    ) -> ReflectionResult | None:
        """对单个结论做反思验证。

        handoff: 前序阶段的 TaskHandoff,作为知情上下文注入 prompt(含 summary / key_findings 等)。
        复审仍须独立调工具读源码取证,不得仅凭 handoff 中的原结论下判。
        """
        prompt = build_reflection_prompt(
            target_type, target_data, audit_plan, security_profile
        )
        if handoff:
            # 知情复审:注入上游上下文供参考,判定仍以独立取证为准
            prompt = handoff.to_prompt_context() + "\n\n" + prompt
        result = await self.run(prompt)
        if not result.success:
            log.warning("反思失败 %s/%s: %s", target_type, target_id, result.error)
            return None
        return parse_reflection_result(result.final_answer, target_type, target_id)

    def _spawn_child(self) -> "ReflectionAgent":
        """复制出一个独立上下文的复审子 Agent(共享 llm/tools/config/limits),用于并发。"""
        return ReflectionAgent(
            llm=self.llm,
            tool_executor=self.tool_executor,
            tools=self.tools,
            config=self.config,
            limits=self.limits,
            cancel_callback=self.cancel_callback,
        )

    async def reflect_batch(
        self,
        targets: list[ReflectionTarget],
        audit_plan: dict | None = None,
        security_profile: dict | None = None,
        handoff: TaskHandoff | None = None,
    ) -> list[ReflectionResult]:
        """批量反思(有界并发,每对象独立上下文)。单对象判定与串行版一致,仅并发提升吞吐。"""
        import asyncio

        sem = asyncio.Semaphore(max(1, self.config.max_endpoint_concurrency_per_task))

        async def _one(t: ReflectionTarget) -> ReflectionResult | None:
            if self._is_cancelled():
                return None
            if not should_reflect(t.target_type, t.original_conclusion):
                return ReflectionResult(
                    target_type=t.target_type,
                    target_id=t.target_id,
                    conclusion="agree",
                    suggestion="(跳过反思)",
                    endpoint_id=t.endpoint_id,
                    original_conclusion=dict(t.original_conclusion),
                )
            async with sem:
                if self._is_cancelled():
                    return None
                child = self._spawn_child()
                r = await child.reflect(
                    t.target_type, t.original_conclusion, t.target_id,
                    audit_plan, security_profile, handoff,
                )
            if r:
                r.endpoint_id = t.endpoint_id
                r.original_conclusion = dict(t.original_conclusion)
            return r

        gathered = await asyncio.gather(*(_one(t) for t in targets))
        return [r for r in gathered if r is not None]


def _default_limits(config: AgentConfig | None = None) -> RoleLimits:
    from core.config import compute_role_limits
    return compute_role_limits("reflection", config or get_config())
