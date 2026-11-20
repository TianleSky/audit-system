"""Endpoint Sub-Agent — 单接口深度审计。

对应文档 §6.3「漏洞审计 Agent 架构」执行层。每个接口一个 sub-agent,独立 LLM 上下文。

双源码通道:
  通道1(被动): GitNexus 预提取 handler源码+callees → 初始 prompt
  通道2(主动): ReAct 中调工具补读更深源码

初始上下文: 预提取源码 + 输入/输出 + auth_status + 完整漏洞目录
ReAct 循环: 按本接口规划出的 selected_types 逐类型审计,证据不足时走通道2补读
产出: findings → 写入 vulnerabilities 表(reflection_status=pending)
"""

from __future__ import annotations

import copy
import json
import logging
from dataclasses import dataclass, field
from typing import Any

from agents.prompt_safety import UNTRUSTED_CODE_NOTICE, wrap_untrusted
from agents.severity_rubric import SEVERITY_RUBRIC
from core.agent_base import BaseAgent, AgentResult, RunRecorder
from core.config import AgentConfig, RoleLimits, get_config
from core.context import ContextManager
from core.llm import LLMClient
from core.tools import build_tools
from db.enums import EvidenceGrade, Severity, VulnStatus
from db.schemas import compute_evidence_hash

log = logging.getLogger("audit.endpoint_auditor")


@dataclass
class EndpointContext:
    """单接口的审计上下文(内存流转,不入库)。

    包含: EndpointSourceContext(有界源码) + 业务数据 JSON(接口信息/鉴权/任务属性)。
    源码不再内联,由 source 字段引用 EndpointSourceContext(方案 §8.3)。
    """

    endpoint_id: int | None = None
    method: str = ""
    path: str = ""
    auth_status: str = "unauth"
    inputs: list[dict] = field(default_factory=list)
    outputs: dict | list | None = None
    file_path: str = ""
    start_line: int | None = None
    end_line: int | None = None
    # 完整业务数据 JSON(接口信息/鉴权/任务属性)
    business_data: dict | None = None
    # 新增：引用 EndpointSourceContext（不再内联源码）
    source: Any = None  # EndpointSourceContext | None

    # ── 兼容 property: 桥接到 EndpointSourceContext ──

    @property
    def source_mode(self) -> str:
        """源码来源: 'gitnexus' | 'local'。"""
        if self.source is not None:
            return getattr(self.source, "origin", "local") or "local"
        return "local"

    @property
    def handler_source(self) -> str:
        """handler 源码文本。"""
        if self.source is not None:
            handler = getattr(self.source, "handler", None)
            if handler is not None:
                return getattr(handler, "content", "") or ""
        return ""

    @property
    def callee_sources(self) -> list[dict]:
        """callee 源码列表(兼容旧 format_for_audit 接口)。"""
        if self.source is None:
            return []
        blocks = getattr(self.source, "blocks", None) or []
        return [
            {
                "name": getattr(b, "name", ""),
                "source": getattr(b, "content", ""),
                "file_path": getattr(b, "file_path", ""),
                "start_line": getattr(b, "start_line", None),
                "end_line": getattr(b, "end_line", None),
            }
            for b in blocks
        ]


@dataclass
class EndpointPlanParseResult:
    """Per-endpoint planning parse result with catalog validation."""

    selected_types: list[str] = field(default_factory=list)
    invalid_types: list[str] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)


@dataclass
class Finding:
    """单条漏洞发现。"""

    vuln_type: str = ""
    vuln_name: str = ""
    severity: str = "medium"
    severity_rationale: str = ""
    final_severity: str = ""
    status: str = "open"
    evidence: list[dict] = field(default_factory=list)
    business_description: str = ""
    description: str = ""
    proof: list[dict] = field(default_factory=list)
    exploit_conditions: str = ""
    poc: str = ""
    fix_suggestion: str = ""
    # 跨服务边界验证状态(接口级,由调度层取证后盖章): not_applicable / linked_verified / unknown
    boundary_status: str = "not_applicable"


_PROTECTED_BDATA_KEYS = frozenset({"auth", "vuln_catalog", "task_attrs"})


def _serialize_bdata(d: dict) -> str:
    return json.dumps(d, ensure_ascii=False, indent=2, default=str)


def trim_business_data_for_prompt(bdata: dict, max_chars: int = 8000) -> dict:
    """为提示裁剪业务数据 JSON:保护 auth/任务属性,优先裁掉大字段。

    源码由 EndpointSourceContext 独立承载,不再出现在 business_data 中。
    不改字段语义,仅在超长时压缩体积。
    """
    if not bdata or not isinstance(bdata, dict):
        return {}

    result = copy.deepcopy(bdata)

    def _len(d: dict) -> int:
        return len(_serialize_bdata(d))

    # 1) 裁 endpoint.description
    ep = result.get("endpoint")
    if isinstance(ep, dict):
        desc = str(ep.get("description", "") or "")
        if desc:
            ep = dict(ep)
            limit = min(len(desc), 500)
            while limit > 50 and _len({**result, "endpoint": {**ep, "description": desc[:limit] + "..."}}) > max_chars:
                limit -= 100
            ep["description"] = desc[:max(limit, 50)] + ("..." if len(desc) > max(limit, 50) else "")
            result["endpoint"] = ep

    if _len(result) <= max_chars:
        return result

    # 2) 兜底:温和截断非保护字段
    for key in list(result.keys()):
        if key in _PROTECTED_BDATA_KEYS or key == "endpoint":
            continue
        blob = _serialize_bdata(result[key]) if isinstance(result[key], (dict, list)) else str(result[key])
        if len(blob) > 300 and _len(result) > max_chars:
            if isinstance(result[key], dict):
                result[key] = {"_truncated": blob[:300] + "..."}
            elif isinstance(result[key], list):
                result[key] = [str(x)[:100] for x in result[key][:3]]
            else:
                result[key] = blob[:300] + "..."

    return result


def build_endpoint_planning_prompt(
    ctx: EndpointContext,
    vuln_catalog: list[dict],
    task_attrs: dict | None = None,
) -> str:
    """Step 1 prompt: per-endpoint vulnerability type selection.

    Asks the LLM to look at this endpoint's source/IO + full vuln catalog,
    and decide which vuln types are relevant for THIS endpoint.
    """
    parts: list[str] = []
    attrs = task_attrs or {}
    bdata = ctx.business_data or {}

    parts.append(f"## \u5ba1\u8ba1\u76ee\u6807: {ctx.method} {ctx.path}")
    parts.append(f"- auth_status: {ctx.auth_status}")

    # Business data JSON
    parts.append(UNTRUSTED_CODE_NOTICE)
    parts.append("\n## \u5b8c\u6574\u4e1a\u52a1\u6570\u636e JSON")
    bdata_trimmed = trim_business_data_for_prompt(bdata, max_chars=8000)
    bdata_str = json.dumps(bdata_trimmed, ensure_ascii=False, indent=2, default=str)
    parts.append(wrap_untrusted(bdata_str, "json"))

    # Pre-extracted source
    from core.gitnexus_preextractor import format_for_audit
    extraction = {
        "handler_source": ctx.handler_source,
        "handler_start_line": ctx.start_line,
        "handler_file": ctx.file_path,
        "callee_sources": ctx.callee_sources,
        "inputs": ctx.inputs,
        "outputs": ctx.outputs,
    }
    ep_meta = {
        "http_method": ctx.method,
        "path": ctx.path,
        "auth_status": ctx.auth_status,
        "start_line": ctx.start_line,
    }
    formatted = format_for_audit(extraction, ep_meta, include_callees=True)
    parts.append("\n## \u63a5\u53e3\u6e90\u7801(\u9884\u63d0\u53d6)")
    parts.append(wrap_untrusted(formatted, "java"))

    # Full vuln catalog
    catalog_lines = []
    for c in (vuln_catalog or []):
        line = f"- {c.get('id', '')}: {c.get('name', '')}"
        description = str(c.get("description") or "").strip()
        if description:
            line += f"\n  描述: {description}"
        hints = [str(h).strip() for h in (c.get("check_hints") or []) if str(h).strip()]
        if hints:
            line += f"\n  检查要点: {', '.join(hints)}"
        if c.get("source") == "user_input":
            line += "\n  (用户自定义检测类型)"
        catalog_lines.append(line)
    catalog_text = "\n".join(catalog_lines) or "(\u7a7a)"
    parts.append(f"\n## \u6f0f\u6d1e\u7c7b\u578b\u76ee\u5f55(id \u4e3a\u552f\u4e00\u5408\u6cd5\u53d6\u503c)")
    parts.append(catalog_text)

    example_ids = [
        str(c.get("id", "")).strip()
        for c in (vuln_catalog or [])
        if str(c.get("id", "")).strip()
    ][:2] or ["sqli"]
    example_json = json.dumps({
        "selected_types": example_ids,
        "reasoning": {
            tid: "\u4f7f\u7528\u4e0a\u65b9\u76ee\u5f55\u4e2d\u7684\u5408\u6cd5 id\uff0c\u7ed3\u5408\u8f93\u5165\u6e90\u548c sink \u5224\u65ad"
            for tid in example_ids
        },
    }, ensure_ascii=False)

    parts.append(
        "\n## \u4f60\u7684\u4efb\u52a1: \u5224\u65ad\u672c\u63a5\u53e3\u9700\u8981\u5ba1\u8ba1\u54ea\u4e9b\u6f0f\u6d1e\u7c7b\u578b\n"
        "\u57fa\u4e8e\u4e0a\u65b9\u63a5\u53e3\u6e90\u7801\u3001\u8f93\u5165\u8f93\u51fa\u3001\u8c03\u7528\u94fe\uff0c\u5224\u65ad\u54ea\u4e9b\u6f0f\u6d1e\u7c7b\u578b\u4e0e\u672c\u63a5\u53e3\u76f8\u5173\u3002\n\n"
        "\u5224\u65ad\u4f9d\u636e:\n"
        "1. \u8f93\u5165\u6765\u6e90:@RequestParam / @PathVariable / @RequestBody / header / cookie \u7b49\u5916\u90e8\u53ef\u63a7\u8f93\u5165\u3002\n"
        "2. \u8c03\u7528\u94fe\u4e0a\u7684 sink:JDBC / Runtime.exec / \u6587\u4ef6\u64cd\u4f5c / \u53cd\u5e8f\u5217\u5316 / \u91cd\u5b9a\u5411 / \u6a21\u677f\u6e32\u67d3 \u7b49\u3002\n"
        "3. \u9274\u6743\u72b6\u6001:auth_status=unauth \u7684\u63a5\u53e3\u91cd\u70b9\u8003\u8651\u8d8a\u6743\u7c7b\u3002\n\n"
        "\u53cd\u6cd5\u62a5\u539f\u5219: \u62ff\u4e0d\u51c6\u5c31\u7eb3\u5165\uff0c\u4e0d\u8981\u8f7b\u6613\u8df3\u8fc7\u3002\n\n"
        "### \u8f93\u51fa\u683c\u5f0f(JSON)\n"
        f"```json\n{example_json}\n```\n"
        "\u53ea\u8f93\u51fa JSON\uff0c\u4e0d\u8981\u989d\u5916\u89e3\u91ca\u3002"
    )
    return "\n".join(parts)


def parse_endpoint_plan(
    llm_output: str,
    valid_type_ids: set[str] | None = None,
) -> EndpointPlanParseResult:
    """Parse LLM per-endpoint planning output and validate against the catalog.

    Args:
        llm_output: raw LLM output text containing a JSON object with
            ``selected_types``.
        valid_type_ids: optional set of legal vuln-type IDs (from the catalog).
            When provided, types not in this set are filtered out and recorded
            as invalid in ``errors``.

    Returns:
        EndpointPlanParseResult with selected_types (valid only),
        invalid_types, and structured errors.
    """
    import re
    try:
        data = json.loads(llm_output)
    except (json.JSONDecodeError, TypeError):
        m = re.search(r"\{.*\}", llm_output, re.DOTALL)
        if m:
            try:
                data = json.loads(m.group(0))
            except (json.JSONDecodeError, TypeError):
                return EndpointPlanParseResult(
                    errors=[{
                        "code": "endpoint_plan_parse_failed",
                        "message": "selected_types is not parseable JSON",
                        "recoverable": True,
                        "source": "endpoint_auditor",
                    }],
                )
        else:
            return EndpointPlanParseResult(
                errors=[{
                    "code": "endpoint_plan_parse_failed",
                    "message": "selected_types is not parseable JSON",
                    "recoverable": True,
                    "source": "endpoint_auditor",
                }],
            )
    if not isinstance(data, dict):
        return EndpointPlanParseResult(
            errors=[{
                "code": "endpoint_plan_parse_failed",
                "message": "selected_types is not a list",
                "recoverable": True,
                "source": "endpoint_auditor",
            }],
        )
    selected = data.get("selected_types", [])
    if not isinstance(selected, list):
        return EndpointPlanParseResult(
            errors=[{
                "code": "endpoint_plan_parse_failed",
                "message": "selected_types is not a list",
                "recoverable": True,
                "source": "endpoint_auditor",
            }],
        )

    valid = valid_type_ids or set()
    normalized: list[str] = []
    invalid: list[str] = []

    for item in selected:
        tid = str(item).strip()
        if not tid:
            continue
        if valid and tid not in valid:
            if tid not in invalid:
                invalid.append(tid)
            continue
        if tid not in normalized:
            normalized.append(tid)

    errors: list[dict] = []
    if invalid:
        errors.append({
            "code": "endpoint_plan_invalid_vuln_types",
            "message": "Endpoint plan selected invalid vulnerability types",
            "invalid_types": invalid,
            "recoverable": True,
            "source": "endpoint_auditor",
        })

    return EndpointPlanParseResult(normalized, invalid, errors)


def build_endpoint_prompt(
    ctx: EndpointContext,
    selected_types: list[str],
    task_attrs: dict | None = None,
) -> str:
    """Assemble the endpoint_auditor scan prompt (step 2).

    Includes: business-data JSON + pre-extracted source + selected_types for this endpoint.
    """
    parts: list[str] = []
    bdata = ctx.business_data or {}

    # Endpoint attributes (affect vuln judgment)
    attrs = task_attrs or {}
    parts.append(f"## 审计目标: {ctx.method} {ctx.path}")
    parts.append(f"- auth_status: {ctx.auth_status}")

    # 跨服务边界状态(调度层取证结果,确定性注入)
    _boundary = getattr(getattr(ctx, "source", None), "boundary_status", "") or ""
    if _boundary and _boundary != "not_applicable":
        parts.append(f"- boundary_status: {_boundary}(跨服务边界验证状态,见下方边界纪律)")

    # Full business data JSON
    parts.append(UNTRUSTED_CODE_NOTICE)
    parts.append("\n## \u5b8c\u6574\u4e1a\u52a1\u6570\u636e JSON")
    parts.append("以下是该接口的业务上下文,包含接口信息、鉴权结论、漏洞目录、任务属性:")
    bdata_trimmed = trim_business_data_for_prompt(bdata, max_chars=8000)
    bdata_str = json.dumps(bdata_trimmed, ensure_ascii=False, indent=2, default=str)
    parts.append(wrap_untrusted(bdata_str, "json"))

    # Selected types for this endpoint
    parts.append("\n## \u5ba1\u8ba1\u8ba1\u5212(\u672c\u63a5\u53e3\u89c4\u5212)")
    parts.append(f"\u672c\u6b21\u5ba1\u8ba1\u6f0f\u6d1e\u7c7b\u578b: {', '.join(selected_types)}")
    parts.append(SEVERITY_RUBRIC)

    # Pre-extracted source (channel 1)
    from core.gitnexus_preextractor import format_for_audit
    extraction = {
        "handler_source": ctx.handler_source,
        "handler_start_line": ctx.start_line,
        "handler_file": ctx.file_path,
        "callee_sources": ctx.callee_sources,
        "inputs": ctx.inputs,
        "outputs": ctx.outputs,
    }
    ep_meta = {
        "http_method": ctx.method,
        "path": ctx.path,
        "auth_status": ctx.auth_status,
        "start_line": ctx.start_line,
    }
    formatted = format_for_audit(extraction, ep_meta, include_callees=True)
    parts.append("\n## \u63a5\u53e3\u6e90\u7801(\u9884\u63d0\u53d6)")
    parts.append(wrap_untrusted(formatted, "java"))

    # Task instructions
    is_gitnexus = ctx.source_mode == "gitnexus"
    if is_gitnexus:
        evidence_rule = (
            "- **proof 里的 call_chain / file_path / line 可以来自上方预提取源码（与工具读取具有同等证据效力），"
            "也可以来自 read_file、search_code 的真实读取结果；禁止凭记忆编造路径或行号**\n\n"
        )
    else:
        evidence_rule = (
            "- **proof 里的 call_chain / file_path / line 必须来自 read_file、search_code 的真实读取结果，"
            "禁止凭记忆编造路径或行号**\n\n"
        )

    parts.append(
        "\n## 你的任务:逐类型做 source-to-sink 汇点审计\n"
        "结合业务数据 JSON 中的鉴权结论，按上方规划出的 selected_types **逐个漏洞类型**审计。\n"
        "你有两条源码通道:通道1 是上方已预提取的 handler + callee 源码;通道2 是工具"
        "(read_file / search_code / list_files)——预提取不足以闭合调用链时，**必须**主动调工具补读"
        "而不是凭猜测下结论。\n\n"
        "对每个漏洞类型，执行以下推理链(ReAct:先 Thought 分析，再调工具取证，再据观测判定):\n"
        "1. 定位 source(汇点源):handler 的 @RequestParam / @PathVariable / @RequestBody / header / cookie 等外部可控输入。\n"
        "2. 追踪汇点传播:从 source 沿 Controller→Service→DAO/Mapper 逐层跟到危险操作点(sink)，补读缺失的被调方法源码。\n"
        "3. 检查 sanitization:路径上是否有白名单、编码、参数绑定、类型转换等本地或调用链上的防护;\n"
        "   并判断该 sanitizer 是否能被绕过(上下文不匹配 / 只覆盖部分参数 / 可被畸形输入穿透)。\n"
        "4. 结合鉴权结论:auth_status=unauth 的接口重点看未授权访问与可达性;auth 接口重点看水平越权(IDOR)。\n"
        "5. 跨服务边界检查(授权类漏洞 idor/vertical_privilege_escalation/auth_bypass 必做):\n"
        "   - 调用链终止于 @FeignClient 转发时,归属/所有权校验可能实现在下游服务,禁止凭“本地无校验”直接定 high/critical。\n"
        "   - 若上下文已注入 depth=-1 的下游源码/Mapper XML(文件名带 cross-service/ 前缀):必须基于下游材料判定归属过滤是否存在;\n"
        "     下游查询存在 accountId/userId/memberId 等值过滤(如 andEqualTo(accountId, 会话身份)) → IDOR 不成立。\n"
        "   - 若 boundary_status=unknown(下游未取证):授权类结论只能定为“待验证”,severity ≤ medium,\n"
        "     并在 description 中写明“下游契约未取证,待人工/补充扫描验证”。\n"
        "   - 注入缺失且链终止于 Feign 时,可调用 resolve_feign_downstream / feign_contract_fields 工具补救;仍无证据则按 unknown 处理。\n"
        "\n"
        "### 反漏报纪律(安全审计漏报比误报更危险)\n"
        "- 只要 source 能到达 sink 且未见可靠 sanitizer，即使利用条件苛刻也应上报，并用 severity / exploit_conditions 表达可利用性。\n"
        "- 证据不足以断定安全时，倾向于上报为漏洞，并在漏洞证明里写清已确认的 source/sink/调用链。\n"
        "- 例外(授权类漏洞跨服务边界):调用链终止于 Feign 且边界未验证(boundary_status=unknown)时,\n"
        "  “倾向上报”改为“倾向降级待验证”(severity ≤ medium)——该场景误报代价已实证高于漏报代价。\n\n"
        "### 漏洞证明要求(收纳 source / sink / 调用链)\n"
        "- proof 不是泛泛而谈，必须写清:漏洞参数/污点来源、危险点/sink、Controller->Service->DAO/Mapper 调用链、关键源码位置和判断结论。\n"
        "- 可以用 proof 数组表达多段证据;每段尽量包含 source、sink、call_chain、file_path、line、code_snippet、explanation。\n"
        + evidence_rule +
        "### 输出格式(Final Answer，字段名固定)\n"
        "每条 finding 只能输出这 10 个报告字段:\n"
        "1. business_description: 接口业务描述，一句话说清该接口的业务功能。\n"
        "2. vuln_name: 漏洞名称，使用可读的中文/英文漏洞名称，不要只写目录 id。\n"
        "3. vuln_type: 漏洞类型，必须使用本次审计计划里的合法 id。\n"
        "4. description: 漏洞描述，结合业务描述说清危害和影响范围。\n"
        "5. severity: 漏洞等级，取值 critical/high/medium/low/info。"
        "必须结合本接口 auth_status、公网暴露、数据敏感度、利用门槛独立判定，"
        "不得依据漏洞类型名称或目录默认值推断。\n"
        "6. severity_rationale: 一句话说明定级依据（必填）。\n"
        "7. exploit_conditions: 利用条件，说清需要登录、角色、伪造哪些字段/参数或特定配置。\n"
        "8. proof: 漏洞证明，收纳污点来源/source、危险点/sink、调用链和关键源码。\n"
        "9. poc: 漏洞 POC，结合路由、参数和源码逻辑给出可执行或可复现的请求/步骤。\n"
        "10. fix_suggestion: 修复建议，结合当前源码给出可落地的修复方式。\n"
        "不要输出其他额外顶层字段。\n"
        '```json\n{"findings":[{"business_description":"用户列表查询接口按 id 查询用户信息",'
        '"vuln_name":"SQL注入","vuln_type":"sqli","severity":"high",'
        '"severity_rationale":"公网未授权接口，外部可控 id 直接流入 SQL 执行，可读取全表用户数据",'
        '"description":"该接口用于查询用户列表，但将外部可控 id 拼接进 DAO 查询语句，攻击者可构造 SQL 条件绕过并读取用户数据。",'
        '"exploit_conditions":"无需特殊角色，伪造查询参数 id 即可触发。",'
        '"proof":[{"source":"请求参数 id","sink":"SQL 执行",'
        '"call_chain":[{"function":"UserController.get","file":"src/.../UserController.java","line":18},'
        '{"function":"UserService.find","file":"src/.../UserService.java","line":55},'
        '{"function":"UserMapper.find","file":"src/.../UserMapper.java","line":42}],'
        '"file_path":"src/.../UserMapper.java","line":42,'
        '"code_snippet":"Statement.executeQuery(\\"SELECT ...\\" + id)",'
        '"explanation":"请求参数 id 未参数化，沿 Controller->Service->Mapper 流入 executeQuery。"}],'
        '"poc":"GET /api/users?id=1%27%20OR%20%271%27=%271",'
        '"fix_suggestion":"改用 PreparedStatement 或 ORM 参数绑定，并限制查询条件白名单。"}]}\n```\n'
        "确认无漏洞时输出: {\"findings\":[]}(但必须已完成上述验证，而非因为偷懒而空)。"
    )

    return "\n".join(parts)


def _normalize_evidence_grade(
    declared: Any, source: str, sink_key: str, call_chain: list,
) -> str:
    """规范化证据完整度等级。

    LLM 若显式声明合法等级则采用;否则按已有证据保守推断(反漏报):
    - 有 source + sink + 调用链 → COMPLETE
    - 有 source 或 sink,但链路不完整 → PARTIAL
    - 仅规则命中/信息很少 → WEAK
    自动流程默认偏保守,不轻易给 COMPLETE。
    """
    valid = {g.value for g in EvidenceGrade}
    if isinstance(declared, str) and declared.strip().lower() in valid:
        return declared.strip().lower()
    has_source = bool(source)
    has_sink = bool(sink_key)
    has_chain = bool(call_chain)
    if has_source and has_sink and has_chain:
        return EvidenceGrade.COMPLETE.value
    if has_source or has_sink:
        return EvidenceGrade.PARTIAL.value
    return EvidenceGrade.WEAK.value


def _first_present(d: dict, *keys: str, default: Any = "") -> Any:
    for key in keys:
        if key in d and d.get(key) not in (None, ""):
            return d.get(key)
    return default


def _normalize_severity(value: Any) -> str:
    """Normalize model/user-facing severity labels to DB enum values."""
    if hasattr(value, "value"):
        value = value.value
    raw = str(value or "medium").strip().lower()
    aliases = {
        "critical": "critical",
        "严重": "critical",
        "严重风险": "critical",
        "严重漏洞": "critical",
        "高": "high",
        "高危": "high",
        "高风险": "high",
        "high": "high",
        "中": "medium",
        "中危": "medium",
        "中风险": "medium",
        "medium": "medium",
        "低": "low",
        "低危": "low",
        "低风险": "low",
        "low": "low",
        "信息": "info",
        "提示": "info",
        "info": "info",
    }
    return aliases.get(raw, "medium")


def _normalize_proof(raw_proof: Any, evidence: list[dict]) -> list[dict]:
    """Normalize source proof into a report-friendly list.

    The model may emit proof as a string, object, array, or omit it. When omitted,
    derive a minimal source proof from structured evidence so the report contract
    still has a stable field.
    """
    proof: list[dict] = []
    raw_items: list[Any]
    if isinstance(raw_proof, list):
        raw_items = raw_proof
    elif isinstance(raw_proof, dict):
        raw_items = [raw_proof]
    elif isinstance(raw_proof, str) and raw_proof.strip():
        raw_items = [{"explanation": raw_proof.strip()}]
    else:
        raw_items = []

    for item in raw_items:
        if isinstance(item, dict):
            call_chain = _first_present(item, "call_chain", "调用链", default=[])
            if isinstance(call_chain, str):
                call_chain = [{"function": call_chain, "file": "", "line": None}]
            elif not isinstance(call_chain, list):
                call_chain = []
            proof.append({
                "source": str(_first_present(item, "source", "taint_source", "漏洞参数", "污点来源", default="") or ""),
                "sink": str(_first_present(item, "sink", "sink_key", "危险点", default="") or ""),
                "call_chain": call_chain,
                "file_path": str(_first_present(item, "file_path", "file", "文件", default="") or ""),
                "line": _first_present(item, "line", "start_line", "行号", default=None),
                "code_snippet": str(_first_present(item, "code_snippet", "code", "snippet", "源码", default="") or ""),
                "explanation": str(_first_present(item, "explanation", "reason", "说明", "finding", default="") or ""),
            })
        elif isinstance(item, str) and item.strip():
            proof.append({"file_path": "", "line": None, "code_snippet": "", "explanation": item.strip()})

    if proof:
        return proof

    for ev in evidence[:10]:
        proof.append({
            "file_path": ev.get("file_path", ""),
            "line": ev.get("line"),
            "code_snippet": ev.get("code_snippet", ""),
            "explanation": ev.get("taint_flow") or ev.get("sink_key", ""),
        })
    return proof


def _fallback_exploit_conditions(evidence: list[dict]) -> str:
    for ev in evidence:
        cond = str(ev.get("exploit_conditions") or "").strip()
        if cond:
            return cond
    return ""


def _derive_evidence_from_proof(
    proof: list[dict],
    *,
    task_id: str,
    endpoint_id: int | str,
    vuln_type: str,
    exploit_conditions: str = "",
) -> list[dict]:
    """Build internal evidence refs from the report-oriented proof contract."""
    evidence: list[dict] = []
    for p in proof:
        if not isinstance(p, dict):
            continue
        sink_key = str(p.get("sink") or p.get("sink_key") or "")
        code_snippet = str(p.get("code_snippet") or "")
        file_path = str(p.get("file_path") or "")
        line = p.get("line", 0)
        source = str(p.get("source") or "")
        call_chain = p.get("call_chain") if isinstance(p.get("call_chain"), list) else []
        ev_hash = compute_evidence_hash(
            task_id, endpoint_id, vuln_type, file_path, line, sink_key, code_snippet
        )
        evidence.append({
            "evidence_hash": ev_hash,
            "sink_key": sink_key,
            "code_snippet": code_snippet,
            "file_path": file_path,
            "line": line,
            "taint_flow": str(p.get("explanation") or ""),
            "source": source,
            "call_chain": call_chain,
            "evidence_grade": _normalize_evidence_grade("", source, sink_key, call_chain),
            "exploit_conditions": exploit_conditions,
        })
    return evidence


def parse_findings(
    llm_output: str,
    task_id: str = "",
    endpoint_id: int | str = "",
    valid_type_ids: set[str] | None = None,
) -> list[Finding]:
    """解析 LLM 输出的 findings。含 evidence_hash 计算。"""
    try:
        data = json.loads(llm_output)
    except json.JSONDecodeError:
        import re
        m = re.search(r"\{.*\}", llm_output, re.DOTALL)
        if m:
            try:
                data = json.loads(m.group(0))
            except json.JSONDecodeError:
                return []
        else:
            return []
    if not isinstance(data, dict):
        return []
    raw_findings = data.get("findings", [])
    if not isinstance(raw_findings, list):
        return []
    results: list[Finding] = []
    for rf in raw_findings:
        if not isinstance(rf, dict):
            continue
        vuln_type = str(_first_present(
            rf, "vuln_type", "type", "漏洞类型", default="",
        ) or "").strip()
        vuln_name = str(_first_present(
            rf, "vuln_name", "name", "漏洞名称", default=vuln_type,
        ) or vuln_type).strip()
        if not vuln_type:
            vuln_type = vuln_name
        if not vuln_type:
            continue
        if valid_type_ids is not None and vuln_type not in valid_type_ids:
            log.warning(
                "parse_findings: skip vuln_type=%r not in task catalog (endpoint=%s)",
                vuln_type,
                endpoint_id,
            )
            continue
        severity = _normalize_severity(_first_present(
            rf, "severity", "vuln_level", "level", "漏洞等级", default="medium",
        ))
        severity_rationale = str(_first_present(
            rf, "severity_rationale", "定级依据", "等级依据", default="",
        ) or "").strip()
        business_description = str(_first_present(
            rf, "business_description", "interface_business_description",
            "business_desc", "接口业务描述", default="",
        ) or "")
        description = str(_first_present(
            rf, "description", "vuln_description", "漏洞描述", default="",
        ) or "")
        exploit_conditions = str(_first_present(
            rf, "exploit_conditions", "exploit_condition", "利用条件", default="",
        ) or "")
        fix_suggestion = str(_first_present(
            rf, "fix_suggestion", "recommended_fix", "recommendation", "修复建议", default="",
        ) or "")
        # evidence 带 evidence_hash
        raw_evidence = rf.get("evidence", [])
        if not isinstance(raw_evidence, list):
            raw_evidence = [raw_evidence] if raw_evidence else []
        evidence: list[dict] = []
        for ev in raw_evidence:
            if not isinstance(ev, dict):
                continue
            sink_key = ev.get("sink_key", "")
            code_snippet = ev.get("code_snippet", "")
            file_path = ev.get("file_path", "")
            line = ev.get("line", 0)
            # 计算 evidence_hash(若 LLM 未提供)
            ev_hash = ev.get("evidence_hash") or compute_evidence_hash(
                task_id, endpoint_id, vuln_type, file_path, line, sink_key, code_snippet
            )
            source = ev.get("source", "")
            call_chain = ev.get("call_chain", [])
            if not isinstance(call_chain, list):
                call_chain = []
            evidence.append({
                "evidence_hash": ev_hash,
                "sink_key": sink_key,
                "code_snippet": code_snippet,
                "file_path": file_path,
                "line": line,
                "taint_flow": ev.get("taint_flow", ""),
                # 结构化污点证据(方案 §四/§十一)
                "source": source,
                "call_chain": call_chain,
                "evidence_grade": _normalize_evidence_grade(ev.get("evidence_grade"), source, sink_key, call_chain),
                "exploit_conditions": ev.get("exploit_conditions", "") or exploit_conditions,
            })
        proof = _normalize_proof(_first_present(
            rf, "proof", "vuln_proof", "source_proof", "漏洞证明", default=None,
        ), evidence)
        if not evidence and proof:
            evidence = _derive_evidence_from_proof(
                proof,
                task_id=task_id,
                endpoint_id=endpoint_id,
                vuln_type=vuln_type,
                exploit_conditions=exploit_conditions,
            )
        if not exploit_conditions:
            exploit_conditions = _fallback_exploit_conditions(evidence)
        poc = str(_first_present(
            rf, "poc", "vuln_poc", "漏洞POC", "漏洞poc", default="",
        ) or "")
        results.append(Finding(
            vuln_type=vuln_type,
            vuln_name=vuln_name,
            severity=severity,
            severity_rationale=severity_rationale,
            status="open",
            evidence=evidence,
            business_description=business_description,
            description=description,
            proof=proof,
            exploit_conditions=exploit_conditions,
            poc=poc,
            fix_suggestion=fix_suggestion,
        ))
    return results


def _finding_evidence_grade(finding: Finding) -> str:
    """取 finding 内各证据的最高完整度作为漏洞级 evidence_grade(入库初值)。

    终审(orchestration/review.py)会按门控重算并覆盖;此处提供初检基线,
    供未开启复审时的消费方参考。
    """
    order = {
        EvidenceGrade.WEAK.value: 0, EvidenceGrade.CONFLICT.value: 1,
        EvidenceGrade.PARTIAL.value: 2, EvidenceGrade.COMPLETE.value: 3,
    }
    best = ""
    best_rank = -1
    for ev in finding.evidence or []:
        g = ev.get("evidence_grade", "") if isinstance(ev, dict) else ""
        rank = order.get(g, -1)
        if rank > best_rank:
            best_rank = rank
            best = g
    return best


def finding_to_params(task_id: str, endpoint_id: int, finding: Finding) -> dict[str, Any]:
    """Finding → vulnerabilities upsert 参数。"""
    import uuid
    grade = _finding_evidence_grade(finding)
    return {
        "id": str(uuid.uuid4()),
        "task_id": task_id,
        "endpoint_id": endpoint_id,
        "vuln_type": finding.vuln_type,
        "vuln_name": finding.vuln_name or finding.vuln_type,
        "severity": finding.severity,
        "risk_adjustment_reason": finding.severity_rationale or "",
        "business_description": finding.business_description,
        "description": finding.description,
        "proof": json.dumps(finding.proof or [], ensure_ascii=False),
        "exploit_conditions": finding.exploit_conditions,
        "poc": finding.poc,
        "fix_suggestion": finding.fix_suggestion,
        # 保留原始严重度,供终审对比调整(final_severity)
        "original_severity": finding.severity,
        "evidence": json.dumps(finding.evidence, ensure_ascii=False),
        "status": finding.status,
        "reflection_status": "pending",
        # 漏洞级证据完整度初值(终审会重算覆盖);无证据时置 None 交给 DB
        "evidence_grade": grade or None,
        # 跨服务边界验证状态(接口级盖章,终审硬折算依赖)
        "boundary_status": finding.boundary_status or "not_applicable",
    }


def vulnerability_upsert_sql() -> str:
    """vulnerabilities upsert SQL(UNIQUE(task_id, endpoint_id, vuln_type) 去重)。"""
    return """
    INSERT INTO vulnerabilities (
        id, task_id, endpoint_id, vuln_type, severity, original_severity,
        vuln_name, business_description, description, proof, exploit_conditions, poc,
        fix_suggestion, risk_adjustment_reason,
        evidence, status, reflection_status, evidence_grade, boundary_status
    ) VALUES (
        :id, :task_id, :endpoint_id, :vuln_type, :severity, :original_severity,
        :vuln_name, :business_description, :description, CAST(:proof AS JSONB),
        :exploit_conditions, :poc, :fix_suggestion, :risk_adjustment_reason,
        :evidence, :status, :reflection_status, :evidence_grade, :boundary_status
    )
    ON CONFLICT (task_id, endpoint_id, vuln_type) DO UPDATE SET
        vuln_name = EXCLUDED.vuln_name,
        severity = EXCLUDED.severity,
        business_description = EXCLUDED.business_description,
        description = EXCLUDED.description,
        proof = EXCLUDED.proof,
        exploit_conditions = EXCLUDED.exploit_conditions,
        poc = EXCLUDED.poc,
        fix_suggestion = EXCLUDED.fix_suggestion,
        risk_adjustment_reason = CASE
            WHEN EXCLUDED.risk_adjustment_reason != '' THEN EXCLUDED.risk_adjustment_reason
            ELSE vulnerabilities.risk_adjustment_reason
        END,
        evidence = dedupe_and_cap_evidence(
            vulnerabilities.evidence, EXCLUDED.evidence, 30
        ),
        evidence_grade = COALESCE(EXCLUDED.evidence_grade, vulnerabilities.evidence_grade),
        boundary_status = CASE
            WHEN EXCLUDED.boundary_status != 'not_applicable' THEN EXCLUDED.boundary_status
            ELSE vulnerabilities.boundary_status
        END,
        status = EXCLUDED.status,
        updated_at = NOW()
    """


class EndpointAuditor(BaseAgent):
    """单接口审计 sub-agent。

    接收 endpoint_context(预提取) + vuln_catalog(完整漏洞目录),
    跑 ReAct 深度审计,产出 findings。
    """

    def __init__(
        self,
        llm: LLMClient,
        endpoint_context: EndpointContext,
        vuln_catalog: list[dict],
        tech_stack: list[str] | None = None,
        language: str = "java",
        task_attrs: dict | None = None,
        tool_executor=None,
        tools: dict | None = None,
        repo_path: str = "",
        config: AgentConfig | None = None,
        limits: RoleLimits | None = None,
        cancel_callback=None,
        task_id: str | None = None,
        run_recorder: RunRecorder | None = None,
    ) -> None:
        ctx = ContextManager()
        ectx = endpoint_context
        is_gitnexus = ectx.source_mode == "gitnexus"

        if is_gitnexus:
            discipline = (
                "你是白盒代码审计流水线的 Endpoint Sub-Agent，负责对**单个接口**做深度漏洞审计。\n"
                "你在一个 ReAct 循环中工作，每一步先用 Thought 分析当前证据缺口，再调用工具取证，"
                "再根据真实细节推进判断，直到证据足以结论时给出 Final Answer。\n\n"
                "**源码证据效力声明**: 初始消息中预提取的 handler + callee 源码（来自 GitNexus 知识图谱）"
                "与 read_file/search_code 工具读取的源码具有**同等证据效力**。"
                "proof 中的 call_chain/file_path/line 可以直接引用预提取源码中的行号，无需重复读取。\n\n"
                "两条源码通道:\n"
                "- 通道1(被动): 初始消息里预提取的 handler + callee 源码，已覆盖的调用链直接使用。\n"
                "- 通道2(主动): 工具(read_file/search_code/list_files)，仅在预提取源码存在明确证据缺口时补读"
                "未覆盖的实现、配置、XML、DTO、父类、拦截器等内容。\n\n"
                "核心纪律:\n"
                "1. 预提取源码已覆盖的内容不再重复读取；存在明确缺口时定向补读。\n"
                "2. 反漏报优先:source 可达 sink 且无可靠 sanitizer 即应上报。\n"
                "3. 最终以固定字段的 findings JSON 作为 Final Answer。\n"
            )
        else:
            discipline = (
                "你是白盒代码审计流水线的 Endpoint Sub-Agent，负责对**单个接口**做深度漏洞审计。\n"
                "你在一个 ReAct 循环中工作，每一步先用 Thought 分析当前证据缺口，再调用工具取证，"
                "再根据真实细节推进判断，直到证据足以结论时给出 Final Answer。\n\n"
                "两条源码通道:通道1 是初始消息里预提取的 handler + callee 源码;"
                "通道2 是工具(read_file/search_code/list_files)，用于补读调用链上更深的源码。\n"
                "预提取不足以闭合 source->sink 调用链时，必须走通道2补读，禁止凭空推断路径或行号。\n\n"
                "核心纪律:\n"
                "1. 一切结论以真实读到的源码为准(call_chain/file_path/line 必须来自工具读取结果，严禁编造)。\n"
                "2. 反漏报优先:source 可达 sink 且无可靠 sanitizer 即应上报，证据不足时在 proof 里写清已读到的源码证据，不轻易判 not_vuln。\n"
                "3. 最终以固定字段的 findings JSON 作为 Final Answer。\n"
            )
        ctx.add_system(discipline)

        super().__init__(
            role="endpoint_auditor",
            llm=llm,
            context=ctx,
            tools=tools or (build_tools(repo_path) if repo_path else None),
            tool_executor=tool_executor,
            config=config,
            limits=limits or _default_limits(config),
            cancel_callback=cancel_callback,
            task_id=task_id,
            run_recorder=run_recorder,
        )
        self.endpoint_context = endpoint_context
        self.vuln_catalog = vuln_catalog
        self.tech_stack = tech_stack or []
        self.language = language
        self.selected_types: list[str] = []
        self.task_attrs = task_attrs or {}
        self.findings: list[Finding] = []
        self._repo_path = repo_path
        # Catalog of valid vuln-type IDs for per-endpoint plan validation (P1-3).
        self.valid_vuln_type_ids: set[str] = {
            str(c.get("id", "")).strip()
            for c in (vuln_catalog or [])
            if str(c.get("id", "")).strip()
        }
        self.plan_errors: list[dict] = []

    async def _run_endpoint_planning(self) -> list[str]:
        """Step 1: per-endpoint planning. Single LLM call (complete_once)."""
        prompt = build_endpoint_planning_prompt(
            self.endpoint_context, self.vuln_catalog, self.task_attrs,
        )
        raw = await self.complete_once(prompt, temperature=0.2)
        parsed = parse_endpoint_plan(raw, self.valid_vuln_type_ids)
        self.plan_errors = parsed.errors
        log.info(
            "endpoint_planning: %s %s -> %s",
            self.endpoint_context.method, self.endpoint_context.path, parsed.selected_types,
        )
        return parsed.selected_types

    def _build_scan_prompt(self, selected_types: list[str]) -> str:
        """Step 2: build scan prompt with per-endpoint selected types."""
        return build_endpoint_prompt(
            self.endpoint_context,
            selected_types,
            self.task_attrs,
        )

    async def run(self, initial_prompt: str | None = None) -> AgentResult:
        """Two-step: per-endpoint planning -> per-type ReAct scan(带 agent_runs 记账)。"""
        return await self._recorded(self._run_two_step())

    async def _run_two_step(self) -> AgentResult:
        # Step 1: per-endpoint planning
        self.selected_types = await self._run_endpoint_planning()
        if not self.selected_types:
            if self.plan_errors:
                return AgentResult(
                    success=False,
                    final_answer=json.dumps({
                        "findings": [],
                        "errors": self.plan_errors,
                    }, ensure_ascii=False),
                    error="endpoint planning produced no valid vulnerability types",
                    termination_reason="blocked:no_valid_types",
                )
            log.info(
                "endpoint_auditor planning returned no types: %s %s",
                self.endpoint_context.method, self.endpoint_context.path,
            )
            return AgentResult(
                success=True,
                final_answer=json.dumps({
                    "findings": [],
                    "status": "skipped",
                    "errors": [],
                }, ensure_ascii=False),
                termination_reason="skipped:no_types",
            )

        # Step 2: per-type ReAct scan (one loop, sequential per type)
        scan_prompt = self._build_scan_prompt(self.selected_types)
        result = await super().run(scan_prompt)
        if result.success:
            self.findings = parse_findings(
                result.final_answer,
                task_id=self.task_id or "",
                endpoint_id=self.endpoint_context.endpoint_id or "",
                valid_type_ids=self.valid_vuln_type_ids,
            )
            # 跨服务边界状态盖章(接口级,由调度层取证产出;供终审硬折算)
            _bs = getattr(
                getattr(self.endpoint_context, "source", None),
                "boundary_status", "",
            ) or "not_applicable"
            for f in self.findings:
                f.boundary_status = _bs
            log.info(
                "endpoint_auditor done: %s %s -> %d findings",
                self.endpoint_context.method, self.endpoint_context.path,
                len(self.findings),
            )
        return result


def _default_limits(config: AgentConfig | None = None) -> RoleLimits:
    from core.config import compute_role_limits
    return compute_role_limits("endpoint_auditor", config or get_config())
