"""架构审计 Agent — 全局鉴权扫描 + 逐接口鉴权 + 全局过滤画像。"""

from __future__ import annotations

import json
import logging

from core.agent_base import BaseAgent, RunRecorder
from core.config import AgentConfig, RoleLimits, compute_role_limits, get_config
from core.context import ContextManager
from core.llm import LLMClient

from agents.auth_rule_engine import apply_decision_to_endpoint, classify_endpoints
from agents.prompt_safety import UNTRUSTED_CODE_NOTICE
from agents.recon_common import (
    EndpointData,
    SecurityProfileData,
    _extract_json,
    build_auth_inventory,
    merge_auth_into_endpoints,
    parse_auth_results,
    parse_security_profile,
    persist_endpoints,
    persist_security_profile,
    validate_auth_scan,
)

log = logging.getLogger("audit.arch_audit")

_PHASE2B_BATCH_SIZE = 30


def build_auth_scan_prompt(
    endpoints: list[EndpointData] | None = None,
    task_attrs: dict | None = None,
    tech_hints: dict | None = None,
) -> str:
    """阶段2a 全局鉴权扫描 prompt。"""
    endpoints = endpoints or []
    task_attrs = task_attrs or {}
    tech_hints = tech_hints or {}

    # Build compact annotation summary from endpoint security_annotations
    source_summary = ""
    ann_lines = []
    for e in endpoints:
        anns = [str(a).strip() for a in (e.security_annotations or []) if str(a).strip()]
        if anns:
            ann_lines.append(f"  {e.http_method} {e.path}: {', '.join(anns[:5])}")
    if ann_lines:
        source_summary = (
            "## Handler declarative security markers\n"
            + "\n".join(ann_lines)
            + "\n\n"
        )
    hints_text = (
        "## 已知技术栈线索\n" + json.dumps(tech_hints, ensure_ascii=False) + "\n\n"
        if tech_hints
        else ""
    )
    # source_summary is prepended to the prompt below
    return (
        source_summary +
        "## 架构审计 — 阶段2a 全局鉴权机制扫描\n"
        "你是架构审计员,现在识别项目的**顶层全局鉴权体系**。目标是搞清楚「这个项目用什么拦住未授权请求」,"
        "而不是逐个接口下结论(那是阶段2b)。\n\n"
        "### 前提\n"
        "- 项目可能使用 Java、PHP、Python,也可能存在多语言、多模块或多框架并行。\n"
        "- 不预设语言或框架,所有结论以源码事实为准。\n\n"
        "### 判定基准(用 read_file / search_code / list_files 主动读源码取证)\n"
        "- 定位鉴权组件并确认其是否真正被注册生效。\n"
        "- 确认 URL/路径 pattern 覆盖范围与放行白名单。\n"
        "- 区分「存在」与「生效」:仅有依赖或类/函数定义不等于生效;必须看到注册 + 覆盖当前接口路径才算覆盖。\n\n"
        "### 参考线索(非穷举,不限于以下框架和机制)\n"
        "机制类型:全局 middleware/filter、interceptor、路由或控制器 guard、annotation/decorator、"
        "dependency、permission/policy/gate/voter、AOP、JWT、Session、API Key、gateway、自研鉴权实现。\n"
        "- Java: Spring Security、Shiro、Servlet Filter、HandlerInterceptor、JAX-RS Filter、AOP/注解\n"
        "- PHP: Laravel middleware/gate/policy、Symfony firewall/access_control/voter、ThinkPHP middleware\n"
        "- Python: Django middleware/decorator/permission、Flask before_request/decorator、"
        "FastAPI/Starlette dependency/middleware、DRF authentication/permission\n\n"
        "### 反漏报纪律\n"
        "- permitAll() / anon / 公开路由 是**合法的**放行,但意味着该范围**无鉴权**,要如实标 coverage 与 is_effective。\n"
        "- 只有读到明确证据才写 is_effective=true;拿不准写 false 或在 conclusion 里说明存疑,绝不乐观假设。\n"
        "- 禁止“拦截所有请求”“所有接口都需要登录”这类无证据的泛化措辞;覆盖范围必须落实为具体 URL pattern 或注册点,"
        "无法给出具体覆盖证据的机制一律 is_effective=false。\n"
        "### 多机制完整性约束\n"
        "- 若项目存在多种鉴权机制(多个 Filter / 拦截器 / middleware / AOP 切面 / 注解 / 网关 / Session 等),"
        "auth_methods_found 必须**逐条列全**,禁止只报最主要的一种。\n"
        "- summary 中须说明是否已确认不存在其他并行鉴权链路。\n"
        "### 生效证据约束\n"
        "- 每条机制 is_effective=true 必须**同时满足**:①组件被注册或装配;②覆盖范围明确;③无明确放行或绕过。"
        "缺任一者写 false,并在 evidence 说明缺什么。\n"
        "- location(文件:行号)与 source_code 缺失视为未取证,is_effective **不得**为 true。\n"
        "### 声明式鉴权标记(auth_annotations)\n"
        "- 识别项目中的声明式鉴权标记:Java annotation、PHP attribute/route middleware、Python decorator/dependency/permission 等。\n"
        "- 指明标记名称、由什么执行(AOP 切面 / middleware / @EnableMethodSecurity / 框架内置等)、是否生效。\n"
        "- 判定处理函数/handler 级声明式鉴权是否已在运行时完成统一启用或装配,写入 method_security_enabled。\n"
        "### URL 覆盖规则(url_coverage)\n"
        "- 对 URL 模式类机制输出结构化覆盖规则,使用 Ant 风格 * / **(不同框架的 regex/glob/prefix 须归一化为 Ant 格式)。\n"
        "- protect_patterns 为受保护路径,whitelist_patterns 为放行白名单。\n"
        "- 每条 pattern 优先输出 {\"method\":\"GET\",\"path\":\"/api/**\"} 结构化格式(区分 HTTP method);\n"
        "  纯字符串也接受(如 \"/api/**\" 或 \"GET:/api/**\"),引擎会自动归一化。\n"
        "- pattern 必须以 / 开头;Ant 风格 * 单段、** 跨段。\n\n"
        "### 源码级鉴权执行点（auth_primitives）\n"
        "上述 auth_methods_found 识别的是框架级机制(Filter/Middleware/Interceptor 等)。"
        "很多项目还存在**命令式鉴权执行点**:handler 或中间件内部调用的、验证凭证并在失败时终止请求的共享方法。\n\n"
        "**识别路径（从已有发现下钻,非盲搜）**：\n"
        "1. 你已读到的 Filter/Interceptor/middleware/AOP 源码中,是否调用了一个具体方法来获取/验证凭证？"
        "（如 JWT Filter 内 `accountClient.getLoginAccount(request)`）\n"
        "2. 是否存在 BaseController/基类 的 initialize/__construct/before_action 中统一调用鉴权方法？\n"
        "3. 若未发现任何全局机制,读 endpoints 列表中 1 个代表性 handler,看它内部是否调用了共享鉴权方法。\n"
        "4. 追踪项目特有的鉴权异常类名（如 UnauthorizedException、AuthException、BusinessException(\"未登录\")）的抛出点。\n\n"
        "**判定标准（同时满足）**：\n"
        "- 该方法的核心职责是验证当前请求的登录态/凭证/权限\n"
        "- 验证失败时**终止请求**（throw/abort/exit/return 401/redirect to login）\n"
        "- 被多个 handler 或中间件共同调用（不是某个 handler 内的一次性逻辑）\n"
        "- 定义在**项目源码**中（非 vendor/framework 内置,如 Laravel 的 auth()->user() 不报）\n\n"
        "**排除项（不要报为 auth_primitives）**：\n"
        "- login/register/logout 接口方法（它们是创建/销毁会话,不是验证会话）\n"
        "- token 生成/刷新方法（签发凭证,不是校验凭证）\n"
        "- 返回 bool/null 但不阻断请求的辅助方法（如 isAuthenticated() 仅返回 true/false,由调用方决定后续）\n"
        "- 吞异常返回 null/false 的变体方法（如 getIfLogin 内部 try-catch 后 return null）:"
        "这类方法不阻断请求,只登记 failure_behavior=throw/abort/exit/return_401/redirect 的阻断型方法\n"
        "- DTO/Entity/Model/常量类\n\n"
        "**各语言典型模式（参考,项目可能自研任意命名）**：\n"
        "- Java: `XxxClient.getLoginAccount()` → throw UnauthorizedException; "
        "`LoginCheckUtil.checkLogin()` → throw BusinessException; "
        "`SecurityUtils.getSubject().checkPermission()` → throw AuthorizationException\n"
        "- PHP: `BaseController::checkLogin()` → $this->error('未登录'); "
        "`AuthService::verify()` → abort(401); "
        "ThinkPHP initialize() → session 检查 + exit\n"
        "- Python: `get_current_user()` → raise HTTPException(401); "
        "`verify_token(request)` → return JSONResponse(401); "
        "Django mixin 的 `dispatch()` → redirect(login_url)\n\n"
        "**硬约束**：\n"
        "- 禁止逐个 Controller/Handler 遍历。你只找方法**定义**本身（通常 1~3 个方法,额外 2~5 次工具调用）\n"
        "- 禁止用 search_code(\"login\") 或 search_code(\"auth\") 这类泛关键词盲搜（噪音过大）\n"
        "- 正确做法:从你已读到的鉴权组件源码中提取方法名 → 精确 search_code 该方法名 → read_file 确认\n"
        "- 系统通过调用图自动追溯所有调用者,你无需列举谁调用了它\n"
        "- 若项目完全依赖框架级机制且无额外命令式方法,或项目无鉴权,输出空数组 []\n"
        "- method_name 必须精确匹配源码中的方法/函数名（用于图查询,大小写敏感）\n\n"
        f"{hints_text}"
        "## 任务属性\n"
        f"项目类型:{task_attrs.get('project_type', 'toc')} / "
        f"公网:{task_attrs.get('is_public', True)}\n\n"
        "## 输出 JSON 字段(字段名固定,evidence/source_code 必须来自真实读取的源码)\n"
        '{"auth_framework":"实际鉴权框架或自研体系", "auth_mechanism":"如 JWT Middleware / Session", '
        '"method_security_enabled":true, '
        '"auth_methods_found":[{"type":"filter|middleware|interceptor|decorator|dependency|guard|'
        'policy|aop|annotation|gateway|other",'
        '"location":"文件路径:行号","source_code":"关键源码片段",'
        '"evidence":"为何判定生效/不生效的依据","coverage":"global|endpoint","is_effective":true,'
        '"conclusion":"该机制的鉴权结论"}], '
        '"auth_annotations":[{"annotation_names":["RequireLogin","CheckAdmin"],'
        '"enforced_by":"AOP LoginAspect / Spring @EnableMethodSecurity / Laravel middleware","is_effective":true,'
        '"ineffective_reason":"","evidence":{"file":"LoginAspect.java","line":20}}], '
        '"url_coverage":[{"mechanism":"SpringSecurity-JWT","protect_patterns":[{"method":"GET","path":"/api/**"}],'
        '"whitelist_patterns":[{"method":"GET","path":"/api/login"},{"method":"","path":"/public/**"}],"is_effective":true,'
        '"evidence":{"file":"SecurityConfig.java","line":42}}], '
        '"auth_primitives":[{"method_name":"getLoginAccount","class_name":"AccountClient",'
        '"file_path":"src/.../AccountClient.java","line":42,'
        '"failure_behavior":"throw","is_mandatory":true,'
        '"evidence":"凭证缺失时 throw UnauthorizedException"}], '
        '"summary":"全局鉴权体系一句话总结(含是否确认无其他并行鉴权链路)"}\n\n'
        "### 字段说明\n"
        "- method_security_enabled: 方法/处理函数/handler 级声明式鉴权是否已在运行时完成统一启用或装配(不限于 Java 注解机制)。\n"
        "- auth_methods_found: 每条鉴权组件(类型/位置/源码/覆盖/是否生效)。\n"
        "- auth_annotations: 声明式鉴权标记清单(标记名/执行者/是否生效/证据);无标记时输出空数组。\n"
        "- url_coverage: URL 模式覆盖规则(机制名/保护路径/白名单/Ant 模式/是否生效);无 URL 机制时输出空数组。\n"
        "- protect_patterns / whitelist_patterns 中每条元素优先用 {\"method\":\"...\",\"path\":\"...\"} 结构;纯字符串也兼容。\n"
        "- auth_primitives: 项目源码中的命令式鉴权执行点(方法/函数定义)。系统将通过调用图自动追溯所有调用者。\n"
        "  method_name: 方法/函数名(精确匹配源码,大小写敏感,用于图查询)\n"
        "  class_name: 所在类名(Java/PHP)或模块文件名(Python,如 deps.py、auth_utils.py)\n"
        "  file_path: 方法定义所在文件(相对于项目根目录)\n"
        "  line: 方法定义起始行号(若不确定填 0)\n"
        "  failure_behavior: throw | abort | exit | return_401 | redirect | return_null\n"
        "  is_mandatory: true=失败时请求一定被终止; false=失败时请求可能继续\n"
        "  evidence: 一句话说明判定依据\n"
        "  无命令式鉴权方法时输出空数组 []。不要为了填充而强行找。\n"
        "- 所有布尔字段必须使用 JSON 原生 true/false,禁止输出字符串 \"true\" 或 \"false\"。\n\n"
        "只输出 JSON 作为 Final Answer,不要额外解释。"
    )


def build_phase3_prompt(hints: dict | None = None) -> str:
    """阶段3 全局安全画像 prompt(过滤/技术栈/鉴权框架)。"""
    hints = hints or {}
    hints_text = (
        "## 已知技术栈线索\n" + json.dumps(hints, ensure_ascii=False) + "\n\n"
        if hints
        else ""
    )
    return (
        "## 架构审计 — 阶段3 全局输入/输出过滤画像\n"
        "识别项目**顶层全局输入/输出防护机制**,这些结论会作为「防护线索」写入黑板,供后续复审的降级门控参考。\n"
        "因此必须极其严谨:黑板上的防护事实一旦被误判为「全局生效」,可能导致真实漏洞被误降级放过。\n\n"
        "### 前提\n"
        "- 项目可能使用 Java、PHP、Python 或混合技术栈,不预设语言或框架。\n"
        "- 所有结论以源码事实为准。\n\n"
        "### 审计方法(主动读源码取证)\n"
        "1. 输入过滤:全局 middleware/filter、请求 hook、参数绑定和验证、XSS/SQL 关键字处理、WAF 类组件、框架扩展点。\n"
        "2. 输出过滤:统一响应处理、编码/转义、模板自动转义、序列化 hook、脱敏组件。\n"
        "3. 对每个防护判定其**作用范围 coverage**(全项目 global / 仅部分路径)与**是否真正生效**。\n\n"
        "### 参考线索(非穷举,不限于以下框架)\n"
        "- Java: Filter、Interceptor、ControllerAdvice、ResponseBodyAdvice\n"
        "- PHP: middleware、event subscriber/listener、request/response transformer、模板配置\n"
        "- Python: middleware、before/after request、dependency、validator、renderer、模板配置\n\n"
        "### 反漏报纪律(关键)\n"
        "- has_global_input_filter / has_global_output_filter 只有在读到「注册生效 + 覆盖全项目」的确凿证据时才置 true。\n"
        "- 不确定覆盖范围时,coverage 写实际观察到的范围,**禁止**夸大为 global;宁可保守标窄。\n"
        "- 防护只是「线索」,不代表某接口一定安全;绝不能据此下漏洞结论。\n"
        "- 存在绕过路径(如仅拦 GET 不拦 POST、仅编码 HTML 不管 JS 上下文)必须在 evidence 中写明。\n\n"
        f"{hints_text}"
        "## 输出 JSON 字段(字段名固定,evidence 必须来自真实源码)\n"
        '{"auth_framework":"...", "auth_mechanism":"...", "tech_stack":["实际语言","实际框架"],'
        ' "has_global_input_filter":true/false, "has_global_output_filter":true/false,'
        ' "input_filter_conclusion":{"component":"组件类名","file_path":"文件:行号",'
        '"coverage":"global 或真实局部范围","evidence":"注册、覆盖和绕过证据"},'
        ' "output_filter_conclusion":{"component":"...","file_path":"...","coverage":"...","evidence":"..."},'
        ' "summary":"全局防护画像总结"}\n\n'
        "- tech_stack 必须是数组。\n"
        "- has_global_input_filter / has_global_output_filter 必须是 JSON 原生布尔类型。\n\n"
        "只输出 JSON 作为 Final Answer,不要额外解释。"
    )


# role 仍为 recon(事件/会话报告统一口径),仅预算 key 按 Agent 细分。
def _default_limits(config: AgentConfig | None = None) -> RoleLimits:
    return compute_role_limits("arch_audit", config or get_config())


class ArchAuditAgent(BaseAgent):
    """架构审计 Agent:阶段2a/2b/3 + 回写 auth_* 与 security_profile。"""

    def __init__(
        self,
        llm: LLMClient,
        task_id: str,
        repo_path: str = "",
        repo_name: str = "",
        tool_executor=None,
        tools: dict | None = None,
        config: AgentConfig | None = None,
        limits: RoleLimits | None = None,
        cancel_callback=None,
        task_attrs: dict | None = None,
        run_recorder: RunRecorder | None = None,
    ) -> None:
        ctx = ContextManager()
        ctx.add_system(
            "你是白盒代码审计流水线的架构审计 Agent。\n"
            "职责:顶层鉴权判定 + 全局输入/输出过滤画像。支持 Java、PHP、Python 和混合技术栈。\n"
            "阶段2 架构审计: 2a 全局鉴权机制扫描 → 2b 逐接口鉴权判定 → 3 全局过滤画像。\n\n"
            "你有工具(read_file/search_code/list_files)可用于源码取证。框架线索仅作参考,结论以实际源码为准。\n"
            "核心工作纪律:\n"
            "1. 区分「组件存在」与「组件对当前接口真实生效」——只有读到注册 + 覆盖证据才算生效。\n"
            "2. 反漏报优先: 拿不准鉴权是否覆盖时标 false,绝不乐观假设为已鉴权、已防护。\n"
            "3. 全局过滤结论会进黑板供复审降级门控,误判为 global 生效会放过真实漏洞,故 coverage 宁窄勿宽。\n"
            "4. 所有 evidence / file_path / line 必须来自真实读取的源码,禁止编造;索引缺失时如实标不可判定。\n"
            "5. 每个阶段都按该阶段用户提示输出 JSON object 或 JSON array,字段名固定。\n"
            f"{UNTRUSTED_CODE_NOTICE}"
        )
        super().__init__(
            role="arch_audit",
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
        self.task_id = task_id
        self.repo_path = repo_path or ""
        self.repo_name = repo_name or ""
        self.task_attrs = task_attrs or {}
        self.endpoints: list[EndpointData] = []
        self.security_profile: SecurityProfileData | None = None
        self.auth_scan: dict | None = None
        self.endpoint_id_map: dict[tuple[str, str], int] = {}

    async def _emit_step(
        self, event_type: str, message: str, metadata: dict | None = None,
    ) -> None:
        from core.llm_monitor import emit_event
        from core.event_display import stage_db

        md = dict(metadata or {})
        md.setdefault("stage", "arch_audit")
        db_agent, db_phase, _ = stage_db("arch_audit")
        await emit_event(
            event_type,
            message=message,
            phase=db_phase,
            metadata=md,
            agent_name=db_agent,
        )

    async def run_phase2a_auth_scan(self) -> dict | None:
        prompt = build_auth_scan_prompt(self.endpoints, self.task_attrs, self._tech_hints())
        result = await super().run(prompt)
        if not result.success:
            log.warning("phase2a 鉴权扫描失败: %s", result.error)
            self.auth_scan = None
            return None
        data = _extract_json(result.final_answer)
        self.auth_scan = data if isinstance(data, dict) else None
        # P5: 结构化校验,强制降级存疑/无覆盖证据的 is_effective 项并留痕
        if self.auth_scan:
            validate_auth_scan(self.auth_scan, self.task_id)
        return self.auth_scan

    async def run_phase2b_endpoint_auth(self) -> list[EndpointData]:
        if not self.endpoints:
            return []
        if get_config().auth_rule_engine_enabled:
            uncertain = self._apply_rule_engine()
            if not uncertain:
                self._enrich_auth_methods_from_scan()
                return self.endpoints
            await self._run_phase2b_batches(uncertain)
            self._enrich_auth_methods_from_scan()
            return self.endpoints
        prompt = self._build_endpoint_auth_prompt()
        result = await super().run(prompt)
        if not result.success:
            log.warning("phase2b 接口鉴权判定失败: %s", result.error)
            return self.endpoints
        auth_results = parse_auth_results(result.final_answer)
        merge_auth_into_endpoints(self.endpoints, auth_results)
        self._enrich_auth_methods_from_scan()
        return self.endpoints

    def _apply_rule_engine(self) -> list[EndpointData]:
        """确定性规则引擎:confident 结论直接写回,返回非确定判定子集供 phase2b LLM。"""
        inventory = build_auth_inventory(self.auth_scan)
        dicts = [
            {
                "http_method": ep.http_method,
                "path": ep.path,
                "security_annotations": ep.security_annotations or [],
                "controller": ep.controller or "",
                "function_name": ep.function_name or "",
            }
            for ep in self.endpoints
        ]
        trace_hits = getattr(self, "_auth_trace_hits", [])
        pairs = classify_endpoints(dicts, inventory, trace_hits=trace_hits)
        confident_count = 0
        for ep, (_, decision) in zip(self.endpoints, pairs):
            if decision.confident:
                apply_decision_to_endpoint(ep, decision)
                confident_count += 1
            elif decision.evidence.get("source") == "gitnexus_calls":
                # 未核验的追溯命中: 附 hit 上下文供 phase2b LLM 复核(S3)
                ep._trace_context = dict(decision.evidence)
        uncertain = [
            ep for ep, (_, dec) in zip(self.endpoints, pairs) if not dec.confident
        ]
        log.info(
            "phase2b 规则引擎: 确定性判定 %d/%d, 剩余待判定 %d",
            confident_count,
            len(self.endpoints),
            len(uncertain),
        )
        return uncertain

    async def _run_phase2b_batches(self, uncertain: list[EndpointData]) -> None:
        """按 controller 分组后分批调用 LLM,批间 reset 避免上下文膨胀。"""
        groups: dict[str, list[EndpointData]] = {}
        group_order: list[str] = []
        for ep in uncertain:
            key = ep.controller or ""
            if key not in groups:
                groups[key] = []
                group_order.append(key)
            groups[key].append(ep)
        ordered = [ep for key in group_order for ep in groups[key]]
        batches = [
            ordered[i : i + _PHASE2B_BATCH_SIZE]
            for i in range(0, len(ordered), _PHASE2B_BATCH_SIZE)
        ]
        for batch in batches:
            self.context.reset()
            prompt = self._build_endpoint_auth_prompt(batch)
            result = await super().run(prompt)
            if not result.success:
                log.warning("phase2b 接口鉴权判定失败(批次): %s", result.error)
                continue
            auth_results = parse_auth_results(result.final_answer)
            merge_auth_into_endpoints(self.endpoints, auth_results)

    def _build_endpoint_auth_prompt(
        self, endpoints: list[EndpointData] | None = None
    ) -> str:
        eps = endpoints if endpoints is not None else self.endpoints
        lines = []
        for e in eps:
            anns = ", ".join(str(a).strip() for a in (e.security_annotations or []) if str(a).strip())
            suffix = f"  [{anns}]" if anns else ""
            lines.append(f"- {e.http_method} {e.path} ({e.controller}.{e.function_name}){suffix}")
            trace_ctx = getattr(e, "_trace_context", None)
            if isinstance(trace_ctx, dict) and trace_ctx.get("source") == "gitnexus_calls":
                chain = " -> ".join(
                    str(c.get("function") or "?") for c in (trace_ctx.get("call_chain") or [])
                ) or str(trace_ctx.get("auth_method") or "")
                lines.append(
                    f"  ↳ 调用图追溯线索(未经源码核验,需你读源码复核): {chain}"
                    f" (handler={trace_ctx.get('handler_file') or ''}:{trace_ctx.get('handler_line') or '?'},"
                    f" hops={trace_ctx.get('hops')}, intermediate_check={trace_ctx.get('intermediate_check') or 'n/a'})"
                )
        eps_text = "\n".join(lines)
        auth_inventory = json.dumps(
            build_auth_inventory(self.auth_scan), ensure_ascii=False, indent=2
        )
        return (
            "## 架构审计 — 阶段2b 接口级鉴权判定\n"
            "依据阶段2a 得出的全局鉴权机制,**逐个接口**判定其真实鉴权状态。\n"
            "核心问题不是「项目有没有鉴权」,而是「这个具体接口、这个 HTTP method、这个路径,是否真的被鉴权覆盖」。\n\n"
            "### 判定方法(必要时 read_file/search_code 读接口 handler 与鉴权配置取证)\n"
            "- 当前 method + path 是否命中已生效的全局机制;是否落在公开、匿名或跳过鉴权范围。\n"
            "- handler 是否存在已生效的 annotation、decorator、permission、dependency、guard 或自研声明。\n"
            "- 注意默认放行、局部装配、多模块覆盖缺口、执行顺序和异常分支是否改变最终结论。\n"
            "### auth_status 取值语义(两态,不得臆造)\n"
            "- auth:确有生效鉴权覆盖该接口。 unauth:无鉴权保护(含明确放行、白名单、公开/匿名、证据不足等一切非确证鉴权的情况)。\n"
            "### 反漏报纪律\n"
            "- 没有读到「鉴权真实覆盖该接口」的证据,一律标 unauth;拿不准时标 unauth,绝不乐观假设为已鉴权。\n"
            "- auth_evidence 的 file_path/line 必须来自真实读取,禁止编造。\n\n"
            "### auth_description 展示要求\n"
            "- auth_description 是前端接口列表展示用的一句话,必须简短、业务可读,建议 10~30 个中文字符。\n"
            "- 写清楚这个接口具体靠什么校验:如「校验登录态 Session」「校验 JWT Bearer Token」「校验管理员角色权限」「命中全局登录态规则」「未发现有效鉴权」。\n"
            "- 不要在 auth_description 里堆实现名或源码路径,不要写 filter/interceptor/AOP/文件:行号;这些证据放 auth_methods/auth_evidence。\n\n"
            f"## 全局鉴权清单(阶段2a 结论)\n{auth_inventory}\n\n"
            f"## 接口列表\n{eps_text}\n\n"
            "## 输出鉴权判定 JSON 数组(字段名固定)\n"
            '[{"path":"/api/x","method":"GET",'
            '"auth_status":"auth|unauth",'
            '"auth_description":"一句话说明具体鉴权校验",'
            '"auth_type":"JWT|Session|声明式鉴权|无","auth_methods":[{"type":"...","location":"文件:行号"}],'
            '"auth_evidence":{"rule":"命中的拦截/放行规则","annotation":"接口上的声明式鉴权标记",'
            '"file_path":"...","line":1}}]\n\n'
            "只输出 JSON 数组作为 Final Answer,不要额外解释。"
        )

    def _enrich_auth_methods_from_scan(self) -> None:
        """用 phase2a 全局机制补空 auth_methods。只取 is_effective=true 的机制(P3),
        避免把无效拦截器灌入所有 auth 接口造成标识与证据矛盾。"""
        scan = self.auth_scan or {}
        raw = scan.get("auth_methods_found")
        if not isinstance(raw, list) or not raw:
            return
        methods = [
            {"type": str(m.get("type") or "unknown"), "location": str(m.get("location") or "")}
            for m in raw
            if isinstance(m, dict) and m.get("is_effective")
        ]
        if not methods:
            return
        for ep in self.endpoints:
            if ep.auth_status == "auth" and not ep.auth_methods:  # 已有证据的不覆盖
                ep.auth_methods = list(methods)

    async def run_phase3_filter(self) -> SecurityProfileData | None:
        prompt = build_phase3_prompt(self._tech_hints())
        result = await super().run(prompt)
        if not result.success:
            log.warning("phase3 安全画像失败: %s", result.error)
            return None
        sp = parse_security_profile(result.final_answer)
        if sp is None:
            return None
        if self.auth_scan:
            if not sp.auth_framework:
                sp.auth_framework = str(self.auth_scan.get("auth_framework") or "")
            if not sp.auth_mechanism:
                sp.auth_mechanism = str(self.auth_scan.get("auth_mechanism") or "")
            sp.auth_methods = build_auth_inventory(self.auth_scan)
        self.security_profile = sp
        return sp

    def _tech_hints(self) -> dict:
        scan = self.auth_scan or {}
        stack = scan.get("tech_stack")
        if isinstance(stack, list) and stack:
            return {str(s): "" for s in stack}
        return {}

    async def _run_auth_trace(self) -> list:
        """GitNexus 向上追溯: 从 auth_primitives 找所有调用者。"""
        import asyncio
        from tools.gitnexus_audit.auth_trace import trace_auth_callers

        primitives = (self.auth_scan or {}).get("auth_primitives") or []
        if not primitives or not self.repo_path:
            return []

        lang = self._detect_lang()
        known_eps = [
            {"controller": ep.controller or "", "function_name": ep.function_name or "",
             "file_path": ep.file_path or ""}
            for ep in self.endpoints
        ]
        try:
            return await asyncio.to_thread(
                trace_auth_callers, self.repo_path, primitives,
                lang=lang, known_endpoints=known_eps,
            )
        except Exception as exc:
            log.warning("GitNexus 鉴权追溯失败(非阻断): %s", exc)
            return []

    def _detect_lang(self) -> str:
        """从 tech_hints 或 endpoints 文件后缀推断主语言。"""
        hints = self._tech_hints()
        for key in hints:
            kl = key.lower()
            if "java" in kl or "spring" in kl:
                return "java"
            if "php" in kl or "laravel" in kl or "thinkphp" in kl or "symfony" in kl:
                return "php"
            if "python" in kl or "django" in kl or "flask" in kl or "fastapi" in kl:
                return "python"
        # fallback: 统计 endpoints 文件后缀
        from collections import Counter
        exts: Counter = Counter()
        for ep in self.endpoints:
            fp = ep.file_path or ""
            if fp.endswith(".java"):
                exts["java"] += 1
            elif fp.endswith(".php"):
                exts["php"] += 1
            elif fp.endswith(".py"):
                exts["python"] += 1
        return exts.most_common(1)[0][0] if exts else "java"

    async def run(
        self, endpoints: list[EndpointData], restricted: bool = False
    ) -> SecurityProfileData | None:
        """架构审计:2a 全局鉴权 → 2b 逐接口鉴权 → 3 全局画像 + 入库(带 agent_runs 记账)。"""
        return await self._recorded(self._run_arch_audit(endpoints, restricted))

    async def _run_arch_audit(
        self, endpoints: list[EndpointData], restricted: bool = False
    ) -> SecurityProfileData | None:
        self.endpoints = list(endpoints)
        await self._emit_step(
            "feature_start", "架构审计: phase2a 全局鉴权扫描",
            {"step": "phase2a"},
        )
        await self.run_phase2a_auth_scan()
        await self._emit_step(
            "thinking_end", "phase2a 全局鉴权扫描完成",
            {"step": "phase2a", "auth_scan": self.auth_scan or {}},
        )
        # === 新增: GitNexus 鉴权追溯 ===
        self._auth_trace_hits: list = []
        if self.auth_scan and self.auth_scan.get("auth_primitives"):
            await self._emit_step(
                "feature_start", "架构审计: GitNexus 鉴权调用追溯",
                {"step": "auth_trace"},
            )
            self._auth_trace_hits = await self._run_auth_trace()
            await self._emit_step(
                "thinking_end",
                f"鉴权追溯完成: {len(self._auth_trace_hits)} 个 handler 命中",
                {"step": "auth_trace", "hit_count": len(self._auth_trace_hits)},
            )
        await self._emit_step(
            "feature_start", "架构审计: phase2b 接口级鉴权判定",
            {"step": "phase2b", "endpoint_count": len(self.endpoints)},
        )
        await self.run_phase2b_endpoint_auth()
        await self._emit_step(
            "thinking_end", "phase2b 接口鉴权判定完成",
            {"step": "phase2b", "endpoint_count": len(self.endpoints)},
        )
        await self._emit_step(
            "feature_start", "架构审计: phase3 全局过滤画像",
            {"step": "phase3"},
        )
        sp = await self.run_phase3_filter()
        await self._emit_step(
            "thinking_end", "phase3 安全画像完成",
            {"step": "phase3", "has_profile": sp is not None},
        )
        if sp is None:
            # phase3 失败:用 phase2a 的鉴权信息降级创建 security_profile
            sp = SecurityProfileData(
                auth_framework=str((self.auth_scan or {}).get("auth_framework", "")),
                auth_mechanism=str((self.auth_scan or {}).get("auth_mechanism", "")),
                summary="(phase3 过滤画像生成失败,仅含鉴权框架信息)",
            )
            if self.auth_scan:
                sp.auth_methods = build_auth_inventory(self.auth_scan)
            log.warning("phase3 安全画像失败,降级为仅鉴权框架 (task=%s)", self.task_id)
            try:
                from core.quality_issues import record_persistence_issue
                record_persistence_issue(
                    self.task_id, "phase3_filter",
                    f"endpoints={len(self.endpoints)}",
                    "phase3 LLM 输出截断或解析失败,security_profile 降级为仅鉴权框架",
                )
            except Exception:
                pass
        if restricted and sp is not None:
            note = "不可判定(受限模式:目标接口受限,安全画像为保守估计)"
            sp.summary = (sp.summary + " | " + note) if sp.summary else note
        self.security_profile = sp
        id_map = await persist_endpoints(self.task_id, self.endpoints)
        if id_map:
            self.endpoint_id_map.update(id_map)
        await persist_security_profile(self.task_id, self.security_profile)
        return sp
