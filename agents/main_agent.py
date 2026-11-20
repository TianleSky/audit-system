"""认知主 Agent — 项目概览 + 接口粗粒度分类。

从 Orchestrator 中拆出(SRP):在资产测绘完成后、架构审计前,对全项目接口做
一次 LLM 综合,产出项目类型/模块/技术栈/业务域总结,并将接口按功能粗分类。

设计要点(对齐 SummaryAgent 范式):
- 一次 LLM chat,非 ReAct 循环,不依赖 tools。
- endpoint_ids 由代码侧校验,过滤 LLM 幻觉引用。
- LLM 失败不阻断:降级为最简 summary 的空分类结果。
- 落库全部 best-effort,失败只 log.warning。
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from core.agent_base import BaseAgent
from core.config import AgentConfig, RoleLimits, compute_role_limits, get_config
from core.context import ContextManager
from core.llm import LLMClient

log = logging.getLogger("audit.main")


@dataclass
class ProjectOverviewResult:
    project_type_desc: str = ""
    main_modules: list[str] = field(default_factory=list)
    tech_frameworks: list[str] = field(default_factory=list)
    business_domain: str = ""
    summary: str = ""
    function_summaries: list[dict] = field(default_factory=list)
    endpoint_tags: dict[int, dict] = field(default_factory=dict)


def _endpoint_catalog(endpoints: list[dict]) -> list[dict]:
    catalog = []
    for ep in endpoints:
        catalog.append({
            "id": ep.get("id"),
            "method": (ep.get("http_method") or ep.get("method") or "")[:10],
            "path": (ep.get("path") or "")[:200],
            "controller": (ep.get("controller") or "")[:100],
            "function_name": (ep.get("function_name") or "")[:100],
        })
    return catalog


def build_overview_prompt(
    repo_name: str,
    file_tree_summary: str,
    endpoints: list[dict],
    security_profile: dict | None,
    gitnexus_available: bool,
) -> str:
    """构建项目概览 prompt。接口清单只给 method/path/controller/function_name。"""
    catalog = _endpoint_catalog(endpoints)
    catalog_text = json.dumps(catalog, ensure_ascii=False, indent=2)
    tech_stack = []
    if security_profile:
        tech_stack = security_profile.get("tech_stack") or []
    sp_text = json.dumps({"tech_stack": tech_stack}, ensure_ascii=False, indent=2)
    tree_text = (file_tree_summary or "")[:3000] or "N/A"
    index_hint = "可用(GitNexus 索引成功)" if gitnexus_available else "不可用"
    return (
        "# 角色\n"
        "你是白盒代码审计流水线中的「认知主 Agent」。在资产测绘完成之后、漏洞审计开始之前,"
        "你基于已发现的接口清单产出**项目概览**与**粗粒度功能分类**。你的输出会作为后续架构审计、"
        "漏洞审计判定业务影响和风险打分的全局背景,因此必须客观、可核验、不夸大。\n\n"
        "# 目标\n"
        "1. 判断项目类型、主要模块、技术框架、业务领域,并写一段简洁的整体 summary。\n"
        "2. 把接口按**粗粒度业务功能**归类(如:用户管理、订单管理、文件管理、后台管理、支付、认证鉴权等),"
        "每类给出 function_tag(中文功能名)、module_tag(英文/包名短标识)、归属的 endpoint_ids 与一句话 description。\n\n"
        "# 判定方法(依据下方给定材料,不要臆测)\n"
        "- 技术框架:优先看目录结构、包名、安全画像技术栈(如出现 Spring Boot / MyBatis / Shiro / Struts)。\n"
        "- 业务域:综合 controller 命名、路由路径语义(如 /order、/user、/admin)与模块名归纳。\n"
        "- 功能分类:以路由路径前缀和 controller 归属为主要信号,把语义相近的接口聚成一类。\n\n"
        "# 硬约束(违反即视为错误输出)\n"
        "- function_summaries 中的 endpoint_ids **只能**引用下方「## 接口清单」里真实存在的 id,禁止编造、禁止越界。\n"
        "- 分类必须**粗粒度**:控制在约 3~8 个大类,禁止为每个接口单独建类;相近接口(如增删改查同一资源)归入同一 function_tag。\n"
        "- 只做功能级归类,**不要**对单个接口输出详细业务解释或漏洞判断(那是后续 Agent 的职责)。\n"
        "- 材料不足以判断的接口宁可省略,也不要强行归类或猜测;不确定的技术栈不要写入。\n"
        "- 严格只输出一个 JSON 对象,不要 markdown 代码块标记,不要任何额外解释文字。\n\n"
        f"## 仓库\n名称: {repo_name or 'unknown'}\n"
        f"## 目录结构摘要\n{tree_text}\n\n"
        f"## GitNexus 索引\n{index_hint}\n\n"
        "## 安全画像(技术栈)\n" + sp_text + "\n\n"
        "## 接口清单(endpoint id 为引用锚点)\n" + catalog_text + "\n\n"
        "# 输出 Schema(作为 Final Answer,字段名固定不可改)\n"
        "{\n"
        '  "project_type_desc": "如:Spring Boot 单体后台管理系统",\n'
        '  "main_modules": ["用户模块","订单模块"],\n'
        '  "tech_frameworks": ["Spring Boot","MyBatis"],\n'
        '  "business_domain": "电商 B2C",\n'
        '  "summary": "项目整体概述:技术栈、主要业务、接口规模、值得后续重点关注的模块",\n'
        '  "function_summaries": [\n'
        '    {"function_tag":"用户管理","module_tag":"user","endpoint_ids":[1,2],'
        '"description":"用户注册登录与资料管理相关接口"}\n'
        "  ]\n"
        "}\n"
    )


def parse_overview_result(text: str, valid_endpoint_ids: set[int]) -> ProjectOverviewResult:
    """解析 LLM 输出,过滤幻觉 endpoint_id,构建 endpoint_tags。"""
    data: dict = {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if m:
            try:
                data = json.loads(m.group(0))
            except json.JSONDecodeError:
                data = {}
    if not isinstance(data, dict):
        data = {}

    result = ProjectOverviewResult(
        project_type_desc=str(data.get("project_type_desc", "") or ""),
        main_modules=_as_str_list(data.get("main_modules")),
        tech_frameworks=_as_str_list(data.get("tech_frameworks")),
        business_domain=str(data.get("business_domain", "") or ""),
        summary=str(data.get("summary", "") or ""),
    )

    raw_summaries = data.get("function_summaries", [])
    if not isinstance(raw_summaries, list):
        raw_summaries = []

    endpoint_tags: dict[int, dict] = {}
    cleaned_summaries: list[dict] = []

    for item in raw_summaries:
        if not isinstance(item, dict):
            continue
        function_tag = str(item.get("function_tag", "") or "").strip()
        if not function_tag:
            continue
        module_tag = str(item.get("module_tag", "") or "")
        description = str(item.get("description", "") or "")
        raw_ids = item.get("endpoint_ids", []) or []
        valid_ids: list[int] = []
        for x in raw_ids:
            try:
                xi = int(x)
            except (TypeError, ValueError):
                continue
            if xi in valid_endpoint_ids:
                valid_ids.append(xi)
                endpoint_tags[xi] = {
                    "function_tag": function_tag,
                    "module_tag": module_tag,
                    "asset_note": "",
                }
        if not valid_ids:
            continue
        cleaned_summaries.append({
            "function_tag": function_tag,
            "module_tag": module_tag,
            "endpoint_ids": valid_ids,
            "description": description,
        })

    result.function_summaries = cleaned_summaries
    result.endpoint_tags = endpoint_tags
    return result


def _as_str_list(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [str(x) for x in raw if x is not None and str(x).strip()]


def _fallback_summary(endpoint_count: int) -> str:
    if endpoint_count == 0:
        return "未发现可分类接口。"
    return f"共 {endpoint_count} 个接口,项目概览 LLM 阶段降级为默认摘要。"


def _default_limits(config: AgentConfig | None = None) -> RoleLimits:
    return compute_role_limits("main", config or get_config())


class MainAgent(BaseAgent):
    """认知主 Agent。run_project_overview 为一次 LLM 综合(非 ReAct 循环)。"""

    def __init__(
        self,
        llm: LLMClient,
        task_id: str,
        config: AgentConfig | None = None,
        limits: RoleLimits | None = None,
        cancel_callback=None,
        tool_executor=None,
        tools: dict | None = None,
    ) -> None:
        ctx = ContextManager()
        ctx.add_system(
            "你是白盒代码审计流水线的认知主 Agent(MainAgent)。\n"
            "职责:在资产测绘之后产出项目概览 + 接口粗粒度功能分类,为后续 Agent 提供全局业务背景。\n"
            "工作纪律:\n"
            "1. 只依据给定的目录结构、接口清单、安全画像归纳,不臆测、不夸大、不编造。\n"
            "2. 功能分类保持粗粒度(3~8 大类),endpoint_ids 只能引用给定清单中真实存在的 id。\n"
            "3. 你不负责漏洞判定与结论冲突仲裁;不确定就省略。\n"
            "4. 输出必须是单个 JSON 对象,字段名固定,不带任何额外解释。"
        )
        super().__init__(
            role="main",
            llm=llm,
            context=ctx,
            tools=tools,
            tool_executor=tool_executor,
            config=config,
            limits=limits or _default_limits(config),
            cancel_callback=cancel_callback,
        )
        self.task_id = task_id

    async def run_project_overview(
        self,
        *,
        intent,
        repo_info,
        endpoints: list[dict],
        security_profile: dict | None,
        file_tree_summary: str = "",
        gitnexus_available: bool = False,
    ) -> ProjectOverviewResult:
        if not endpoints:
            return ProjectOverviewResult()

        repo_name = ""
        if repo_info is not None:
            repo_name = getattr(repo_info, "repo_name", "") or getattr(repo_info, "name", "") or ""
        if not repo_name and intent is not None:
            repo_name = getattr(intent, "repo_path", "") or ""

        valid_ids = {int(ep["id"]) for ep in endpoints if ep.get("id") is not None}
        prompt = build_overview_prompt(
            repo_name, file_tree_summary, endpoints, security_profile, gitnexus_available,
        )
        try:
            text = await self.complete_once(prompt, temperature=0.2)
            result = parse_overview_result(text, valid_ids)
            if not result.summary:
                result.summary = _fallback_summary(len(endpoints))
            return result
        except Exception as exc:
            log.warning("项目概览 LLM 阶段失败(降级): %s", exc)
            return ProjectOverviewResult(summary=_fallback_summary(len(endpoints)))


async def persist_project_overview(task_id: str, result: ProjectOverviewResult) -> None:
    """project_overview + interface_summary + endpoints 标签入库(best-effort)。"""
    try:
        from db.session import session_scope
        from sqlalchemy import text

        overview_sql = text("""
            INSERT INTO project_overview (
                task_id, project_type_desc, main_modules, tech_frameworks,
                business_domain, summary
            ) VALUES (
                :task_id, :project_type_desc, :main_modules, :tech_frameworks,
                :business_domain, :summary
            )
            ON CONFLICT (task_id) DO UPDATE SET
                project_type_desc = EXCLUDED.project_type_desc,
                main_modules = EXCLUDED.main_modules,
                tech_frameworks = EXCLUDED.tech_frameworks,
                business_domain = EXCLUDED.business_domain,
                summary = EXCLUDED.summary
        """)
        iface_sql = text("""
            INSERT INTO interface_summary (
                task_id, function_tag, module_tag, endpoint_ids, description
            ) VALUES (
                :task_id, :function_tag, :module_tag, :endpoint_ids, :description
            )
            ON CONFLICT (task_id, function_tag) DO UPDATE SET
                module_tag = EXCLUDED.module_tag,
                endpoint_ids = EXCLUDED.endpoint_ids,
                description = EXCLUDED.description
        """)
        tag_sql = text("""
            UPDATE endpoints
            SET function_tag = :function_tag, module_tag = :module_tag, asset_note = :asset_note
            WHERE id = :eid AND task_id = :task_id
        """)

        async with session_scope() as session:
            await session.execute(overview_sql, {
                "task_id": task_id,
                "project_type_desc": result.project_type_desc,
                "main_modules": json.dumps(result.main_modules, ensure_ascii=False),
                "tech_frameworks": json.dumps(result.tech_frameworks, ensure_ascii=False),
                "business_domain": result.business_domain,
                "summary": result.summary,
            })
            for fs in result.function_summaries:
                await session.execute(iface_sql, {
                    "task_id": task_id,
                    "function_tag": fs["function_tag"],
                    "module_tag": fs.get("module_tag", ""),
                    "endpoint_ids": json.dumps(fs.get("endpoint_ids", []), ensure_ascii=False),
                    "description": fs.get("description", ""),
                })
            for eid, tags in result.endpoint_tags.items():
                await session.execute(tag_sql, {
                    "task_id": task_id,
                    "eid": eid,
                    "function_tag": tags.get("function_tag", ""),
                    "module_tag": tags.get("module_tag", ""),
                    "asset_note": tags.get("asset_note", ""),
                })
        log.info(
            "project_overview 入库: %d 分类, %d 标签 (task=%s)",
            len(result.function_summaries), len(result.endpoint_tags), task_id,
        )
    except Exception as exc:  # noqa: BLE001 — 非阻塞
        log.warning("project_overview 入库失败(非阻塞): %s", exc)
