"""意图解析 — 从用户输入提取结构化审计意图。

对应文档 §9「意图解析输出规范」+ §3.1 双审计模式。
输出结构化意图:仓库地址、审计模式、接口范围、三个接口属性、预算。
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import asdict, dataclass, field
from typing import Any

log = logging.getLogger("audit.intent")


@dataclass
class AuditIntent:
    """结构化审计意图(文档 §9 输出规范)。"""

    repo_source: str = "local"  # local | git
    repo_path: str = ""
    repo_branch: str = ""
    audit_mode: str = "full_project"  # full_project | interface
    target_interfaces: list[str] = field(default_factory=list)
    project_type: str = "toc"  # tob | toc
    is_public: bool = True
    gateway_auth: str = "unknown"  # 网关鉴权：authenticated / unauthenticated / unknown（默认 unknown）
    vuln_types: list[str] = field(default_factory=list)
    need_report: bool = True
    report_template: str = "default"
    max_iterations: int = 2000
    timeout_seconds: int = 1800
    hard_deadline_seconds: int = 7200
    max_endpoints: int = 1000
    max_llm_calls: int = 100_000
    max_tool_calls: int = 100_000
    max_tool_calls_per_endpoint: int = 500
    max_cost_cents: int = 100_000
    special_notes: str = ""
    # 方案默认全流程(§一 LangGraph 图节点)
    # legacy: recon → asset_mapping+arch_audit; summary → 并入 report
    phases: list[str] = field(default_factory=lambda: [
        "gitnexus_index", "asset_mapping", "arch_audit",
        "reflection_auth", "audit", "reflection_vuln", "report",
    ])

    @property
    def has_auth(self) -> bool:
        """Legacy task field; interface auth is determined only by arch audit."""
        return False

    def to_dict(self) -> dict:
        d = asdict(self)
        d["has_auth"] = self.has_auth
        return d

    def to_task_params(self) -> dict[str, Any]:
        """转换为 tasks 表入库参数。"""
        return {
            "repo_path": self.repo_path,
            "repo_type": self.repo_source,
            "audit_mode": self.audit_mode,
            "project_type": self.project_type,
            "is_public": self.is_public,
            "has_auth": False,
            "gateway_auth": self.gateway_auth,
            "target_interfaces": self.target_interfaces,
            "vuln_types": self.vuln_types,
            "max_iterations": self.max_iterations,
            "timeout_seconds": self.timeout_seconds,
            "hard_deadline_seconds": self.hard_deadline_seconds,
            "max_endpoints": self.max_endpoints,
            "max_llm_calls": self.max_llm_calls,
            "max_tool_calls": self.max_tool_calls,
            "max_tool_calls_per_endpoint": self.max_tool_calls_per_endpoint,
            "max_cost_cents": self.max_cost_cents,
        }


# ── 规则预解析(快速提取,LLM 补充)──

_RE_GIT_URL = re.compile(r"(https?://\S+\.git|git@\S+:\S+|ssh://git@\S+)", re.I)
_RE_LOCAL_PATH = re.compile(r"(/[\w\-./:]+|[A-Za-z]:[\\/][\w\-./\\:]+)")
_RE_INTERFACE = re.compile(r"(/[a-zA-Z][\w\-/*{}]*)")
_RE_TOB = re.compile(r"to[bB]|ToB|企业|后台|管理")
_RE_TOC = re.compile(r"to[cC]|ToC|面向用户|前端|用户端")
_RE_PUBLIC = re.compile(r"公网|外网|互联网|public|exposed", re.I)
_RE_PRIVATE = re.compile(r"内网|private|局域网", re.I)
_RE_AUTH = re.compile(r"鉴权|认证|登录|auth|authenticated", re.I)
_RE_NO_AUTH = re.compile(r"不鉴权|无鉴权|未鉴权|no.?auth|anonymous", re.I)
_RE_VULN_TYPES = re.compile(
    r"(?:vuln(?:erability)?_?types?|scan_?types?|\u6f0f\u6d1e\u7c7b\u578b|\u68c0\u6d4b\u7c7b\u578b)"
    r"\s*[:：=]\s*([^\r\n]+)",
    re.I,
)


def normalize_vuln_types(value: Any) -> list[str]:
    """Normalize user-provided vulnerability type ids.

    Empty input means "use the default catalog". Multiple values may be
    separated with either ASCII or Chinese semicolons.
    """
    if value is None:
        return []
    if isinstance(value, str):
        raw_items = re.split(r"[;\uff1b,\n\r]+", value)
    elif isinstance(value, (list, tuple, set)):
        raw_items = []
        for item in value:
            if isinstance(item, str):
                raw_items.extend(re.split(r"[;\uff1b,\n\r]+", item))
            else:
                raw_items.append(str(item))
    else:
        raw_items = [str(value)]

    out: list[str] = []
    for item in raw_items:
        token = str(item).strip()
        if token and token not in out:
            out.append(token)
    return out


def pre_parse(user_input: str) -> AuditIntent:
    """规则预解析:从用户输入快速提取仓库/接口/属性。

    LLM 后续可补充修正,但规则解析提供可靠的基础(不依赖 LLM 理解)。
    """
    intent = AuditIntent()

    # Git URL
    m = _RE_GIT_URL.search(user_input)
    if m:
        intent.repo_path = m.group(1)
        intent.repo_source = "git"
    else:
        # 本地路径
        m = _RE_LOCAL_PATH.search(user_input)
        if m:
            intent.repo_path = m.group(1)
            intent.repo_source = "local"

    # 接口审计模式
    interfaces = _RE_INTERFACE.findall(user_input)
    if interfaces and ("/api/" in user_input.lower() or "接口" in user_input or "interface" in user_input.lower()):
        intent.audit_mode = "interface"
        intent.target_interfaces = interfaces

    # 项目类型
    if _RE_TOC.search(user_input):
        intent.project_type = "toc"
    elif _RE_TOB.search(user_input):
        intent.project_type = "tob"

    # 公网
    if _RE_PRIVATE.search(user_input):
        intent.is_public = False
    elif _RE_PUBLIC.search(user_input):
        intent.is_public = True

    # 鉴权
    if _RE_NO_AUTH.search(user_input):
        intent.gateway_auth = "unauthenticated"
    elif _RE_AUTH.search(user_input):
        intent.gateway_auth = "authenticated"

    m = _RE_VULN_TYPES.search(user_input)
    if m:
        intent.vuln_types = normalize_vuln_types(m.group(1))

    return intent


def build_intent_prompt(user_input: str, pre_parsed: AuditIntent) -> str:
    """构建意图解析 LLM prompt。"""
    return (
        "你是审计意图解析器。从用户输入提取结构化审计意图。\n\n"
        f"## 用户输入\n{user_input}\n\n"
        f"## 规则预解析结果(参考,可修正)\n{json.dumps(pre_parsed.to_dict(), ensure_ascii=False, indent=2)}\n\n"
        "## 输出规范\n"
        "输出 JSON,字段:\n"
        '{"repo_source":"local|git","repo_path":"...","repo_branch":"...",'
        '"audit_mode":"full_project|interface","target_interfaces":["/api/..."],'
        '"project_type":"tob|toc","is_public":true|false,'
        '"vuln_types":["sqli","idor"],'
        '"need_report":true,"report_template":"default",'
        '"special_notes":"用户特殊关注点"}\n\n'
        "规则:\n"
        "- 仓库地址是 Git URL → repo_source=git\n"
        "- 仓库地址是本地路径 → repo_source=local\n"
        "- 用户指定了接口路径 → audit_mode=interface\n"
        "- 未指定接口 → audit_mode=full_project\n"
        "- 用户指定漏洞/检测类型时,vuln_types 按 ; 或 ； 拆分;未指定时保持空数组\n"
        "- ToB 重鉴权/越权,ToC 重 XSS/信息泄露\n\n"
        "输出 JSON 作为 Final Answer。"
    )


def parse_intent_from_llm(llm_output: str, fallback: AuditIntent) -> AuditIntent:
    """解析 LLM 意图输出,失败时用规则预解析兜底。"""
    try:
        data = json.loads(llm_output)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", llm_output, re.DOTALL)
        if m:
            try:
                data = json.loads(m.group(0))
            except json.JSONDecodeError:
                return fallback
        else:
            return fallback
    if not isinstance(data, dict):
        return fallback

    # 合并:LLM 结果优先,缺失字段用 fallback
    result = AuditIntent(
        repo_source=data.get("repo_source", fallback.repo_source),
        repo_path=data.get("repo_path", fallback.repo_path),
        repo_branch=data.get("repo_branch", fallback.repo_branch),
        audit_mode=data.get("audit_mode", fallback.audit_mode),
        target_interfaces=data.get("target_interfaces", fallback.target_interfaces),
        project_type=data.get("project_type", fallback.project_type),
        is_public=data.get("is_public", fallback.is_public),
        # has_auth is legacy-only; LLM may output gateway_auth as business metadata.
        gateway_auth=data.get("gateway_auth", fallback.gateway_auth),
        vuln_types=normalize_vuln_types(data.get("vuln_types", fallback.vuln_types)),
        need_report=data.get("need_report", fallback.need_report),
        report_template=data.get("report_template", fallback.report_template),
        special_notes=data.get("special_notes", fallback.special_notes),
    )

    # 校验枚举值
    if result.repo_source not in ("local", "git"):
        result.repo_source = fallback.repo_source
    if result.audit_mode not in ("full_project", "interface"):
        result.audit_mode = "full_project"
    if result.project_type not in ("tob", "toc"):
        result.project_type = "toc"
    if result.gateway_auth not in ("authenticated", "unauthenticated", "unknown"):
        result.gateway_auth = "unknown"

    # 保留 fallback 的预算参数(LLM 不决定预算)
    result.max_iterations = fallback.max_iterations
    result.timeout_seconds = fallback.timeout_seconds
    result.hard_deadline_seconds = fallback.hard_deadline_seconds
    return result


async def resolve_intent(user_input: str, llm=None) -> AuditIntent:
    """完整意图解析:规则预解析 + LLM 修正。

    llm 为 None 时只用规则预解析(测试用)。
    """
    pre = pre_parse(user_input)
    if llm is None:
        return pre
    prompt = build_intent_prompt(user_input, pre)
    from core.llm import Message
    resp = await llm.chat(messages=[Message(role="user", content=prompt)], temperature=0.1)
    return parse_intent_from_llm(resp.message.content, pre)
