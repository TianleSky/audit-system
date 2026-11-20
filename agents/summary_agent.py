"""汇总 Agent — 全局漏洞总结 + 组合链攻击分析。

从 Orchestrator 中拆出(SRP):Orchestrator 只负责编排,汇总这类"读取全部 Finding →
产出结构化总结"的认知工作交给独立的 SummaryAgent。

设计要点(对齐架构评审):
- 统计类数据(按 severity/type/status 计数)由**代码确定性计算**,绝不交给 LLM
  数数,避免 LLM 幻觉导致报告数字与库内实际不符。
- LLM 只负责**叙述性总结**与**组合链攻击**推理,且链式攻击必须引用真实
  finding_id(代码侧校验,过滤幻觉引用)。
- 输出为结构化 SummaryOutput,可直接落库 / 供报告消费,同时保留旧的
  (vuln_summary, chain_attack_analysis) 文本以兼容既有 ReportAgent。
- LLM 失败不阻断:降级为纯统计生成的确定性总结。
"""

from __future__ import annotations

import json
import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from core.agent_base import BaseAgent, RunRecorder
from core.config import AgentConfig, RoleLimits, compute_role_limits, get_config
from core.context import ContextManager
from core.llm import LLMClient
from agents.severity_rubric import display_severity

log = logging.getLogger("audit.summary")


@dataclass
class ChainAttack:
    """一条组合链攻击场景。"""

    name: str = ""
    severity: str = "medium"
    finding_ids: list[int] = field(default_factory=list)
    description: str = ""


@dataclass
class SummaryStats:
    """确定性统计(代码计算,非 LLM)。"""

    total: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)
    by_type: dict[str, int] = field(default_factory=dict)
    by_status: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "by_severity": self.by_severity,
            "by_type": self.by_type,
            "by_status": self.by_status,
        }


@dataclass
class SummaryOutput:
    """汇总 Agent 结构化输出。"""

    stats: SummaryStats = field(default_factory=SummaryStats)
    vuln_summary: str = ""
    chain_attacks: list[ChainAttack] = field(default_factory=list)
    # 兼容旧字段:组合链攻击的文本描述
    chain_attack_analysis: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "stats": self.stats.to_dict(),
            "vuln_summary": self.vuln_summary,
            "chain_attacks": [
                {
                    "name": c.name,
                    "severity": c.severity,
                    "finding_ids": c.finding_ids,
                    "description": c.description,
                }
                for c in self.chain_attacks
            ],
            "chain_attack_analysis": self.chain_attack_analysis,
        }


def compute_stats(findings: list[tuple[int, Any]]) -> SummaryStats:
    """确定性统计所有 finding(不经过 LLM)。

    findings: (endpoint_id, Finding) 列表,Finding 需有 severity/vuln_type/status。
    统计优先使用 final_severity(终审后),否则用 severity。
    """
    sev = Counter()
    typ = Counter()
    sta = Counter()
    for _endpoint_id, f in findings:
        sev[display_severity(f)] += 1
        typ[getattr(f, "vuln_type", "") or "unknown"] += 1
        sta[getattr(f, "status", "") or "unknown"] += 1
    return SummaryStats(
        total=len(findings),
        by_severity=dict(sev),
        by_type=dict(typ),
        by_status=dict(sta),
    )


def _catalog_for_prompt(findings: list[tuple[int, Any]], endpoints: list[dict]) -> list[dict]:
    """构建带稳定 finding_id 的清单,供 LLM 引用(用列表下标做 finding_id)。"""
    ep_map = {ep.get("id"): ep for ep in endpoints}
    catalog = []
    for idx, (endpoint_id, f) in enumerate(findings):
        ep = ep_map.get(endpoint_id, {})
        catalog.append({
            "finding_id": idx,
            "endpoint_id": endpoint_id,
            "method": ep.get("http_method", "") or ep.get("method", ""),
            "path": ep.get("path", ""),
            "vuln_type": getattr(f, "vuln_type", ""),
            "vuln_name": getattr(f, "vuln_name", "") or getattr(f, "vuln_type", ""),
            "severity": display_severity(f),
            "status": getattr(f, "status", ""),
            "description": (getattr(f, "description", "") or "")[:300],
            "poc": (getattr(f, "poc", "") or "")[:300],
        })
    return catalog


def build_summary_prompt(stats: SummaryStats, catalog: list[dict], security_profile: dict | None) -> str:
    """构建汇总 prompt。统计已由代码算好,LLM 不再数数,只做叙述 + 链式攻击。"""
    sp_text = json.dumps(security_profile, ensure_ascii=False, indent=2) if security_profile else "N/A"
    stats_text = json.dumps(stats.to_dict(), ensure_ascii=False, indent=2)
    catalog_text = json.dumps(catalog, ensure_ascii=False, indent=2)
    return (
        "# 角色\n"
        "你是安全审计汇总专家,在所有单接口漏洞审计完成后产出**全局风险总结**与**组合链攻击**分析。\n"
        "你的产出面向修复决策者,必须客观、可核验:统计已由代码算好,你不数数、不编造漏洞。\n\n"
        "# 目标\n"
        "1. 用一段自然语言总结整体风险态势:引用下方已算好的统计,点出最值得优先修复的风险面(如无鉴权面、注入面)。\n"
        "2. 识别组合链攻击:多个单独看等级不高、但**串联后风险显著放大**的场景。\n"
        "   典型链:未鉴权接口 → IDOR 越权 → 敏感数据批量读取;文件上传 → 路径遍历 → RCE;SSRF → 内网探测 → 凭证泄露。\n\n"
        "# 硬约束(违反即错误)\n"
        "- 统计数字以「## 确定性统计」为准,vuln_summary 中的任何计数不得与之矛盾。\n"
        "- 组合链的 finding_ids 只能引用「## 漏洞清单」中真实存在的 finding_id,禁止编造;每条链至少串联 2 个真实 finding。\n"
        "- 组合链必须有真实的**因果/数据流关系**(前一环的产出使后一环可利用),不能因为「都在同一系统」就硬凑。\n"
        "- 无法构成有意义的组合链时,chain_attacks 返回空数组,不强行编造。\n"
        "- 组合链 severity 反映**串联后**的整体危害,通常不低于其中最高单点。\n"
        "- 只输出一个 JSON 对象,不要 markdown 代码块标记,不要额外解释。\n\n"
        "## 安全画像\n" + sp_text + "\n\n"
        "## 确定性统计(权威,勿改写)\n" + stats_text + "\n\n"
        "## 漏洞清单(finding_id 为引用锚点)\n" + catalog_text + "\n\n"
        "# 输出 Schema(作为 Final Answer,字段名固定)\n"
        "{\n"
        '  "vuln_summary": "整体风险叙述,可引用统计数字,点明优先修复面",\n'
        '  "chain_attacks": [\n'
        '    {"name":"未鉴权越权读取链","severity":"critical","finding_ids":[0,3],'
        '"description":"接口A(finding 0)未鉴权可直接调用,其返回的对象ID可作为接口B(finding 3)的IDOR入参,串联可越权批量读取任意用户数据"}\n'
        "  ]\n"
        "}\n"
    )


def parse_summary_output(text: str, valid_ids: set[int]) -> tuple[str, list[ChainAttack]]:
    """解析 LLM 输出,过滤幻觉的 finding_id 引用。"""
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

    vuln_summary = str(data.get("vuln_summary", "") or "")
    chains: list[ChainAttack] = []
    raw_chains = data.get("chain_attacks", [])
    if isinstance(raw_chains, list):
        for c in raw_chains:
            if not isinstance(c, dict):
                continue
            raw_ids = c.get("finding_ids", []) or []
            ids: list[int] = []
            for x in raw_ids:
                try:
                    xi = int(x)
                except (TypeError, ValueError):
                    continue
                if xi in valid_ids:
                    ids.append(xi)
            # 组合链至少需要 2 个真实 finding 才有意义
            if len(ids) < 2:
                continue
            chains.append(ChainAttack(
                name=str(c.get("name", "") or ""),
                severity=str(c.get("severity", "medium") or "medium"),
                finding_ids=ids,
                description=str(c.get("description", "") or ""),
            ))
    return vuln_summary, chains


def _fallback_summary(stats: SummaryStats) -> str:
    """LLM 不可用时的确定性兜底总结。"""
    if stats.total == 0:
        return "本次审计未发现漏洞。"
    sev = ", ".join(f"{k}:{v}" for k, v in sorted(stats.by_severity.items()))
    return f"共发现 {stats.total} 个漏洞。按严重程度分布:{sev}。"


def _chains_to_text(chains: list[ChainAttack]) -> str:
    if not chains:
        return ""
    lines = []
    for c in chains:
        ids = ",".join(str(i) for i in c.finding_ids)
        lines.append(f"[{c.severity}] {c.name}(finding {ids}):{c.description}")
    return "\n".join(lines)


class SummaryAgent(BaseAgent):
    """全局汇总 Agent。一次 LLM 调用完成叙述 + 组合链推理(非 Loop)。"""

    def __init__(
        self,
        llm: LLMClient,
        task_id: str = "",
        config: AgentConfig | None = None,
        limits: RoleLimits | None = None,
        cancel_callback=None,
        run_recorder: RunRecorder | None = None,
    ) -> None:
        ctx = ContextManager()
        ctx.add_system(
            "你是安全审计汇总专家,产出全局风险总结与组合链攻击分析。"
            "统计以给定的确定性统计为准(不自行数数),组合链 finding_ids 只引用真实存在的 id 且需有因果/数据流关系,"
            "无有效组合链则返回空数组,只输出固定字段的 JSON。"
        )
        super().__init__(
            role="summary",
            llm=llm,
            context=ctx,
            config=config,
            limits=limits or compute_role_limits("summary", config or get_config()),
            cancel_callback=cancel_callback,
            task_id=task_id,
            run_recorder=run_recorder,
        )
        self.task_id = task_id

    async def run(
        self,
        endpoints: list[dict],
        findings: list[tuple[int, Any]],
        security_profile: dict | None,
    ) -> SummaryOutput:
        """汇总入口(带 agent_runs 记账)。"""
        return await self._recorded(
            self._run_summary(endpoints, findings, security_profile)
        )

    async def _run_summary(
        self,
        endpoints: list[dict],
        findings: list[tuple[int, Any]],
        security_profile: dict | None,
    ) -> SummaryOutput:
        stats = compute_stats(findings)
        catalog = _catalog_for_prompt(findings, endpoints)
        valid_ids = {c["finding_id"] for c in catalog}

        out = SummaryOutput(stats=stats)

        if stats.total == 0:
            out.vuln_summary = _fallback_summary(stats)
            return out

        prompt = build_summary_prompt(stats, catalog, security_profile)
        try:
            text = await self.complete_once(prompt, temperature=0.2)
            vuln_summary, chains = parse_summary_output(text, valid_ids)
            out.vuln_summary = vuln_summary or _fallback_summary(stats)
            out.chain_attacks = chains
            out.chain_attack_analysis = _chains_to_text(chains)
        except Exception as exc:
            log.warning("Summary LLM 阶段失败(降级为确定性总结): %s", exc)
            out.vuln_summary = _fallback_summary(stats)
            out.chain_attacks = []
            out.chain_attack_analysis = ""
        return out
