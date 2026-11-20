"""流水线阶段名规范化 — 对齐方案文档 LangGraph 图节点。

方案拓扑:
  prepare → gitnexus_index → [条件分支] → asset_mapping → arch_audit
  → reflection_auth → audit → reflection_vuln → dispute_resolve → report

兼容旧 phase 名:
  - recon → asset_mapping + arch_audit
  - summary → 已并入 report 节点(可选内部调用 SummaryAgent)
"""

from __future__ import annotations

# 方案默认全流程(含索引节点;asset_mapping 由条件边决定是否执行)
CANONICAL_PHASES: list[str] = [
    "gitnexus_index",
    "asset_mapping",
    "project_overview",
    "arch_audit",
    "reflection_auth",
    "audit",
    "reflection_vuln",
    "dispute_resolve",
    "report",
]

# 图节点 → tasks.current_phase 粗粒度映射(Web/SSE)
NODE_TO_TASK_PHASE: dict[str, str] = {
    "intent": "preparing",
    "prepare": "preparing",
    "gitnexus_index": "preparing",
    "asset_mapping": "recon",
    "project_overview": "recon",
    "arch_audit": "recon",
    "reflection_auth": "recon",
    "audit": "audit",
    "reflection_vuln": "audit",
    "dispute_resolve": "audit",
    "reproof_audit": "audit",
    "reproof_auth": "audit",
    "report": "report",
}


def normalize_phases(phases: list[str] | None) -> list[str]:
    """展开 legacy 别名,去重,保持顺序。"""
    raw = list(phases) if phases else list(CANONICAL_PHASES)
    out: list[str] = []
    for p in raw:
        if p == "recon":
            for alias in ("gitnexus_index", "asset_mapping", "project_overview", "arch_audit"):
                if alias not in out:
                    out.append(alias)
        elif p == "summary":
            continue
        elif p not in out:
            out.append(p)
    return out if out else list(CANONICAL_PHASES)


def has_phase(phases: list[str] | None, phase: str) -> bool:
    return phase in normalize_phases(phases)
