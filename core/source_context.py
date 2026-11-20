"""EndpointSourceContext — 单接口有界源码上下文(方案 §8)。

替代旧 gitnexus_preextractor 返回的 dict，提供:
- SourceBlock: 带 UID/depth/kind/relevance 的源码块
- EndpointSourceContext: 有界源码容器 + planning_view / enrich_for_types
- PlanningView / ScanView: 按预算裁剪的视图
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


@dataclass
class SourceBlock:
    """单个源码块，带 GitNexus UID 去重和漏洞类型关联。"""

    symbol_uid: str = ""              # GitNexus UID，如 "Method:file:Class.method#2"
    name: str = ""
    kind: Literal["handler", "callee", "config", "dto", "mapper"] = "callee"
    depth: int = 0                    # 0=handler, 1=direct callee, 2+=deeper, -1=跨服务边界材料
    file_path: str = ""               # repo-relative POSIX path
    start_line: int | None = None
    end_line: int | None = None
    content: str = ""
    relevance: set[str] = field(default_factory=set)  # 关联的漏洞类型 id

    @property
    def char_count(self) -> int:
        return len(self.content)


@dataclass
class PlanningView:
    """轻量规划视图：handler + depth=1 签名 + sink 摘要。"""

    handler_content: str = ""
    handler_file: str = ""
    handler_start_line: int | None = None
    callee_signatures: list[str] = field(default_factory=list)
    inputs: list[dict] = field(default_factory=list)
    outputs: dict | list | None = None
    total_chars: int = 0

    def format(self) -> str:
        """格式化为 planning prompt 片段。"""
        parts: list[str] = []
        if self.handler_content:
            header = f"### Handler ({self.handler_file}"
            if self.handler_start_line:
                header += f":{self.handler_start_line}"
            header += ")"
            parts.append(header)
            parts.append(self.handler_content)
        if self.callee_signatures:
            parts.append("\n### Direct Callees (depth=1)")
            for sig in self.callee_signatures:
                parts.append(f"- {sig}")
        if self.inputs:
            parts.append(f"\n### Inputs: {self.inputs}")
        if self.outputs:
            parts.append(f"\n### Outputs: {self.outputs}")
        return "\n".join(parts)


@dataclass
class ScanView:
    """按漏洞类型选择后的扫描视图。"""

    handler_content: str = ""
    handler_file: str = ""
    handler_start_line: int | None = None
    selected_blocks: list[SourceBlock] = field(default_factory=list)
    inputs: list[dict] = field(default_factory=list)
    outputs: dict | list | None = None
    boundaries: list[str] = field(default_factory=list)
    truncated_reasons: list[str] = field(default_factory=list)
    total_chars: int = 0
    boundary_status: str = "not_applicable"

    def format(self) -> str:
        """格式化为 scan prompt 片段。"""
        parts: list[str] = []
        if self.handler_content:
            header = f"### Handler ({self.handler_file}"
            if self.handler_start_line:
                header += f":{self.handler_start_line}"
            header += ")"
            parts.append(header)
            parts.append(self.handler_content)
        if self.selected_blocks:
            parts.append("\n### Related Source Blocks")
            for blk in self.selected_blocks:
                loc = blk.file_path
                if blk.start_line:
                    loc += f":{blk.start_line}"
                parts.append(f"\n#### {blk.name} ({blk.kind}, depth={blk.depth}, {loc})")
                parts.append(blk.content)
        if self.boundaries:
            parts.append(f"\n### Boundaries: {', '.join(self.boundaries)}")
        if self.truncated_reasons:
            parts.append(f"\n### Truncated: {', '.join(self.truncated_reasons)}")
        if self.boundary_status and self.boundary_status != "not_applicable":
            note = (
                "下游已取证，必须基于 depth=-1 的下游源码/XML 判定归属过滤"
                if self.boundary_status == "linked_verified"
                else "下游未取证(boundary_status=unknown)，授权类结论只能定“待验证”且 severity ≤ medium"
            )
            parts.append(f"\n### Cross-service Boundary: {self.boundary_status} —— {note}")
        return "\n".join(parts)


@dataclass
class EndpointSourceContext:
    """单接口有界源码上下文。

    由 EndpointSourceProvider.prepare() 产出，生命周期限于单个 worker 处理周期。
    """

    status: Literal["ready", "partial", "failed"] = "failed"
    origin: Literal["gitnexus", "local"] = "local"
    handler: SourceBlock | None = None
    blocks: list[SourceBlock] = field(default_factory=list)
    inputs: list[dict] = field(default_factory=list)
    outputs: dict | list | None = None
    edges: list[dict] = field(default_factory=list)
    boundaries: list[str] = field(default_factory=list)       # dynamic_dispatch 等
    truncated_reasons: list[str] = field(default_factory=list)  # max_depth/max_blocks/max_chars
    total_chars: int = 0
    # 跨服务边界验证状态: not_applicable / linked_verified / unknown
    # (跨服务边界验证改造:授权类漏洞调用链终止于 Feign 时的下游取证状态)
    boundary_status: str = "not_applicable"

    def planning_view(self, max_chars: int = 16000) -> PlanningView:
        """轻量视图：handler + depth=1 签名 + sink 摘要，≤ max_chars。"""
        handler_content = self.handler.content if self.handler else ""
        handler_file = self.handler.file_path if self.handler else ""
        handler_line = self.handler.start_line if self.handler else None

        # depth=1 callee 签名（不含完整源码）
        callee_sigs: list[str] = []
        budget = max_chars - len(handler_content)
        for blk in self.blocks:
            if blk.depth == 1:
                sig = f"{blk.name} ({blk.kind}, {blk.file_path}"
                if blk.start_line:
                    sig += f":{blk.start_line}"
                sig += ")"
                if budget - len(sig) <= 0:
                    break
                callee_sigs.append(sig)
                budget -= len(sig)

        return PlanningView(
            handler_content=handler_content[:max_chars],
            handler_file=handler_file,
            handler_start_line=handler_line,
            callee_signatures=callee_sigs,
            inputs=self.inputs,
            outputs=self.outputs,
            total_chars=min(self.total_chars, max_chars),
        )

    def enrich_for_types(
        self,
        selected_types: list[str],
        max_chars: int = 90000,
    ) -> ScanView:
        """按漏洞类型选择相关块，≤ max_chars。

        优先级: P0 handler > P1 sink 相关 > P2 depth=1 > P3 DTO/Mapper > P4 丢弃
        """
        type_set = set(selected_types)
        handler_content = self.handler.content if self.handler else ""
        handler_file = self.handler.file_path if self.handler else ""
        handler_line = self.handler.start_line if self.handler else ""

        budget = max_chars - len(handler_content)
        selected: list[SourceBlock] = []
        truncated: list[str] = list(self.truncated_reasons)

        # 按优先级排序: relevance 匹配 > depth 低 > kind 重要
        def _priority(blk: SourceBlock) -> tuple:
            has_relevance = 0 if (blk.relevance & type_set) else 1
            kind_order = {"callee": 0, "mapper": 1, "config": 2, "dto": 3}.get(blk.kind, 4)
            return (has_relevance, blk.depth, kind_order)

        sorted_blocks = sorted(self.blocks, key=_priority)

        for blk in sorted_blocks:
            if budget <= 0:
                truncated.append("scan_max_chars")
                break
            if blk.char_count > budget:
                # 尝试截断单块
                if budget > 500:
                    truncated_blk = SourceBlock(
                        symbol_uid=blk.symbol_uid,
                        name=blk.name,
                        kind=blk.kind,
                        depth=blk.depth,
                        file_path=blk.file_path,
                        start_line=blk.start_line,
                        end_line=blk.end_line,
                        content=blk.content[:budget] + "\n// ... truncated ...",
                        relevance=blk.relevance,
                    )
                    selected.append(truncated_blk)
                    truncated.append(f"block_truncated:{blk.name}")
                break
            selected.append(blk)
            budget -= blk.char_count

        return ScanView(
            handler_content=handler_content,
            handler_file=handler_file,
            handler_start_line=handler_line,
            selected_blocks=selected,
            inputs=self.inputs,
            outputs=self.outputs,
            boundaries=self.boundaries,
            truncated_reasons=truncated,
            total_chars=len(handler_content) + sum(b.char_count for b in selected),
            boundary_status=self.boundary_status,
        )

    @property
    def metrics(self) -> dict:
        return {
            "block_count": len(self.blocks),
            "char_count": self.total_chars,
            "origin": self.origin,
            "status": self.status,
            "truncated_reasons": self.truncated_reasons,
            "boundary_status": self.boundary_status,
        }
