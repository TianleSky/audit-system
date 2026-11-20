"""上下文管理 + 压缩。

对应文档 §11.3。Agent 多轮 ReAct 后 history 爆炸式增长,必须压缩。

机制:
- ContextManager 维护 system_messages + history
- 超过阈值(90% × token_budget)触发 compress()
- 压缩用独立 LLM 调用,把旧历史转成 Markdown 摘要
- 摘要作为 system 消息注入下一轮

关键工程细节:
- tool_calls/tool 配对保护:截断点不能切在 assistant(tool_calls) 和 tool(result) 中间
- 安全截断:从后往前找,确保截断点在 user 消息处
- 保留最近 N 条完整对话
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from core.llm import LLMClient, Message

log = logging.getLogger("audit.context")


@dataclass
class CompressionResult:
    compressed: bool
    removed_count: int
    summary: str


class ContextManager:
    """Agent 上下文管理:消息历史 + 压缩 + tool 配对保护。

    压缩策略(文档 §6.1.1 + §11.3):
    - 触发:估算 token 超过 compression_threshold × token_budget
    - 保留:system 消息 + 最近 max_keep_messages 条 + 摘要
    - 压缩失败:裁剪到 50%(保留 system + 最近一半非系统消息)
    - 裁剪后仍超限:抛 LLMContextLengthError 触发 FALLBACK
    """

    def __init__(
        self,
        system_messages: list[Message] | None = None,
        token_budget: int = 100000,
        compression_threshold: float = 0.9,
        max_keep_messages: int = 15,
        max_context_messages: int = 50,
    ) -> None:
        self.system_messages: list[Message] = list(system_messages or [])
        self.history: list[Message] = []
        self._compressed_summary: str = ""
        self.token_budget = token_budget
        self.compression_threshold = compression_threshold
        self.max_keep_messages = max_keep_messages
        self.max_context_messages = max_context_messages

    def add_system(self, content: str) -> None:
        self.system_messages.append(Message(role="system", content=content))

    def add_user(self, content: str) -> None:
        self.history.append(Message(role="user", content=content))

    def add_assistant(self, msg: Message) -> None:
        self.history.append(msg)

    def add_tool_result(self, tool_call_id: str, content: str, name: str = "") -> None:
        self.history.append(Message(
            role="tool", content=content, tool_call_id=tool_call_id, name=name
        ))

    def get_messages(self) -> list[Message]:
        """组装完整消息列表(system + 摘要 + history),保证 tool 配对完整性。"""
        msgs: list[Message] = list(self.system_messages)
        if self._compressed_summary:
            msgs.append(Message(
                role="system",
                content=f"## 上下文压缩摘要(之前对话的结论)\n\n{self._compressed_summary}",
            ))
        history = self._ensure_tool_pairing(self.history)
        return msgs + history

    @staticmethod
    def _ensure_tool_pairing(messages: list[Message]) -> list[Message]:
        """清理孤立消息,保证 tool_calls/tool 配对完整(防 API 400)。

        规则:
        - assistant 带 tool_calls 后,必须跟对应的 tool 结果
        - tool 结果前必须有对应的 assistant(tool_calls)
        - 孤立的 tool 结果或 tool_calls 被移除
        """
        if not messages:
            return []
        # 收集所有 tool_call_id
        assistant_call_ids: set[str] = set()
        for m in messages:
            for tc in m.tool_calls:
                if tc.id:
                    assistant_call_ids.add(tc.id)

        result: list[Message] = []
        for m in messages:
            if m.role == "tool":
                # tool 结果必须有对应的 tool_calls
                if m.tool_call_id and m.tool_call_id in assistant_call_ids:
                    result.append(m)
                # 否则丢弃孤立 tool 结果
            elif m.role == "assistant" and m.tool_calls:
                # 检查这个 assistant 的 tool_calls 是否都有对应 tool 结果
                call_ids = {tc.id for tc in m.tool_calls if tc.id}
                has_results = any(
                    msg.role == "tool" and msg.tool_call_id in call_ids
                    for msg in messages
                )
                if has_results:
                    result.append(m)
                elif m.content:
                    # 无 tool 结果但有 content,保留为纯文本
                    result.append(Message(role="assistant", content=m.content))
                # 否则丢弃
            else:
                result.append(m)
        return result

    def estimate_tokens(self) -> int:
        """粗略估算当前上下文 token 数(4 字符 ≈ 1 token,中文 2 字符 ≈ 1 token)。"""
        total = 0
        for m in self.get_messages():
            content = m.content or ""
            # 简化估算:ASCII 4:1,非 ASCII 2:1
            ascii_chars = sum(1 for c in content if ord(c) < 128)
            non_ascii = len(content) - ascii_chars
            total += ascii_chars // 4 + non_ascii // 2
            # tool_calls 的 arguments 也算
            for tc in m.tool_calls:
                total += len(tc.arguments) // 4
        return total

    def should_compress(self) -> bool:
        """是否达到压缩阈值。"""
        return self.estimate_tokens() > int(self.token_budget * self.compression_threshold)

    async def compress(self, llm: LLMClient) -> CompressionResult:
        """压缩历史:旧消息 → LLM 摘要,保留最近 max_keep_messages 条。

        失败时降级为裁剪到 50%。
        """
        if len(self.history) <= self.max_keep_messages:
            return CompressionResult(compressed=False, removed_count=0, summary="")

        # 安全截断:找到保留区的起始点(不能切在 tool_calls/tool 中间)
        keep_start = self._find_safe_truncate_point(len(self.history) - self.max_keep_messages)
        old_messages = self.history[:keep_start]
        keep_messages = self.history[keep_start:]

        if not old_messages:
            return CompressionResult(compressed=False, removed_count=0, summary="")

        old_messages = self._ensure_tool_pairing(old_messages)

        # 用 LLM 压缩
        try:
            summary = await self._llm_compress(llm, old_messages)
        except Exception as exc:
            log.warning("LLM 压缩失败,降级裁剪: %s", exc)
            return self._fallback_trim()

        self._compressed_summary = (
            (self._compressed_summary + "\n\n" + summary) if self._compressed_summary else summary
        )
        self.history = keep_messages
        log.info("上下文压缩:移除 %s 条,摘要 %s 字符", len(old_messages), len(summary))
        return CompressionResult(compressed=True, removed_count=len(old_messages), summary=summary)

    def _find_safe_truncate_point(self, target: int) -> int:
        """从 target 往后找,确保截断点不在 tool_calls/tool 序列中间。

        安全截断点:user 消息边界 或 history 开头。
        """
        if target <= 0:
            return 0
        idx = min(target, len(self.history))
        # 往前找 user 消息边界
        while idx > 0:
            msg = self.history[idx - 1]
            if msg.role == "user":
                break
            # 如果前一条是 assistant(tool_calls) 或 tool,不能在这里切
            if msg.role == "tool" or (msg.role == "assistant" and msg.tool_calls):
                idx -= 1
                continue
            break
        return max(0, idx)

    async def _llm_compress(self, llm: LLMClient, messages: list[Message]) -> str:
        """用 LLM 把旧消息压缩成 Markdown 摘要。"""
        # 把旧消息序列化成文本
        parts: list[str] = []
        for m in messages:
            if m.role == "system":
                continue
            content = m.content or ""
            if m.tool_calls:
                calls = ", ".join(tc.name for tc in m.tool_calls)
                parts.append(f"[{m.role}] 调用工具: {calls}\n{content}")
            elif m.role == "tool":
                parts.append(f"[tool 结果] {content[:200]}")
            else:
                parts.append(f"[{m.role}] {content}")

        history_text = "\n---\n".join(parts)
        prompt = (
            "你是审计对话压缩器。把以下 Agent 对话历史压缩成简洁的 Markdown 摘要,"
            "保留:已审计的资产/已测试的漏洞类型及结论/当前审计方向/关键发现。"
            "不要保留工具调用的原始输出,只保留结论。\n\n"
            f"## 对话历史\n{history_text}\n\n## 摘要"
        )
        resp = await llm.chat(
            messages=[Message(role="user", content=prompt)],
            temperature=0.1,
            max_tokens=2000,
        )
        return resp.message.content

    def _fallback_trim(self) -> CompressionResult:
        """压缩失败时的降级:裁剪到 50%(保留最近一半 + system)。"""
        keep_count = max(self.max_keep_messages, len(self.history) // 2)
        keep_start = self._find_safe_truncate_point(len(self.history) - keep_count)
        removed = len(self.history[:keep_start])
        self.history = self.history[keep_start:]
        log.warning("降级裁剪:移除 %s 条", removed)
        return CompressionResult(compressed=True, removed_count=removed, summary="(降级裁剪)")

    def reset(self) -> None:
        self.history.clear()
        self._compressed_summary = ""