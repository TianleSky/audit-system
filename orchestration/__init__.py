"""LangGraph 编排层。

编排(阶段顺序 / 条件跳过 / checkpoint 断点恢复)由 LangGraph 图接管;实际审计工作
复用现有 Orchestrator 的 dispatch_* 阶段方法与子 Agent。

模块:
- state:      AuditState(可序列化 shared state)+ reducer
- runtime:    按任务的运行时上下文注册表(LLM/tools/回调等不可序列化对象)
- nodes:      图节点(接线到 Orchestrator 阶段)
- graph:      构图 + 条件边 + PostgreSQL checkpointer + 执行入口
- blackboard: 阶段2 两阶段复审的作用域/证据完整度门控
- concurrency:漏洞审计 sub-agent 并发信号量 + 预算护栏
"""

from orchestration.graph import (
    build_audit_graph,
    initial_state,
    open_checkpointer,
    resume_audit,
    run_audit,
)
from orchestration.runtime import (
    TaskRuntime,
    attach_runtime,
    build_default_runtime,
    detach_runtime,
    get_runtime,
)
from orchestration.state import AuditState

__all__ = [
    "AuditState",
    "TaskRuntime",
    "attach_runtime",
    "build_audit_graph",
    "build_default_runtime",
    "detach_runtime",
    "get_runtime",
    "initial_state",
    "open_checkpointer",
    "resume_audit",
    "run_audit",
]
