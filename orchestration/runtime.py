"""按任务的运行时上下文注册表(不可序列化对象的存放处)。

LangGraph 的 AuditState 只存可序列化数据以支持 checkpoint;而 LLMClient、工具字典、
cancel_callback、progress 回调、RuntimeLimits 这些运行时对象不能进 state。它们按
task_id 存在这里,节点通过 get_runtime(task_id) 取用。

进程重启后 state 可从 checkpoint 恢复,但 runtime 需要重新 attach(由调度器在执行前
调用 attach_runtime 重建),输入以 DB 为真相源重新加载。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from core.config import AgentConfig, get_config


@dataclass
class TaskRuntime:
    """单个任务执行期间的运行时依赖。"""

    task_id: str
    llm: Any                                  # core.llm.LLMClient
    config: AgentConfig
    tool_executor: Any = None
    tools: dict | None = None
    cancel_callback: Callable[[], bool] | None = None
    progress_callback: Callable[[str, dict], None] | None = None
    runtime_limits: Any = None                # core.runtime_limits.RuntimeLimits
    # 复用现有阶段实现:Orchestrator 提供 dispatch_* 阶段方法(编排由 LangGraph 接管)。
    orchestrator: Any = None                          # orchestration.orchestrator.Orchestrator
    # 子 Agent 工厂(可注入 mock,便于测试)
    factories: dict[str, Callable[..., Any]] = field(default_factory=dict)

    def is_cancelled(self) -> bool:
        cb = self.cancel_callback
        if cb is None:
            return False
        try:
            return bool(cb())
        except Exception:
            return False

    def progress(self, phase: str, payload: dict) -> None:
        cb = self.progress_callback
        if cb is None:
            return
        try:
            cb(phase, payload)
        except Exception:
            pass

    @property
    def main(self):  # 过渡别名(读)，后续里程碑删除
        return self.orchestrator


_REGISTRY: dict[str, TaskRuntime] = {}


def attach_runtime(runtime: TaskRuntime) -> None:
    _REGISTRY[runtime.task_id] = runtime


def get_runtime(task_id: str) -> TaskRuntime:
    rt = _REGISTRY.get(task_id)
    if rt is None:
        raise RuntimeError(
            f"任务 {task_id} 的运行时未 attach;执行图前须先 attach_runtime()"
        )
    return rt


def detach_runtime(task_id: str) -> None:
    _REGISTRY.pop(task_id, None)


def build_default_runtime(
    task_id: str,
    llm: Any,
    *,
    config: AgentConfig | None = None,
    tool_executor: Any = None,
    tools: dict | None = None,
    cancel_callback: Callable[[], bool] | None = None,
    progress_callback: Callable[[str, dict], None] | None = None,
    runtime_limits: Any = None,
) -> TaskRuntime:
    return TaskRuntime(
        task_id=task_id,
        llm=llm,
        config=config or get_config(),
        tool_executor=tool_executor,
        tools=tools,
        cancel_callback=cancel_callback,
        progress_callback=progress_callback,
        runtime_limits=runtime_limits,
    )
