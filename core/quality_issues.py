"""持久化/质量问题运行期登记(H3)。进程内按 task_id 归集,报告读取后展示。不新增 DB 表。"""
from __future__ import annotations

import logging

log = logging.getLogger("audit.quality")

_MAX_PER_TASK = 200
_ISSUES: dict[str, list[dict]] = {}


def record_persistence_issue(task_id: str | None, stage: str, target: str, error: str) -> None:
    """登记一条持久化失败(非阻断)。stage=阶段/函数名, target=对象(如 endpoint=123), error=异常摘要。"""
    if not task_id:
        return
    lst = _ISSUES.setdefault(str(task_id), [])
    if len(lst) >= _MAX_PER_TASK:
        return
    lst.append({"stage": str(stage), "target": str(target), "error": str(error)[:500]})


def get_persistence_issues(task_id: str | None) -> list[dict]:
    if not task_id:
        return []
    return list(_ISSUES.get(str(task_id), []))


def clear_persistence_issues(task_id: str | None) -> None:
    if task_id:
        _ISSUES.pop(str(task_id), None)
