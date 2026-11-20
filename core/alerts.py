"""异常告警钩子 —— 7×24 运行的最后一道人工介入通道。

设计:
- 关键异常(任务卡死 stuck、预算熔断、熔断器打开、DB 不可达)统一走 `fire_alert`。
- 默认只写 ERROR 日志(零依赖、永不阻断主流程)。
- 配了 `AGENT_ALERT_WEBHOOK` 时额外 POST 一条 JSON 到该 URL(如企业微信/飞书/Slack 机器人)。
- 带进程内去重节流(同 key 在 dedup 窗口内只发一次),避免告警风暴。
- 完全 best-effort:发送失败只记 warning,绝不抛给调用方。
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any

log = logging.getLogger("audit.alert")

# (alert_key) → 上次发送的单调时钟秒
_last_sent: dict[str, float] = {}


def _should_send(key: str, dedup_seconds: float) -> bool:
    now = time.monotonic()
    last = _last_sent.get(key)
    if last is not None and (now - last) < dedup_seconds:
        return False
    _last_sent[key] = now
    return True


async def fire_alert(
    kind: str,
    message: str,
    *,
    severity: str = "warning",
    task_id: str = "",
    metadata: dict[str, Any] | None = None,
    dedup_key: str | None = None,
) -> None:
    """触发一条告警。kind 如 task_stuck / budget_exceeded / circuit_open / db_down。

    - severity: info / warning / critical(仅用于日志级别与载荷标注)
    - dedup_key: 去重键(默认 kind+task_id),窗口内重复告警会被抑制
    """
    from core.config import get_config

    cfg = get_config()
    meta = metadata or {}
    payload = {
        "kind": kind,
        "severity": severity,
        "message": message,
        "task_id": task_id,
        "metadata": meta,
        "ts": time.time(),
    }

    # 1) 日志(始终)
    log_fn = log.critical if severity == "critical" else log.error if severity == "warning" else log.info
    log_fn("[ALERT:%s] %s%s %s", kind, message,
           f" task={task_id}" if task_id else "", json.dumps(meta, ensure_ascii=False))

    # 2) Webhook(可选 + 去重节流)
    webhook = (getattr(cfg, "alert_webhook", "") or "").strip()
    if not webhook:
        return
    key = dedup_key or f"{kind}:{task_id}"
    dedup_seconds = float(getattr(cfg, "alert_dedup_seconds", 300))
    if not _should_send(key, dedup_seconds):
        return
    try:
        import httpx

        async with httpx.AsyncClient(timeout=httpx.Timeout(10.0, connect=5.0),
                                     trust_env=False) as client:
            await client.post(webhook, json=payload)
    except Exception as exc:  # noqa: BLE001 — 告警发送失败绝不影响主流程
        log.warning("告警 webhook 发送失败(非阻断): %s", exc)


def reset_alert_throttle() -> None:
    """清空去重节流状态(测试用)。"""
    _last_sent.clear()
