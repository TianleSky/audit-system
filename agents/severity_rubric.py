"""LLM 漏洞等级判定标准 — 目录不再提供默认等级。"""

from __future__ import annotations

from typing import Any

SEVERITY_RUBRIC = """
### 漏洞等级判定标准（必须结合本接口实际上下文独立判定）
- critical：未授权 RCE/全库读写/认证绕过/垂直越权，且公网可达或影响核心业务数据
- high：需低门槛利用的数据泄露/SQLi/IDOR/SSRF/文件上传等，影响明确业务数据
- medium：需特定角色、复杂条件或有限影响面的注入/逻辑缺陷
- low：影响面小、需内网或多步组合利用
- info：信息泄露无直接利用路径

定级必须综合考虑：auth_status、公网暴露(is_public)、数据敏感度、利用门槛(exploit_conditions)、
sanitizer 是否可绕过。同一 vuln_type 在不同接口上等级可以且应该不同。
不得依据漏洞类型名称或目录默认值推断等级。
"""


def display_severity(finding: Any) -> str:
    """Prefer final_severity (post-reflection), fallback to audit severity."""
    final_sev = getattr(finding, "final_severity", None) or ""
    if isinstance(final_sev, str) and final_sev.strip():
        return final_sev.strip()
    return getattr(finding, "severity", "") or "unknown"
