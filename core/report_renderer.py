"""报告模板渲染 — Jinja2 + report_context 组装。

对应文档 §6.5「报告自定义模板」+ §13.5。模板只负责排版,数据由 report_context 统一注入。
渲染数据模型:
  task / security_profile / endpoints(含 vulnerabilities) / summary / generated_at
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from jinja2 import Environment

log = logging.getLogger("audit.report_renderer")


@dataclass
class ReportContext:
    """注入模板的统一数据模型(文档 §6.5)。"""

    task: dict = field(default_factory=dict)
    security_profile: dict = field(default_factory=dict)
    endpoints: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    generated_at: str = ""
    findings: list = field(default_factory=list)
    disputes: list = field(default_factory=list)
    overview: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def build_report_context(
    task: dict,
    endpoints: list[dict],
    vulnerabilities: list[dict],
    security_profile: dict | None = None,
    persistence_issues: list[dict] | None = None,
) -> ReportContext:
    """从数据库数据组装 report_context。

    endpoints: endpoints 表数据(含 auth_status/inputs/outputs)
    vulnerabilities: vulnerabilities 表数据(含 reflection_*)
    security_profile: security_profile 表数据
    persistence_issues: 进程内持久化失败登记(H3);缺省时按 task.id 读取
    """
    # 按 endpoint_id 分组漏洞
    vuln_by_endpoint: dict[int | str, list[dict]] = {}
    for v in vulnerabilities:
        eid = v.get("endpoint_id")
        vuln_by_endpoint.setdefault(eid, []).append(v)

    # 组装 endpoints(每个带自己的 vulnerabilities)
    eps_with_vulns: list[dict] = []
    for ep in endpoints:
        ep_copy = dict(ep)
        ep_vulns = vuln_by_endpoint.get(ep.get("id"), [])
        ep_copy["vulnerabilities"] = ep_vulns
        eps_with_vulns.append(ep_copy)

    # 统计摘要
    summary = _build_summary(vulnerabilities, endpoints)
    summary.update(_queue_summary(task.get("audit_task_stats")))
    if persistence_issues is None:
        from core.quality_issues import get_persistence_issues
        persistence_issues = get_persistence_issues(task.get("id"))
    persistence_issues = persistence_issues or []
    summary["persistence_issues"] = persistence_issues
    summary["persistence_issue_count"] = len(persistence_issues)

    return ReportContext(
        task=task,
        security_profile=security_profile or {},
        endpoints=eps_with_vulns,
        summary=summary,
        generated_at=datetime.now(timezone.utc).isoformat(),
        findings=task.get("report_findings", []) or [],
        disputes=task.get("disputes", []) or [],
        overview=task.get("overview", {}) or {},
    )


def _build_summary(vulnerabilities: list[dict], endpoints: list[dict]) -> dict:
    """Build statistical summary per doc section 15 (final report aggregation)."""
    by_severity: dict[str, int] = {}
    by_vuln_type: dict[str, int] = {}
    by_status: dict[str, int] = {}
    for v in vulnerabilities:
        sev = v.get("final_severity") or v.get("severity", "info")
        by_severity[sev] = by_severity.get(sev, 0) + 1
        vt = v.get("vuln_type", "unknown")
        by_vuln_type[vt] = by_vuln_type.get(vt, 0) + 1
        st = v.get("status", "open")
        by_status[st] = by_status.get(st, 0) + 1

    # Reflection / verdict stats
    reflection_stats: dict[str, int] = {}
    for v in vulnerabilities:
        verdict = v.get("reflection_verdict", "not_reflected")
        reflection_stats[verdict] = reflection_stats.get(verdict, 0) + 1

    # Doc section 15: final-status counts
    confirmed_count = by_status.get("confirmed", 0)
    false_positive_count = by_status.get("false_positive", 0)
    deferred_count = by_status.get("deferred", 0)

    # Experimental maturity results (doc section 3/15)
    experimental_results = [v for v in vulnerabilities if v.get("maturity") == "experimental"]

    # Endpoint-level aggregation (doc section 15)
    total_endpoints = len(endpoints)
    audited_endpoints = sum(
        1 for e in endpoints
        if e.get("final_review_status") or e.get("auth_review_status")
    )
    unauth_endpoints = sum(
        1 for e in endpoints
        if e.get("auth_status") == "unauth"
    )
    ineffective_auth_endpoints = sum(
        1 for e in endpoints if e.get("auth_effective") is False
    )
    bypass_endpoints = sum(
        1 for e in endpoints if e.get("auth_bypass_risk") is True
    )
    sensitive_leak_endpoints = sum(
        1 for e in endpoints if e.get("has_sensitive_data_leak") is True
    )
    quality_issue_endpoints = sum(
        1 for e in endpoints if e.get("has_quality_issue") is True
    )
    access_control_risk_endpoints = sum(
        1 for e in endpoints if e.get("has_access_control_risk") is True
    )

    return {
        "total_endpoints": total_endpoints,
        "audited_endpoints": audited_endpoints,
        "total_vulnerabilities": len(vulnerabilities),
        "confirmed_count": confirmed_count,
        "false_positive_count": false_positive_count,
        "deferred_count": deferred_count,
        "by_severity": by_severity,
        "by_vuln_type": by_vuln_type,
        "by_status": by_status,
        "reflection": reflection_stats,
        "unauth_endpoints": unauth_endpoints,
        "ineffective_auth_endpoints": ineffective_auth_endpoints,
        "bypass_endpoints": bypass_endpoints,
        "sensitive_leak_endpoints": sensitive_leak_endpoints,
        "quality_issue_endpoints": quality_issue_endpoints,
        "access_control_risk_endpoints": access_control_risk_endpoints,
        "experimental_results": experimental_results,
        "experimental_count": len(experimental_results),
    }


def _queue_summary(stats: dict | None) -> dict:
    """把 endpoint_audit_task 统计并入报告 summary(缺省全 0/空,兼容无队列数据的老任务)。"""
    stats = stats or {}
    counts = stats.get("counts", {}) or {}
    success = int(counts.get("success", 0))
    failed = int(counts.get("failed", 0))
    pending = int(counts.get("pending", 0))
    running = int(counts.get("running", 0))
    retrying = int(counts.get("retrying", 0))
    total = success + failed + pending + running + retrying
    incomplete = failed + pending + running + retrying
    return {
        "queue_total": total,
        "queue_success": success,
        "queue_failed": failed,
        "queue_incomplete": incomplete,
        "failed_endpoints": list(stats.get("failed", []) or []),
    }


def render_template(template_body: str, context: ReportContext) -> str:
    """用 Jinja2 渲染模板。

    模板用 {{ task.repo_path }} / {{ endpoints }} / {{ summary }} 等变量。
    未定义变量不报错(用空值),避免模板变量缺失导致渲染崩溃。
    """
    env = Environment(
        autoescape=False,  # 报告内容是可信的(AI 产出 + 代码片段)
        trim_blocks=True,
        lstrip_blocks=True,
    )
    # 注入自定义过滤器
    env.filters["tojson"] = lambda v: _json_dumps(v)
    env.filters["tojson_pretty"] = lambda v: _json_dumps(v, indent=2)
    env.filters["severity_icon"] = _severity_icon
    env.filters["verdict_label"] = _verdict_label
    env.filters["source_location"] = _source_location

    template = env.from_string(template_body)
    return template.render(**context.to_dict())


def _json_dumps(value: Any, indent: int | None = None) -> str:
    return json.dumps(value, ensure_ascii=False, indent=indent, default=str)


def _severity_icon(severity: str) -> str:
    icons = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "⚪"}
    return icons.get(severity, "⚪")


def _verdict_label(verdict: str | None) -> str:
    labels = {
        "agree": "✓ 已确认",
        "disagree_modify": "✎ 经反思修正",
        "disagree_keep": "⚠️ 争议项(建议人工复核)",
        None: "(未反思)",
    }
    return labels.get(verdict, "(未反思)")


def _source_location(file_path: Any, start_line: Any = None, end_line: Any = None) -> str:
    path = str(file_path or "").strip()
    if not path:
        return "未知"
    start = str(start_line).strip() if start_line not in (None, "") else ""
    end = str(end_line).strip() if end_line not in (None, "") else ""
    if start and end and start != end:
        return f"{path}:{start}-{end}"
    if start:
        return f"{path}:{start}"
    return path


DEFAULT_TEMPLATE_BODY = r"""# 代码安全审计报告

**仓库**: {{ task.repo_path }}
**审计模式**: {{ task.audit_mode }}
**项目类型**: {{ task.project_type }}
**生成时间**: {{ generated_at }}

{% if overview and (overview.summary or overview.business_domain) %}
## 项目概览

- 业务域: {{ overview.business_domain }}
- 类型: {{ overview.project_type_desc }}

{{ overview.summary }}
{% endif %}

## 一、安全画像

| 项目 | 结论 |
|------|------|
| 鉴权框架 | {{ security_profile.auth_framework or "未识别" }} |
| 鉴权机制 | {{ security_profile.auth_mechanism or "未识别" }} |
| 技术栈 | {{ security_profile.tech_stack | join(", ") }} |
| 全局输入过滤 | {{ "有" if security_profile.has_global_input_filter else "无" }} |
| 全局输出过滤 | {{ "有" if security_profile.has_global_output_filter else "无" }} |

{{ security_profile.summary }}

## 二、审计统计

- 接口总数: {{ summary.total_endpoints }}
- 已审计接口数: {{ summary.audited_endpoints }}
- 漏洞总数: {{ summary.total_vulnerabilities }}
- 有效漏洞: {{ summary.confirmed_count }}
- 误报: {{ summary.false_positive_count }}
- 待确认: {{ summary.deferred_count }}
- 已完成审计接口(队列): {{ summary.queue_success }} / {{ summary.queue_total }}
- 未完成/失败接口: {{ summary.queue_incomplete }}

### 风险等级分布

| 严重等级 | 数量 |
|----------|------|
{% for sev, count in summary.by_severity.items() -%}
| {{ sev | severity_icon }} {{ sev }} | {{ count }} |
{% endfor %}

### 鉴权与访问控制

| 指标 | 数量 |
|------|------|
| 无鉴权接口 | {{ summary.unauth_endpoints }} |
| 鉴权无效接口 | {{ summary.ineffective_auth_endpoints }} |
| 鉴权可绕过接口 | {{ summary.bypass_endpoints }} |
| 访问控制风险接口 | {{ summary.access_control_risk_endpoints }} |

### 其他指标

| 指标 | 数量 |
|------|------|
| 存在敏感信息泄漏接口 | {{ summary.sensitive_leak_endpoints }} |
| 存在质量问题接口 | {{ summary.quality_issue_endpoints }} |
| 实验性检测类型结果 | {{ summary.experimental_count }} |

{% if summary.experimental_results %}
### 实验性检测类型结果(需人工确认)

{% for v in summary.experimental_results %}
- {{ v.vuln_type }} ({{ v.severity }}) @ endpoint {{ v.endpoint_id }}
{% endfor %}
{% endif %}

### 未完成 / 失败接口

{% if summary.failed_endpoints %}
| 接口 ID | 路径 | 原因 |
|---------|------|------|
{% for f in summary.failed_endpoints -%}
| {{ f.endpoint_id }} | {{ f.path }} | {{ f.error }} |
{% endfor %}
{% else %}
_无未完成/失败接口_
{% endif %}

### 持久化失败 / 质量问题

{% if summary.persistence_issues %}
| 阶段 | 对象 | 错误 |
|------|------|------|
{% for it in summary.persistence_issues -%}
| {{ it.stage }} | {{ it.target }} | {{ it.error }} |
{% endfor %}
{% else %}
_无持久化失败_
{% endif %}

### 漏洞类型分布

| 漏洞类型 | 数量 |
|----------|------|
{% for vt, count in summary.by_vuln_type.items() -%}
| {{ vt }} | {{ count }} |
{% endfor %}

{% if findings %}
## 可直接推修漏洞

{% for f in findings %}
### [{{ f.repair_priority }}] {{ f.vuln_type }} — {{ f.business_risk_level }} (score {{ f.business_risk_score }})
- 可直接推修: {{ "是" if f.push_fix_ready else "否" }} ({{ f.push_fix_reason }})
- 影响: {{ f.business_impact_summary }}
- 范围: {{ f.affected_business_scope }}
- 修复建议: {{ f.recommended_fix }}
{% endfor %}
{% endif %}

## 三、漏洞详情

{% for ep in endpoints %}
### {{ ep.http_method }} {{ ep.path }}
- Controller: `{{ ep.controller }}.{{ ep.function_name }}`
- 鉴权: {{ ep.auth_status }}{% if ep.auth_type %}（{{ ep.auth_type }}）{% endif %}{% if ep.auth_evidence is mapping and ep.auth_evidence.get("decision_source") == "arbitration" %} [经复审修正]{% endif %}
- 文件: `{{ ep.file_path | source_location(ep.start_line, ep.end_line) }}`
{% if ep.final_review_status or ep.final_review_summary or ep.max_final_risk_level %}
- 终审: {{ ep.final_review_status or "未完成" }}{% if ep.max_final_risk_level %} / 最高风险: {{ ep.max_final_risk_level }}{% endif %}
{% if ep.final_review_summary %}
- 终审摘要: {{ ep.final_review_summary }}
{% endif %}
{% endif %}

{% if ep.vulnerabilities %}
{% for v in ep.vulnerabilities %}
{% set display_severity = v.final_severity or v.severity %}
#### {{ display_severity | severity_icon }} {{ v.vuln_name or v.vuln_type }} ({{ display_severity }})

- 漏洞名称: {{ v.vuln_name or v.vuln_type }}
- 漏洞等级: {{ display_severity }}
{% if v.business_description %}
- 接口业务描述: {{ v.business_description }}
{% endif %}
- 漏洞描述: {{ v.description or "未提供" }}
{% if v.exploit_conditions %}
- 利用条件: {{ v.exploit_conditions }}
{% endif %}
- 状态: {{ v.status }}
- 反思: {{ v.reflection_verdict | verdict_label }}

{% if v.evidence_grade or v.tp_confidence or v.fp_confidence or v.risk_adjustment_reason or v.false_positive_reason or v.business_impact or v.quality_issue_flag %}
**最终复审结论**:
{% if v.evidence_grade %}
- 证据等级: {{ v.evidence_grade }}
{% endif %}
{% if v.original_severity and v.final_severity and v.original_severity != v.final_severity %}
- 等级调整: {{ v.original_severity }} -> {{ v.final_severity }}
{% endif %}
{% if v.tp_confidence or v.fp_confidence %}
- 置信度: TP {{ v.tp_confidence }} / FP {{ v.fp_confidence }}
{% endif %}
{% if v.risk_adjustment_reason %}
- 改判原因: {{ v.risk_adjustment_reason }}
{% endif %}
{% if v.false_positive_reason %}
- 误报原因: {{ v.false_positive_reason }}
{% endif %}
{% if v.business_impact %}
- 业务影响: {{ v.business_impact }}
{% endif %}
{% if v.quality_issue_flag %}
- 质量问题: {{ v.quality_issue_reason or "已标记质量问题" }}
{% endif %}
{% endif %}

{% if v.proof %}
**漏洞证明（源码证明）**:
{% for p in v.proof %}
{% if p.source or p.sink %}
- source/sink: {{ p.source }}{% if p.sink %} -> {{ p.sink }}{% endif %}
{% endif %}
{% if p.call_chain %}
- 调用链: {% for c in p.call_chain %}{{ c.function or c.name }}{% if not loop.last %} -> {% endif %}{% endfor %}
{% endif %}
- `{{ p.file_path }}:{{ p.line }}` — {{ p.code_snippet }}
  - 说明: {{ p.explanation }}
{% endfor %}
{% endif %}

{% if v.poc %}
**漏洞POC**:
```text
{{ v.poc }}
```
{% endif %}

{% if v.fix_suggestion %}
**修复建议**: {{ v.fix_suggestion }}
{% endif %}

{% if v.evidence %}
**结构化证据**:
{% for ev in v.evidence %}
- `{{ ev.file_path }}:{{ ev.line }}` — {{ ev.code_snippet }}
  - 污点流: {{ ev.taint_flow }}
{% endfor %}
{% endif %}
{% if v.reflection_feedback %}
**反思异议**: {{ v.reflection_feedback.suggestion if v.reflection_feedback else "" }}
{% endif %}
{% endfor %}
{% else %}
无漏洞发现。
{% endif %}
{% endfor %}

## 争议 / 待人工复核

{% if disputes %}
| 争议 ID | 类型 | 接口 | 冲突 | 建议动作 | 状态 |
|---------|------|------|------|----------|------|
{% for d in disputes -%}
| {{ d.dispute_id }} | {{ d.target_type }} | {{ d.endpoint_id }} | {{ d.conflict_type }} | {{ d.required_action }} | {{ d.status }} |
{% endfor %}
{% else %}
_无争议或待人工复核项_
{% endif %}
"""


EXECUTIVE_TEMPLATE_BODY = r"""# 安全审计摘要

**仓库**: {{ task.repo_path }}
**时间**: {{ generated_at }}

## 风险概览

| 等级 | 数量 |
|------|------|
{% for sev, count in summary.by_severity.items() -%}
| {{ sev | severity_icon }} {{ sev }} | {{ count }} |
{% endfor %}

**总计**: {{ summary.total_vulnerabilities }} 个漏洞,{{ summary.total_endpoints }} 个接口。

## 高危漏洞 Top 5

{% set high_vulns = [] %}
{% for ep in endpoints %}
{% for v in ep.vulnerabilities %}
{% set display_severity = v.final_severity or v.severity %}
{% if display_severity in ["critical", "high"] %}
{% set _ = high_vulns.append(v) %}
{% endif %}
{% endfor %}
{% endfor %}

{% for v in high_vulns[:5] %}
{% set display_severity = v.final_severity or v.severity %}
- **{{ display_severity | severity_icon }} {{ v.vuln_name or v.vuln_type }}** — {{ v.description }}
{% endfor %}

## 争议项(需人工复核)

{% set disputes = [] %}
{% for ep in endpoints %}
{% for v in ep.vulnerabilities %}
{% if v.reflection_verdict == "disagree_keep" %}
{% set _ = disputes.append(v) %}
{% endif %}
{% endfor %}
{% endfor %}

{% for v in disputes %}
- {{ v.vuln_type }}: {{ v.reflection_feedback.suggestion if v.reflection_feedback else "" }}
{% else %}
无争议项。
{% endfor %}
"""


SARIF_TEMPLATE_BODY = r"""{% set results = [] %}
{% for ep in endpoints %}
{% for v in ep.vulnerabilities %}
{% set display_severity = v.final_severity or v.severity %}
{% set _ = results.append({
  "ruleId": v.vuln_type,
  "level": display_severity,
  "message": {"text": (v.vuln_name or v.vuln_type) ~ ": " ~ (v.description or "")},
  "locations": [
    {
      "physicalLocation": {
        "artifactLocation": {"uri": ep.file_path or ""},
        "region": {"startLine": ep.start_line or 1}
      }
    }
  ]
}) %}
{% endfor %}
{% endfor %}
{{ {
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "audit-system",
          "version": "0.1.0"
        }
      },
      "results": results
    }
  ]
} | tojson_pretty }}
"""
# ── 种子模板(首次启动导入 DB)──

SEED_TEMPLATES = {
    "default": {
        "template_key": "default",
        "name": "完整技术报告",
        "format": "markdown",
        "engine": "jinja2",
        "is_default": True,
        "body": DEFAULT_TEMPLATE_BODY,
    },
    "executive": {
        "template_key": "executive",
        "name": "管理层摘要",
        "format": "markdown",
        "engine": "jinja2",
        "is_default": False,
        "body": EXECUTIVE_TEMPLATE_BODY,
    },
    "sarif": {
        "template_key": "sarif",
        "name": "SARIF 2.1 (CI/CD 集成)",
        "format": "json",
        "engine": "jinja2",
        "is_default": False,
        "body": SARIF_TEMPLATE_BODY,
    },
}


