# 多 Agent 白盒代码安全审计系统

基于 LLM 的多智能体白盒代码审计系统。主 Agent 编排,4 个子 Agent(资产测绘 / 漏洞审计 / 反思确认 / 报告生成)独立工作。首期支持 Java。

## 模块进度

| 模块 | 职责 | 状态 |
| --- | --- | --- |
| M1 | 项目骨架 + 配置管理 | 完成 |
| M2 | LLM 客户端 | 待开发 |
| M3 | 数据库层 | 待开发 |
| M4 | 代码输入管理 | 待开发 |
| M5 | Agent 基础框架 | 待开发 |
| M6 | 工具系统 | 待开发 |
| M7 | 资产测绘 Agent | 待开发 |
| M8 | 漏洞审计 Agent | 待开发 |
| M8.5 | 反思 Agent | 待开发 |
| M9 | 报告生成 Agent | 待开发 |
| M10 | 主 Agent | 待开发 |
| M10.5 | TaskScheduler/Worker | 待开发 |
| M11 | Web 后端 | 待开发 |
| M12 | Web 前端 | 待开发 |

## 运行测试

    $env:PYTHONPATH = "$PWD;$PWD\_site"
    python -m pytest tests/ -v