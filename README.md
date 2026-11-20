# Aisast Audit System

面向 Java Web 项目的多 Agent 白盒代码安全审计平台。它把一次审计拆成资产测绘、架构鉴权审计、逐接口漏洞审计、二次复审、争议复核和报告生成等阶段，用 LangGraph 编排状态机，用 PostgreSQL 保存任务、证据、结论和报告，用 SSE 实时回放 Agent 的执行过程。

系统关注的不是“让模型看起来会审计”，而是让审计结果**可追踪、可复核、可中断恢复、可控制成本**。每条有效结论都必须绑定源码证据；证据不足时保留为待确认，而不是被防护规则或模型猜测轻易降级。

![Dashboard](dashboard_page.png)

## 目录

- [核心能力](#核心能力)
- [适用范围](#适用范围)
- [快速开始](#快速开始)
- [完整运行前置条件](#完整运行前置条件)
- [配置](#配置)
- [审计流程](#审计流程)
- [系统架构](#系统架构)
- [数据模型](#数据模型)
- [Web 界面](#web-界面)
- [API 概览](#api-概览)
- [可靠性设计](#可靠性设计)
- [测试](#测试)
- [项目结构](#项目结构)
- [常见问题](#常见问题)
- [安全与使用边界](#安全与使用边界)
- [更多文档](#更多文档)

## 核心能力

### 1. 从仓库到报告的一条完整流水线

提交一个 Git 仓库或本地 Java 项目后，系统会自动完成：

1. **意图解析与仓库准备**：确认审计模式、接口范围、业务属性和预算。
2. **GitNexus 索引**：优先构建代码索引并导出接口、调用链与源码位置。
3. **资产测绘兜底**：索引不可用时，通过 Spring 注解扫描补齐接口资产。
4. **架构鉴权审计**：识别 Spring Security、Shiro、JWT、Filter、Interceptor 等机制，判断每个接口的鉴权状态。
5. **逐接口漏洞审计**：根据接口源码、调用链、鉴权结论和业务属性，按漏洞类型执行受控并发审计。
6. **两阶段复审**：先复核架构和鉴权结论，再对漏洞结论做终审，输出 confirmed、false_positive 或 deferred。
7. **争议复核**：当证据链或鉴权证据不足时进入补证循环，避免一次模型判断直接定案。
8. **报告生成**：汇总接口、漏洞、安全画像、复审过程和统计指标，生成 Markdown、HTML 或 JSON 报告。

### 2. 以证据为中心的风险裁决

漏洞结论不是简单的规则命中或模型自由发挥。系统使用证据完整度分级：

| 等级 | 含义 | 决策绑定 |
| --- | --- | --- |
| `complete` | 完整调用链、明确 source 和 sink、无未处理绕过 | 可用于确认、降级或判误报 |
| `partial` | 调用链或证据不完整 | 标记待确认 |
| `weak` | 只有规则或提示命中 | 标记待确认 |
| `conflict` | 证据互相矛盾 | 标记待确认 |

防护线索写入黑板事实时必须带作用域。终审要把防护是否覆盖当前接口、参数和漏洞类型逐项校验。缺任何一环，结论保持待确认。这是系统反漏报的核心设计：宁可多留一条待确认，也不让证据不足的降级进入最终报告。

### 3. 多 Agent，但不是失控的自由协作

系统使用受控状态机而非无限对话：

- 每个阶段有明确输入、输出和数据库落点。
- 单接口审计由 `endpoint_auditor` 子 Agent 执行，但并发数、重试次数和预算由系统限制。
- Agent 失败不等于任务全失败，阶段错误会被记录，可继续或降级完成。
- 漏洞结果、复审改判、架构结论、防护事实和报告都持久化，可回查。

### 4. 7x24 运行所需的自愈能力

审计任务可能耗时很久，因此系统内建：

- PostgreSQL 任务租约、心跳和 stale 任务恢复。
- LangGraph checkpoint，每个节点完成后保存状态，可断点续跑。
- LLM 调用、工具调用、费用、端点数和墙钟时间的硬预算熔断。
- 指数退避重试、熔断器、优雅关闭和失败任务自动重排队。
- SSE 事件先入库，再实时推送，断线后可按 sequence 回放。

## 适用范围

**当前主要支持 Java Web / Spring Boot 项目**，包括 Controller、Service、DAO 的调用链提取、Spring 注解路由识别、鉴权组件分析和常见 Web 漏洞审计。

支持两种输入：

- Git 仓库地址，例如 `https://github.com/org/repo.git`
- 服务器本地目录，例如 `/opt/code/spring-app`

支持两种审计模式：

- `full_project`：全项目扫描
- `interface`：指定接口或范围审计

GitNexus 是可选增强。可用时系统使用索引提升接口提取和调用链质量；不可用时自动降级到本地源码扫描和受限结论，不会让全局结论假装完整。

## 快速开始

### Windows

```cmd
quickstart.bat
```

脚本会创建 `.venv`、安装依赖、从 `.env.example` 生成 `.env`，并询问启动模式。默认 Web-only，输入 `2` 进入完整模式。启动后访问：

```text
http://localhost:8090
```

### Linux / macOS

```bash
chmod +x quickstart.sh
./quickstart.sh
```

同样默认访问 `http://localhost:8090`。

### 手动启动

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# Linux / macOS
source .venv/bin/activate

pip install -e ".[dev]"
cp .env.example .env
```

编辑 `.env` 后启动：

```bash
# Web-only，不执行审计任务
python start.py --web-only --port 8090

# 完整模式，Web + Worker，默认端口 7788
python start.py --port 7788
```

验证服务：

```bash
curl http://localhost:7788/api/health
curl http://localhost:7788/api/healthz
```

`/api/health` 是轻量存活检查；`/api/healthz` 会检查数据库和运行状态，适合 readiness 探针。

## 完整运行前置条件

| 组件 | 要求 | 用途 |
| --- | --- | --- |
| Python | 3.11+ | 运行后端、Agent 和测试 |
| PostgreSQL | 14+ | 任务队列、审计数据、checkpoint、事件回放 |
| Git | 可用 | 克隆远程仓库 |
| LLM API Key | DeepSeek、OpenAI 或 Anthropic | 驱动 Agent 推理 |
| GitNexus | 可选 | 代码索引和调用链增强 |

Web-only 模式不需要 PostgreSQL，可以浏览界面、管理漏洞目录、报告模板和 LLM 配置，但不会创建并执行审计任务。

完整模式需要数据库。可用 Docker 快速启动：

```bash
docker run -d --name audit-db \
  -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=audit \
  -p 5432:5432 \
  postgres:16
```

完整模式启动时会自动执行数据库迁移并写入默认报告模板。如需关闭自动迁移：

```bash
set AGENT_AUTO_MIGRATE=0
```

如需手动建库或校验迁移，可运行：

```bash
python db/init_db.py
```

如需指定连接串：

```bash
python db/init_db.py --db "postgresql://postgres:postgres@localhost:5432/audit"
```

## 配置

完整配置见 [.env.example](.env.example)。关键项如下：

```ini
AGENT_ENV=production
AGENT_DATABASE_URL=postgresql://postgres:postgres@localhost:5432/audit

# GitNexus 命令；留空则自动探测
AGENT_GITNEXUS_CMD=

# LLM 冷启动种子；运行后以 data/llm_configs.json 和 WebUI 配置为最高优先级
LLM_1_PROVIDER=openai
LLM_1_BASE_URL=https://api.deepseek.com/v1
LLM_1_API_KEY=sk-your-key
LLM_1_MODEL=deepseek-chat

# 并发与预算
AGENT_MAX_CONCURRENT_TASKS=1
AGENT_GLOBAL_LLM_CONCURRENCY=4
AGENT_ENDPOINT_WORKER_CONCURRENCY=4
```

LLM 配置有三层优先级：

1. `data/llm_configs.json`，由 WebUI 运行时管理，优先级最高
2. `.env` 中的 `LLM_{i}_*`，用于冷启动
3. 代码默认值

DeepSeek、火山方舟等 OpenAI 兼容接口使用 `provider=openai`，只需要替换 `base_url` 和模型名。

如果本机代理干扰国内模型访问，可设置：

```ini
AGENT_LLM_NO_PROXY=1
```

如需显式代理海外模型：

```ini
AGENT_LLM_PROXY=http://127.0.0.1:7890
```

## 审计流程

```text
START
  → intent
  → prepare
  → gitnexus_index
  → asset_mapping
  → project_overview
  → arch_audit
  → reflection_auth
  → audit
  → reflection_vuln
  → dispute_resolve
      → reproof_audit / reproof_auth
  → report
  → END
```

条件边会根据索引结果、审计模式、用户指定阶段、复审开关和报告开关跳过或降级部分节点。

### 任务创建

Web 层收到 `POST /api/tasks` 后只写入一条 `pending` 任务，不直接开始执行。后台 Worker 使用 `FOR UPDATE SKIP LOCKED` 抢占任务，避免多 Worker 重复执行。

示例请求：

```bash
curl -X POST http://localhost:7788/api/tasks \
  -H "Content-Type: application/json" \
  -d '{
    "repo_path": "https://github.com/example/spring-shop.git",
    "repo_type": "git",
    "audit_mode": "full_project",
    "project_type": "toc",
    "is_public": true,
    "gateway_auth": "unknown",
    "max_iterations": 50,
    "timeout_seconds": 1800,
    "max_llm_calls": 300,
    "max_cost_cents": 1000
  }'
```

关键字段：

| 字段 | 说明 |
| --- | --- |
| `repo_path` | Git URL 或本地目录 |
| `repo_type` | `git` 或 `local` |
| `audit_mode` | `full_project` 或 `interface` |
| `project_type` | `toc` 或 `tob`，用于业务风险权重 |
| `is_public` | 是否公网可达 |
| `gateway_auth` | `authenticated`、`unauthenticated` 或 `unknown` |
| `max_llm_calls` | 任务级 LLM 调用上限 |
| `max_cost_cents` | 任务级成本上限 |
| `timeout_seconds` | 任务硬截止时间 |

### 执行阶段

1. **意图解析**：从任务行构建 `AuditIntent`，决定阶段列表和预算。
2. **仓库准备**：克隆或校验路径，扫描文件树，构建读文件、搜索代码、路由扫描等工具。
3. **索引构建**：调用 GitNexus，成功则导出接口、调用链和源码位置；失败则进入兜底。
4. **资产测绘**：索引成功时做补漏校验；索引失败时执行全量或受限扫描。
5. **项目概览**：生成项目技术栈、模块结构和审计上下文。
6. **架构审计**：分析鉴权框架、鉴权覆盖、全局输入输出过滤，落库 `security_profile` 和 `endpoints`。
7. **架构复审**：独立复核鉴权是否注册生效、URL 是否覆盖、白名单是否误放行、JWT 是否校验签名和过期时间。
8. **漏洞审计**：先根据漏洞目录和项目特征生成审计计划，再按接口并发审计。每个接口的源码、参数、调用链、鉴权结论和防护事实都会进入上下文。
9. **漏洞终审**：对每条漏洞做证据门控和最终裁决，并复核无漏洞但鉴权高风险的接口。
10. **争议处理**：对调用链缺失、鉴权证据缺失、防护冲突或业务影响不明的结论发起补证。
11. **报告生成**：从数据库读取最终态，渲染报告并写入 `reports`。

## 系统架构

```text
┌──────────────────────────────────────────────┐
│ Web / FastAPI                                │
│ 任务 CRUD · SSE · 配置 · 模板 · 漏洞目录      │
├──────────────────────────────────────────────┤
│ TaskScheduler / Worker                       │
│ SKIP LOCKED · lease · heartbeat · retry      │
├──────────────────────────────────────────────┤
│ LangGraph Audit State Machine                │
│ 条件分支 · checkpoint · 断点续跑             │
├──────────────────────────────────────────────┤
│ Agent 层                                     │
│ asset · arch · endpoint · reflection · report │
├──────────────────────────────────────────────┤
│ 工具层                                       │
│ GitNexus · route_map · read_file · search    │
├──────────────────────────────────────────────┤
│ LLM 层                                       │
│ OpenAI-compatible · Anthropic · retry/fuse   │
├──────────────────────────────────────────────┤
│ PostgreSQL                                  │
│ 任务 · 接口 · 漏洞 · 复审 · 事件 · 报告      │
└──────────────────────────────────────────────┘
```

### 分层职责

| 层 | 目录 | 职责 |
| --- | --- | --- |
| Web | `web/` | FastAPI API、静态 SPA、SSE、配置和任务操作 |
| 调度 | `core/task_scheduler.py` | 抢占任务、租约、心跳、重试、stuck 检测 |
| 编排 | `orchestration/` | LangGraph 图、节点、条件边、endpoint worker、争议流 |
| Agent | `agents/` | 具体审计角色和上下文组装 |
| 基础能力 | `core/` | LLM、配置、重试、熔断、预算、事件、仓库管理 |
| 工具 | `tools/gitnexus_audit/`, `core/tools/` | 索引导出、源码提取、代码读取、路由扫描 |
| 数据 | `db/` | ORM、Schema、迁移、ENUM、仓储和持久化 |
| 前端 | `web/static/` | 单页界面、任务详情、实时事件 |
| 测试 | `tests/` | 单元、接口、编排、持久化和流程接线测试 |

### 执行结果

一次任务最终会在数据库中留下：

- `tasks`：任务状态、预算、总结和审计计划
- `endpoints`：接口资产、鉴权状态、终审状态和风险字段
- `security_profile`：项目级安全画像
- `vulnerabilities`：漏洞证据、原始风险、最终状态和完整度
- `blackboard_facts`：带作用域的防护和过滤事实
- `review_log`：append-only 复审记录
- `reports`：渲染后的最终报告
- `agent_events`：SSE 可回放事件
- `llm_calls`：模型、token、耗时和错误监控

最终可消费结论以数据库回写字段为准，而不是只看某次 Agent 输出。

## 数据模型

核心表包括：

| 表 | 说明 |
| --- | --- |
| `tasks` | 审计任务主表，含状态机、租约、预算和审计计划 |
| `endpoints` | HTTP 接口资产、鉴权结论、复审结论、最终风险 |
| `security_profile` | 鉴权框架、过滤机制、技术栈和项目安全画像 |
| `vulnerabilities` | 漏洞类型、严重性、证据、状态和证据完整度 |
| `report_templates` | Jinja2 报告模板 |
| `reports` | 最终报告内容和格式 |
| `agent_runs` | Agent 运行记录 |
| `agent_events` | 思考、工具调用、发现和阶段事件 |
| `review_log` | 复审过程和改判原因 |
| `blackboard_facts` | 防护、过滤和全局事实 |
| `dispute_case` | 争议结论、补证动作和处理轮次 |
| `endpoint_audit_task` | 单接口审计子任务、重试和租约状态 |
| `endpoint_auth_decisions` | 接口鉴权判定过程与证据 |
| `report_finding` | 报告级发现聚合 |
| `project_overview` | 项目概览 |
| `interface_summary` | 接口摘要 |
| `agent_artifacts` | Agent 产物 |
| `llm_calls` | LLM 调用监控 |
| `llm_call_attempts` | LLM 单次调用尝试与重试记录 |

数据库层使用 PostgreSQL ENUM、Python Enum 和 Pydantic 共同约束状态值，防止模型输出非法状态。JSONB 字段保存结构化证据，同时入库前经过 Schema 校验。

LangGraph 的断点状态由 PostgreSQL checkpointer 按需创建和管理，不属于业务表。

## Web 界面

前端是一个静态 SPA，由 FastAPI 直接托管。

![Task Detail](task_detail_page.png)

主要页面包括：

- **任务列表**：创建任务、查看状态、取消、删除、重跑
- **任务详情**：接口资产、漏洞发现、报告、Agent 流、复审日志
- **实时监控**：SSE 展示阶段推进、工具调用、发现和错误
- **接口列表**：Controller、路径、鉴权状态和源码位置
- **漏洞目录**：启用、扩展和管理检测类型
- **LLM 模型**：多模型配置、激活、测试和监控
- **报告模板**：默认模板、管理层模板和自定义模板
- **配置中心**：Skill 开关、并发、预算和运行时配置

![Runtime Monitor](runtime_monitor_page.png)

## API 概览

常用接口前缀为 `/api`。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/health` | 轻量健康检查 |
| `GET` | `/healthz` | 深度健康检查 |
| `GET` | `/metrics` | 运行指标 |
| `GET` | `/dashboard` | 首页统计 |
| `POST` | `/tasks` | 创建审计任务 |
| `GET` | `/tasks` | 任务列表 |
| `GET` | `/tasks/{task_id}` | 任务详情 |
| `POST` | `/tasks/{task_id}/cancel` | 取消任务 |
| `POST` | `/tasks/{task_id}/resume` | 重入队并从 checkpoint 续跑 |
| `DELETE` | `/tasks/{task_id}` | 删除非运行中任务 |
| `GET` | `/tasks/{task_id}/endpoints` | 接口资产 |
| `GET` | `/tasks/{task_id}/findings` | 漏洞发现 |
| `GET` | `/tasks/{task_id}/report` | 最终报告 |
| `GET` | `/tasks/{task_id}/report/download` | 下载报告 |
| `GET` | `/tasks/{task_id}/events` | 历史事件 |
| `GET` | `/tasks/{task_id}/stream` | SSE 实时流 |
| `GET` | `/tasks/{task_id}/review-log` | 复审日志 |
| `GET` | `/tasks/{task_id}/blackboard` | 黑板事实 |
| `GET` | `/tasks/{task_id}/disputes` | 争议记录 |
| `GET` | `/tasks/{task_id}/agent-flow` | Agent 流日志 |
| `GET` | `/tasks/{task_id}/metrics` | 任务指标 |
| `GET` | `/llm/configs` | LLM 配置 |
| `POST` | `/llm/configs` | 新增或更新模型 |
| `POST` | `/llm/configs/{key}/activate` | 激活模型 |
| `GET` | `/vuln-catalog` | 漏洞目录 |
| `POST` | `/catalog/reload` | 重载漏洞目录 |
| `GET` | `/skills/list` | Skill 列表 |
| `POST` | `/skills/{name}/switch` | 启用或关闭 Skill |

监听事件流：

```bash
curl -N http://localhost:7788/api/tasks/{task_id}/stream
```

事件历史支持 `after_sequence` 参数，断线重连后可以只补拉缺失事件。

## 可靠性设计

### 任务状态

```text
pending
  → preparing
  → recon_running
  → audit_running
  → report_running
  → completed / degraded

失败路径:
  → failed
  → stuck
  → cancelled
  → awaiting_review
```

`stuck` 任务会按指数退避自动重排队，直到达到最大重试次数。Worker 崩溃后，租约过期任务会被恢复。

### 断点续跑

LangGraph 使用 `thread_id=task_id` 作为 checkpoint 键。每个节点执行完成后保存状态；进程重启后：

1. Worker 恢复 stale 任务
2. Executor 检测未完成 checkpoint
3. 从最近完成节点继续
4. 重量级中间数据从 PostgreSQL 重新加载
5. LLM、工具和回调等运行时对象重新注入

如需显式关闭：

```ini
AGENT_CHECKPOINT=0
```

### 预算与并发

系统包含多层护栏：

| 护栏 | 作用 |
| --- | --- |
| `hard_deadline` | 任务墙钟时间上限 |
| `max_llm_calls` | LLM 调用数上限 |
| `max_tool_calls` | 工具调用数上限 |
| `max_cost_cents` | 成本上限 |
| `max_endpoints` | 审计接口数上限 |
| endpoint 并发信号量 | 防止大量接口同时打爆模型 |
| 全局 LLM 并发闸门 | 控制整个进程的模型请求并发 |
| 失败重试 | 指数退避，避免瞬时错误放大成本 |

单接口预算超限只影响该接口；任务级预算超限会让任务进入可恢复的 stuck 状态。

### 可观测性

- `GET /api/healthz`：数据库可达性、任务异常状态
- `GET /api/metrics`：任务吞吐、LLM 错误率、token、熔断器、漏洞分布
- `GET /api/llm/monitor`：模型调用监控
- `data/logs/audit-server.log`：轮转日志
- 可选 `AGENT_ALERT_WEBHOOK`：向飞书、企业微信或 Slack 推送异常告警

## 测试

```bash
# Windows PowerShell
$env:PYTHONPATH = "$PWD;$PWD\_site"
python -m pytest tests -q

# Linux / macOS
export PYTHONPATH="$PWD:$PWD/_site"
python -m pytest tests -q
```

测试覆盖配置、数据库、编排图、调度、Agent 合约、接口审计、复审、报告、Web API 和流程接线。多数测试使用 mock，不需要真实 LLM Key 或外部服务。

如需只验证流程接线：

```bash
python scripts/check_pipeline_wiring.py
```

## 项目结构

```text
audit-system/
├── agents/                  # Agent 实现
├── core/                    # 配置、调度、LLM、工具、预算、事件
├── db/                      # ORM、Schema、迁移、ENUM、仓储
├── docs/                    # 架构、部署、流程和面试材料
├── orchestration/           # LangGraph 编排、节点、复审、并发
├── scripts/                 # 启动、打包、调试和检查脚本
├── tests/                   # 测试
├── tools/
│   ├── gitnexus_audit/      # GitNexus 导出与源码复用
│   └── mcp_servers/         # MCP 工具服务
├── web/
│   ├── api/                 # API 路由注册
│   ├── services/            # 任务和配置服务
│   └── static/              # SPA 前端
├── data/                    # 漏洞目录、Skill、运行时配置
├── start.py                 # 一键启动入口
├── quickstart.bat           # Windows 快速启动
├── quickstart.sh            # Linux/macOS 快速启动
├── pyproject.toml           # 依赖和工具配置
└── .env.example             # 配置模板
```

## 常见问题

### 页面一直 Loading

确认依赖已安装：

```bash
pip install -e ".[dev]"
```

然后查看服务控制台或 `data/logs/audit-server.log`。

### 提示 PostgreSQL 连接失败

先用 Web-only 模式体验界面：

```bash
python start.py --web-only
```

完整模式需要数据库已启动且 `.env` 中 `AGENT_DATABASE_URL` 正确。

### 任务一直 pending

Web-only 模式不会启动 Worker。请使用完整模式：

```bash
python start.py
```

然后检查 `GET /api/healthz` 和 `/api/metrics`。

### LLM 调用 401 或 403

检查 API Key 是否为真实值，占位符会被跳过。DeepSeek 等兼容接口应使用 `provider=openai`，并确认 `base_url` 正确。

### Git 克隆失败

确认服务器能访问目标仓库。私有仓库需要先配置 Git 凭据，或改用本地目录模式。

### 审计任务中断后怎么办

可通过 API 重入队：

```bash
curl -X POST http://localhost:7788/api/tasks/{task_id}/resume
```

如果 checkpoint 可用，Worker 会从断点继续。

## 安全与使用边界

本系统用于**授权范围内**的白盒代码安全审计。它读取和克隆代码、分析源码、生成安全报告，不执行破坏性攻击，也不应被用于未授权系统。

使用时注意：

1. 不要把包含 API Key 的 `.env` 提交到仓库。
2. 生产部署不要把服务直接暴露到公网，应放入内网或 VPN 后，并加认证网关。
3. 审计第三方代码前确认你拥有合法授权。
4. 报告中的源码片段和调用链可能包含敏感业务信息，请按机密材料管理。
5. 自动化结论是审计辅助，不能替代人工复核；`deferred` 项需要人工确认。

## 更多文档

- [QUICKSTART.md](QUICKSTART.md)：快速启动
- [docs/DEPLOY.md](docs/DEPLOY.md)：部署与 7x24 运行
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)：分层架构
- [docs/audit-flow-guide.md](docs/audit-flow-guide.md)：完整任务流程
- [docs/vuln-audit-flow-detail.md](docs/vuln-audit-flow-detail.md)：漏洞审计细节
- [docs/audit_pipeline_runtime_source_trace.md](docs/audit_pipeline_runtime_source_trace.md)：运行时源码追踪

## Roadmap

- 扩展更多 Java 框架和路由识别场景
- 增强跨服务调用链与 Feign 链路追踪
- 丰富漏洞目录和 Skill 库
- 提升争议复核的自动化补证能力
- 增加更完整的权限模型和部署认证方案

---

Aisast Audit System 以证据链为核心，把 LLM 的推理能力约束在可审计、可恢复、可复核的工程框架内。
