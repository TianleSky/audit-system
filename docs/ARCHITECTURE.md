# Aisast 白盒代码审计系统 — 架构分层文档

> 本文档从上到下逐层描述 `audit-system` 项目的完整架构。
> 每一层说明职责、核心文件、关键设计决策和与其他层的交互方式。

---

## 目录

1. [整体架构总览](#1-整体架构总览)
2. [Web 层 — API 入口与 SSE 实时流](#2-web-层--api-入口与-sse-实时流)
3. [调度层 — TaskScheduler 与 Worker](#3-调度层--taskscheduler-与-worker)
4. [Agent 编排层 — MainAgent 流水线](#4-agent-编排层--mainagent-流水线)
5. [Agent 执行层 — ReAct 循环与子 Agent](#5-agent-执行层--react-循环与子-agent)
6. [工具层 — AgentTool 工具模块](#6-工具层--agenttool-工具模块)
7. [LLM 层 — 多 Provider 统一客户端](#7-llm-层--多-provider-统一客户端)
8. [知识层 — vuln_catalog 与可选 Skill 热加载](#8-知识层--vuln_catalog-与可选-skill-热加载)
9. [数据层 — PostgreSQL ORM 与 ENUM 约束](#9-数据层--postgresql-orm-与-enum-约束)
10. [基础设施层 — 配置/重试/熔断/运行时限](#10-基础设施层--配置重试熔断运行时限)
11. [Agent 间通信机制](#11-agent-间通信机制)
12. [当前已知问题与改进方向](#12-当前已知问题与改进方向)

---

## 1. 整体架构总览

```
┌─────────────────────────────────────────────────────┐
│                   Web 层 (web/)                      │
│   FastAPI · 任务 CRUD · SSE 实时流 · 配置管理         │
├─────────────────────────────────────────────────────┤
│                调度层 (core/task_scheduler.py)        │
│   TaskScheduler · Worker · 租约/心跳 · stuck 检测     │
├─────────────────────────────────────────────────────┤
│           Agent 编排层 (agents/main_agent.py)         │
│   MainAgent · 意图解析 · 流水线编排 · 结果汇总         │
├──────────┬──────────┬──────────┬────────────────────┤
│  Recon   │  Audit   │Reflection│     Report         │
│  Agent   │  Agent   │  Agent   │     Agent          │
│          │  ├Endpoint│         │                    │
│          │  └Auditor │         │                    │
├──────────┴──────────┴──────────┴────────────────────┤
│              Agent 执行层 (core/agent_base.py)        │
│   BaseAgent · ReAct 循环 · 6类终止条件 · 死循环检测     │
├─────────────────────────────────────────────────────┤
│              工具层 (core/tools/)                     │
│   AgentTool 基类 · route_map/read_file/search_code    │
│   文本描述注入 prompt · Observation 回传               │
├─────────────────────────────────────────────────────┤
│              LLM 层 (core/llm.py)                    │
│   LLMClient · OpenAI/Anthropic 双协议 · XML 降级解析   │
│   重试 · 熔断 · 监控                                  │
├─────────────────────────────────────────────────────┤
│           知识层 (core/skill_loader.py)              │
│   vuln_catalog · 可选 Skill 热加载(默认关闭)          │
├─────────────────────────────────────────────────────┤
│              数据层 (db/)                            │
│   PostgreSQL · SQLAlchemy 2.0 · 10张表 · ENUM约束     │
├─────────────────────────────────────────────────────┤
│         基础设施层 (core/config.py 等)               │
│   配置中枢 · 重试 · 熔断 · 运行时限 · 上下文压缩       │
└─────────────────────────────────────────────────────┘
```

### 技术栈

| 维度 | 选型 |
|------|------|
| 语言 | Python 3.10+ |
| Web 框架 | FastAPI + Uvicorn |
| 数据库 | PostgreSQL + asyncpg + SQLAlchemy 2.0 异步 |
| LLM 协议 | OpenAI 兼容 + Anthropic 原生 双协议 |
| 模板引擎 | Jinja2 |
| Agent 框架 | 无（纯手写 ReAct） |
| 消息队列 | 无（DB 真相源 + asyncio.Queue 实时通道） |

---

## 2. Web 层 — API 入口与 SSE 实时流

**核心文件**: `web/app.py`

### 职责

- 任务 CRUD：创建任务（只插入 pending 行，不直接执行）、查询状态、取消任务
- SSE 实时流：通过 EventManager 推送 Agent 思考过程、工具调用、发现等事件
- 配置管理：LLM 配置读写、报告模板管理、Skill 列表

### 关键设计

- FastAPI 懒加载（测试可在无 FastAPI 时运行）
- 任务创建只写 DB，执行由 TaskScheduler Worker 拉取
- SSE 终结事件（task_complete/error/cancel/stuck）触发断开
- DB 是事件真相源，asyncio.Queue 只是低延迟加速通道

### 交互

- 向下：通过 `db/session.py` 操作数据库
- 向下：通过 `core/event_manager.py` 推送/拉取实时事件
- 入口：`start.py` 启动 Web 服务（默认端口 7788）

---

## 3. 调度层 — TaskScheduler 与 Worker

**核心文件**: `core/task_scheduler.py`

### 职责

- 领取 pending 任务（`FOR UPDATE SKIP LOCKED`，多 worker 安全）
- 租约机制：写入 `lease_owner` / `lease_expires_at` / heartbeat
- 每 N 秒续租 + 写心跳
- 扫描 `lease_expires_at < NOW()` 的运行态任务，标记 stuck
- 执行任务：调用 `MainAgent.run_full_audit`，按阶段推进 status
- 硬预算门闩：RuntimeLimits 检查（deadline/LLM调用数/工具调用数/成本/端点数）

### 任务状态机

```
pending → preparing → recon_running → audit_running → report_running → completed
                ↓            ↓             ↓              ↓
              failed       failed        failed         failed
                ↓            ↓             ↓              ↓
              stuck        stuck         stuck          stuck
                             ↓
                         cancelled (用户取消)
```

### 关键设计

- 持久化真相源是 DB，本类不缓存任务状态
- 子 Agent 失败不终止主 Agent：记录 `phase_errors`，继续下一阶段或断点续跑
- 预算超限时，per_endpoint 超限标记该端点 failed 继续其他，任务级超限标记 stuck

### 交互

- 向上：通过 `progress_callback` 把阶段事件传给 EventManager
- 向下：调用 MainAgent 执行审计
- 横向：RuntimeLimits + ConcurrencyGates 做硬约束

---

## 4. Agent 编排层 — MainAgent 流水线

**核心文件**: `agents/main_agent.py`

### 职责

MainAgent 是整个审计流程的编排器，不亲自审计代码，而是：
1. 意图解析（`resolve_intent`）：从用户输入提取结构化审计意图
2. 代码准备（`clone_repo` / 校验路径 / 文件树）
3. 按需下发子 Agent，线性流水线执行
4. 汇总结果 + 产出入库参数

### 流水线阶段

```
阶段1: dispatch_recon()           → ReconAgent.run_all()
  产出: endpoints[] + security_profile

阶段2: dispatch_reflection_auth() → ReflectionAgent.reflect() × N
  产出: 鉴权/过滤结论的二次验证反馈

阶段3: dispatch_audit()           → AuditAgent.run_all()
  ├─ 阶段A: 粗规划 (LLM 选审计哪些漏洞类型)
  ├─ _local_preextractor(): 本地预提取 handler源码 + callees
  └─ 阶段B: 逐接口调度 EndpointAuditor (有限并发)
  产出: findings[]

阶段4: dispatch_reflection_vuln() → ReflectionAgent.reflect() × N
  产出: 漏洞结论的二次验证反馈

阶段5: dispatch_report()          → ReportAgent.run()
  产出: ReportOutput (markdown/json)
```

### 关键设计

- **工厂模式注入子 Agent**：`recon_factory` / `audit_factory` 等可注入 mock，便于测试
- **tools dict 线程传递**：MainAgent 持有 `self._tools`（工具字典），传给每个子 Agent
- **死循环检测**：`add_sub_agent_dispatch()` 防止重复调度同一子 Agent ≥2 次
- **子 Agent 失败不终止**：记录 `phase_errors`，继续下一阶段

### 交互

- 向下：通过工厂函数创建子 Agent，`await agent.run_all()`
- 数据传递：构造函数注入 + 返回值（AgentResult + 内存数据结构）
- 向下：`_local_preextractor()` 直接调用 `tool_executor` 预提取源码

---

## 5. Agent 执行层 — ReAct 循环与子 Agent

**核心文件**: `core/agent_base.py`（基类）、`agents/` 下各 Agent

### BaseAgent — ReAct 循环引擎

所有子 Agent 继承 `BaseAgent`，核心方法 `run()` 走 ReAct 循环：

```
循环(1..max_iterations):
  1. 取消检查（迭代开始）
  2. 上下文压缩检查（超 token 阈值则压缩）
  3. 取消检查（LLM 调用前）
  4. 调用 LLM (tools=None, 纯文本 ReAct 模式)
  5. 取消检查（流式输出后）
  6. 解析 ReAct 输出 (Thought/Action/Action Input/Final Answer)
  7. 终止条件检查:
     - Final Answer → 成功返回
     - 连续空响应 ≥ 阈值 → 强制总结
     - 连续格式错误 ≥ 3 → 强制总结
  8. 有 Action → 执行工具 → Observation 作为 user 消息回传
  9. 无 Action 无 Final → 追加提示要求输出 Action
循环耗尽 → 强制总结
```

### 6 类终止条件

1. `max_iterations` 达到 → 强制总结
2. `Final Answer` → 成功返回
3. 用户取消 → AgentCancelledError
4. 连续空响应 → 强制总结
5. 连续格式错误 → 强制总结
6. 不可恢复错误 → 终止

### 死循环检测

- 重复工具调用检测：同一工具 + 同一参数连续 3 次 → 返回警告
- 工具失败循环检测：同一工具失败 3 次 → 建议跳过
- 子 Agent 重复调度检测：同一 Agent 调度 ≥2 次 → 告警

### 各子 Agent

| Agent | 职责 | 工具集 |
|-------|------|--------|
| **ReconAgent** | 三阶段：接口发现(route_map) → 鉴权审计 → 过滤审计 | build_tools 全集 |
| **AuditAgent** | 粗规划 + 逐接口调度 EndpointAuditor | build_tools 全集 |
| **EndpointAuditor** | 单接口深度漏洞审计，产出 findings | build_tools 全集 |
| **ReflectionAgent** | 独立重读源码，对结论做二次验证 | build_tools 全集 |
| **ReportAgent** | 用 Jinja2 模板渲染审计报告 | 无工具 |

### 关键设计

- **工具描述注入 system prompt**（文本 ReAct 模式）：`_build_tool_prompt()` 把工具名+描述+格式约束+few-shot 示例写入 system prompt，LLM 通过输出 `Action:`/`Action Input:` 调用工具
- **不传 tools 给 LLM API**：`llm.chat(tools=None)`，避免 function-calling 的 `tool_call_id` 线程问题
- **Observation 作为 user 消息回传**：`context.add_user(f"Observation: {result}")`，不需要 role=tool 消息
- **工具执行双路径**：优先走 `self.tools[name].execute(**kwargs)`（AgentTool 实例），fallback 到 `self.tool_executor` callable

---

## 6. 工具层 — AgentTool 工具模块

**核心文件**: `core/tools/` 包

### 结构

```
core/tools/
├── __init__.py      # 包导出
├── base.py          # AgentTool 基类 + ToolResult + parse_action_input
├── file_tools.py    # ReadFileTool / SearchCodeTool / ListFilesTool / RouteMapTool
└── registry.py      # build_tools / get_tools_description / make_tool_executor
```

### AgentTool 基类

每个工具是继承 `AgentTool` 的类实例，实现：
- `name`（属性）：工具名，如 `read_file`
- `description`（属性）：给 LLM 看的描述
- `_execute(self, **kwargs)`（方法）：异步执行，返回 `ToolResult`

`execute()` 包装器负责计时、异常捕获、调用统计。`ToolResult.to_string()` 把结果序列化成 LLM 可读字符串。

### 四个工具

| 工具 | 功能 | 参数 |
|------|------|------|
| `route_map` | 扫描 Spring @*Mapping 注解，发现全部 HTTP 接口 | `{"repo": "可选"}` |
| `read_file` | 读文件内容（带行号、范围、路径安全） | `{"path": "...", "start_line": N, "end_line": N}` |
| `search_code` | 跨文件正则/关键词搜索（带上下文） | `{"pattern": "...", "file_suffix": ".java"}` |
| `list_files` | 列目录内容（项目结构概览） | `{"directory": ".", "recursive": false}` |

### 工具注册与注入

```
# 1. 构建工具字典（实例化）
tools = build_tools(repo_path)
# → {"route_map": RouteMapTool(repo), "read_file": ReadFileTool(repo), ...}

# 2. 注入 Agent 构造函数
agent = BaseAgent(role="recon", llm=llm, context=ctx, tools=tools)

# 3. BaseAgent.__init__ 自动把工具描述注入 system prompt
#    → "## 可用工具\n- route_map: ...\n- read_file: ..."

# 4. ReAct 循环中 LLM 输出 Action: read_file → _execute_tool → tool.execute(**kwargs)
```

### 关键设计（参考 DeepAudit）

- **工具是类实例，不是函数**：每个工具有 name/description/execute，状态封装在实例中
- **工具描述进 prompt 文本**：不传 function-calling schema 给 API，纯文本 ReAct
- **parse_action_input** 桥接 ReAct 文本到 kwargs：JSON 优先，fallback key:value，再 fallback bare value
- **make_tool_executor** 适配旧接口：把工具字典包装成 `(tool_name, tool_input_str) -> str` callable，供 `_local_preextractor` 等直接调用

### 与旧 code_tools.py 的关系

`core/code_tools.py`（旧的 `CodeToolExecutor`）和 `local_tool_executor.py` 已被 `core/tools/` 包取代。旧代码保留但不再使用，新代码统一走 `build_tools` + `make_tool_executor`。

---

## 7. LLM 层 — 多 Provider 统一客户端

**核心文件**: `core/llm.py`、`core/llm_config.py`、`core/llm_monitor.py`

### LLMClient

一个 `LLMClient` 类屏蔽 OpenAI 兼容协议与 Anthropic 原生协议差异，上层只调 `chat()`。

```
chat(messages, tools, temperature, max_tokens)
  → _do_chat()
    → provider == "anthropic" → _chat_anthropic()
    → else                    → _chat_openai()
```

### 关键设计

- **双客户端懒加载**：`_get_openai_client()` / `_get_anthropic_client()` 按需创建
- **协议自动路由**：`config.provider` 字段分流
- **消息格式互转**：统一 `Message` dataclass，对外转 OpenAI/Anthropic 格式
- **XML tool_calls 降级解析**：国产模型可能用 `<function_calls>` / `<invoke>` / `<tool_call>` XML 标签代替标准 `tool_calls` 字段，`_parse_xml_tool_calls()` 做降级解析
- **DeepSeek 思考模式适配**：检测 `reasoning_content`，思考模式跳过 `temperature`
- **重试 + 熔断**：`with_retry` + `CircuitBreaker` 包裹 `chat()`
- **监控**：每次调用记录到 `LLMMonitor`（model/provider/tokens/elapsed/error）

### LLM 配置管理

三层优先级加载：
1. `data/llm_configs.json`（WebUI 运行时管理，最高）
2. `.env` 冷启动种子（`LLM_N_PROVIDER` / `LLM_N_BASE_URL` / ...）
3. 代码默认值（兜底）

### 当前配置

```
provider: openai
model: DeepSeek-V4-Flash
base_url: https://ark.cn-beijing.volces.com/api/coding/v3
```

---

## 8. 知识层 — vuln_catalog 与可选 Skill 热加载

**核心文件**: `core/skill_loader.py`、`db/catalog.py`

> 说明:机械 sink 匹配层(原 `core/sink_matcher.py` + `sink_points` 表 + `sink_match` 工具)已按方案整层移除;source→sink 由 LLM 在 sub-agent 里基于真实源码自行推理,证据仍保留 `sink_key` 字段。后续如需机械 sink 逻辑会在调度层重写。

### vuln_catalog(要找什么漏洞的唯一来源)

`data/vuln_catalog.json`,不入库。即方案 §三「内置漏洞检测类型」。每个检测类型作为独立扫描规则:
- 启动加载 → 粗规划 LLM 产出的 `selected_types` 必须在此目录中(不在则拦截/降级为全集)。

### Skill 系统(可选增强,默认关闭)

三层架构:
1. **文件系统**:`data/skills/**/SKILL.md`(frontmatter + body + knowledge/子文件)
2. **SkillRegistry**:`scan_skills()` 扫描 + 解析 + 缓存,运行时动态加载无需重启
3. **注入**:仅当在配置页启用后,`endpoint_auditor` 启动时预注入 + ReAct 中按需加载完整版

**默认关闭**:全局总开关 + 逐个 skill 开关,持久化在 `data/runtime_settings.json`,均默认关闭;关闭时 `match_skills` 返回空,审计流程完全不注入 Skill。开关经配置页 `POST /skills/switch` 与 `POST /skills/{name}/switch` 切换,热生效。
Skill frontmatter 包含 `vuln_types` / `languages` / `frameworks`,用于启用后按审计计划匹配。

---

## 9. 数据层 — PostgreSQL ORM 与 ENUM 约束

**核心文件**: `db/models.py`、`db/enums.py`、`db/schemas.py`、`db/session.py`、`db/catalog.py`

### 数据库表（10 张）

| 表 | 职责 |
|----|------|
| `tasks` | 审计任务主表（状态机、预算、租约） |
| `endpoints` | 接口资产测绘结果（method/path/controller/auth_status/...） |
| `vulnerabilities` | 漏洞发现（vuln_type/severity/evidence/status） |
| `agent_runs` | Agent 运行记录（role/status/iterations/tokens） |
| `agent_events` | Agent 事件流（thinking/tool_call/finding/...，DB 真相源） |
| `agent_checkpoints` | Agent 检查点（断点续跑） |
| `security_profile` | 项目级安全画像（auth_framework/tech_stack/...） |
| `report_templates` | 报告模板（Jinja2） |
| `llm_configs` | LLM 配置（运行时管理） |

### 关键设计

- **SQLAlchemy 2.0 异步**：`asyncpg` 协议，`AsyncSession` + `async_sessionmaker`
- **PostgreSQL ENUM 强约束**：每个状态字段是 DB 层 ENUM（`CREATE TYPE`），Python 层 `str(Enum)` + pydantic 双重校验，禁止 LLM 产出非法值入库
- **JSONB 字段**：`auth_methods` / `auth_evidence` / `evidence` / `inputs` / `outputs` 等，入库前经 `db/schemas.py` pydantic 校验
- **去重与上限**：`vulnerabilities` 表 `UNIQUE(task_id, endpoint_id, vuln_type)`，evidence 用 `dedupe_and_cap_evidence()` 去重并封顶 30 条
- **upsert SQL**：`endpoint_upsert_sql()` / `vulnerability_upsert_sql()` / `security_profile_upsert_sql()` 定义了 ON CONFLICT 逻辑

### 当前状态

- PostgreSQL 运行中，`audit` 数据库核心表已建（`sink_points` 已移除）
- 种子数据：3 个 `report_templates`
- **审计产出表（endpoints/vulnerabilities/reports/agent_events）均为空** — 持久化未接通

---

## 10. 基础设施层 — 配置/重试/熔断/运行时限

### 配置中枢 `core/config.py`

三层优先级：任务级（用户指定）> .env 环境变量 > 代码默认值。

`AgentConfig` (pydantic-settings) 管理全局配置：各角色轮数/超时、重试次数、熔断阈值、上下文压缩、并发信号量。

`compute_role_limits()` 做任务级覆盖：任务 `max_iterations` 按比例分配给各角色（main 30/recon 20/audit 15/endpoint 25/reflection 10/report 10）。

### 重试 `core/retry.py`

`with_retry(circuit.call, func, ...)`：指数退避重试，支持最大重试次数、基础延迟、最大延迟。

### 熔断 `core/circuit_breaker.py`

`CircuitBreaker`：按 key（如 `llm:openai`、`tool:code_io`）独立熔断，失败阈值/恢复超时可配。熔断打开时直接拒绝请求。

### 运行时限 `core/runtime_limits.py`

两类硬门闩（优先级高于 Agent 自主决策，LLM 无法绕过）：

1. **RuntimeLimits**：单任务级预算计数器
   - `hard_deadline` / `max_llm_calls` / `max_tool_calls` / `max_cost` / `max_endpoints`
   - 线程安全（asyncio.Lock），供 TaskScheduler 和 Agent 在检查点调用
   - 超限抛 `BudgetExceededError`，TaskScheduler 决定 stuck/failed

2. **ConcurrencyGates**：进程级信号量
   - `MAX_CONCURRENT_TASKS` / `GLOBAL_LLM_CONCURRENCY` / `GLOBAL_MCP_CONCURRENCY`
   - worker / LLMClient / tool_executor 调用前 acquire

### 上下文压缩 `core/context.py`

`ContextManager` 管理 system + history 消息列表：
- 超过 90% token_budget 触发 `compress()`
- 用 LLM 把旧历史压缩成 Markdown 摘要，保留最近 N 条完整对话
- tool_calls/tool 配对保护：截断点不能切在 assistant(tool_calls) 和 tool(result) 之间
- 压缩失败降级为裁剪到 50%

### 错误分级 `core/errors.py`

4 级错误 + 5 种恢复策略：
- `AgentError` 基类带 `recoverable` + `recovery_strategy`
- LLM 错误细分：Auth/Quota/RateLimit/ContextLength/Timeout/Connection/InvalidResponse
- Agent 层按策略分流，不一刀切 try/except

### 事件管理 `core/event_manager.py`

- DB 是事件真相源：`agent_events` 表负责历史回放、断线续传
- 实时通道（asyncio.Queue / Postgres NOTIFY）只负责降低延迟
- `sequence` 由 DB 原子递增
- thinking_token / heartbeat 不入 DB，仅实时通道
- 终结事件触发 SSE 断开

### 代码输入 `core/repo_manager.py`

- 本地路径校验（防穿越）/ Git clone / 文件树 / 索引检查
- 用原生 `subprocess` 调 git，不依赖 gitpython

### 意图解析 `core/intent.py`

从用户输入提取结构化 `AuditIntent`：仓库地址、审计模式（全量/接口）、接口范围、三属性（project_type/is_public/has_auth）、预算参数。

---

## 11. Agent 间通信机制

### 当前方式：工厂模式 + 直接调用

**没有用任何开源框架**（无 LangGraph/LangChain/CrewAI/AutoGen）。

```
MainAgent
  ├── factory(llm, tools, ...) → recon = ReconAgent(...)
  │     result = await recon.run_all()
  │     ← recon.endpoints, recon.security_profile
  │
  ├── factory(llm, tools, ...) → audit = AuditAgent(endpoints=..., ...)
  │     result = await audit.run_all()
  │     ← audit.all_findings
  │
  └── factory(llm, tools, ...) → report = ReportAgent(findings=..., ...)
        result = await report.run()
        ← ReportOutput
```

数据传递靠 **构造函数注入 + 返回值**：
- 上游结果存 MainAgent 内存（`self._endpoints` / `self._security_profile` / `self._findings`）
- 下游 Agent 通过构造函数接收（`endpoints=endpoints, security_profile=sp`）
- 没有 MessageBus、没有 AgentRegistry、没有事件驱动

`add_sub_agent_dispatch()` 只是个死循环检测器（重复调度 ≥2 次告警），不是通信机制。

### 与 DeepAudit 的对比

| 维度 | audit-system | DeepAudit |
|------|-------------|-----------|
| 编排方式 | 硬编码线性流水线 | LLM 驱动动态编排 |
| 数据传递 | 构造函数 + 返回值 | TaskHandoff 结构化协议 + MessageBus |
| Agent 间通信 | 无（数据在 MainAgent 内存流转） | MessageBus（异步队列）+ AgentRegistry |
| 开源框架 | 无 | 无 |
| 复杂度 | 低，线性流水线 | 高，支持动态子 Agent 树 |

---

## 12. 当前已知问题与改进方向

### 已修复

- **工具层重写**：从 `code_tools.py`（函数式 executor）重构为 `core/tools/` 包（AgentTool 类实例），参考 DeepAudit 的文本 ReAct 模式，工具描述注入 system prompt，Observation 作为 user 消息回传。工具现在能被 LLM 真正调用。
- **ReAct 格式问题**：`agent_base` 不再传 `tools` 给 LLM API（避免 function-calling 的 `tool_call_id` 线程问题），改为纯文本 ReAct。

### 待解决

1. **持久化未接通**：`endpoint_upsert_sql` / `vulnerability_upsert_sql` / `report_insert_sql` 定义了但从未调用，审计产出不写 DB
2. **Recon 阶段1 仍用 LLM 发现端点**：用户要求改为脚本直跑入库（gitnexus-audit 的 `export_java_apis()`），LLM 只读结果
3. **预提取跨层追踪不全**：`_local_preextractor` 只找直接 callees，不追 service→dao 链
4. **Reflection 不独立读源码**：同样的 ReAct 格式依赖，需要验证工具调用是否工作
5. **vuln_catalog 检测类型需扩充**：当前只覆盖基础 SQL 注入等类型
