# 审计系统当前有效运行链路全流程说明

> 本文只按当前运行源码链路梳理，不引用旧 `docs/`、`tests/`、`scripts/` 的结论。  
> 判断标准只有一个：从 Web/API、Worker、Executor、LangGraph 节点、`Orchestrator.dispatch_*`、各 Agent 实际调用点一路追下去，能被这条链路调用的才算“有效源码”。搜得到但当前没有调用点的代码，会单独标为“存在但未接入当前主链路”。

## 0. 先给结论

当前完整任务链路是：

```text
前端配置
  -> POST /api/tasks
  -> tasks 插入 pending
  -> TaskScheduler 领取任务
  -> graph_task_executor 创建 Orchestrator + Runtime
  -> LangGraph 节点执行
  -> GitNexus 索引/导出
  -> asset_mapping
  -> project_overview
  -> arch_audit
  -> reflection_auth
  -> audit
  -> reflection_vuln
  -> dispute_resolve / reproof
  -> report
  -> TaskScheduler 写最终状态
```

用 Mermaid 看就是：

```mermaid
flowchart TD
  U["用户在前端填写配置"] --> API["POST /api/tasks"]
  API --> T["tasks: status=pending"]
  T --> S["TaskScheduler.claim_next_task"]
  S --> E["graph_task_executor"]
  E --> G["LangGraph"]
  G --> N0["intent"]
  N0 --> N1["prepare"]
  N1 --> N2["gitnexus_index"]
  N2 --> N3["asset_mapping"]
  N3 --> N4["project_overview"]
  N4 --> N5["arch_audit"]
  N5 --> N6["reflection_auth"]
  N6 --> N7["audit"]
  N7 --> N8["reflection_vuln"]
  N8 --> N9["dispute_resolve / reproof"]
  N9 --> N10["report"]
  N10 --> DONE["Task completed / degraded / failed"]
```

当前几个容易误解的点：

1. `Orchestrator` 是调度层，不亲自审计源码。它负责创建各阶段 Agent、保存中间态、写 handoff、触发进度。
2. 旧的“全局 LLM 粗规划”不在当前有效执行链路里。`AuditAgent.run_all()` 现在只构造任务级 `audit_plan` 快照，不调用 LLM 做全局粗规划。
3. 真正“每个接口扫哪些漏洞类型”的决策在 `EndpointAuditor._run_endpoint_planning()`，每个接口一次 LLM 单次规划。
4. 用户输入 `vuln_types` 时，当前会先和 `data/vuln_catalog.json` 匹配。未知类型现在会被忽略；如果全是未知类型，audit 阶段会 `blocked:vuln_catalog`。
5. 当前漏洞初扫的 `EndpointAuditor` prompt 没有消费 `security_profile` 整体，也没有消费 `blackboard_facts`。它只拿到 endpoint 自身的 `auth_*` 字段、业务 JSON、预提取源码和本次 vuln catalog。
6. `SummaryAgent` 不是 LangGraph 独立节点。它在 `report` 阶段内部先跑，再由 `ReportAgent` 生成报告。
7. `ReportAgent` 当前主链路不调用 LLM，它读库并用 Jinja2 模板确定性渲染。

## 1. 关键表一览

| 表 | 谁写 | 写什么 | 下游怎么用 |
|---|---|---|---|
| `tasks` | Web 创建任务、Scheduler 更新状态、Audit/Summary 合并 `audit_plan` | 任务配置、状态、当前阶段、预算、用户输入 `vuln_types`、`audit_plan` | Scheduler 领取任务；Executor 构造 Runtime；Report 读取任务上下文 |
| `endpoints` | GitNexus export、AssetMappingAgent、ArchAuditAgent、Review 聚合 | 接口路径、handler、鉴权状态、鉴权证据、复审字段、终审聚合字段 | AuditAgent 调度单接口；Reflection 构造访问控制目标；Report 展示 |
| `security_profile` | ArchAuditAgent、ReflectionAgent filter 复审 | 全局鉴权框架、技术栈、全局输入/输出过滤画像、filter 复审字段 | ReflectionAuth 复审；Report 展示 |
| `vulnerabilities` | AuditAgent 持久化 EndpointAuditor findings；Review 终审回写 | 漏洞类型、等级、业务描述、proof、evidence、POC、修复建议、复审置信度、最终状态 | ReflectionVuln 复审；Report 展示 |
| `endpoint_audit_task` | AuditAgent | 每个 endpoint 的审计队列状态、attempts、error、started/finished | 断点续跑跳过已成功接口；Report 展示失败/未完成接口 |
| `agent_events` | EventManager | LLM 请求/响应、工具调用/结果、finding_new、阶段事件 | 前端 SSE 历史和实时流 |
| `llm_calls` | LLMClient | 每次 LLM 调用的模型、token、耗时、错误 | 监控、成本和调用统计 |
| `agent_runs` | Orchestrator 主运行 | 主运行开始/结束状态 | 运行记录 |
| `agent_artifacts` | 阶段服务、AuditAgent、ReportAgent | 阶段产物契约，例如 audit_plan、security_profile、report 失败原因 | 当前更多是留痕/契约，不是所有下游都主动读取 |
| `review_log` | Review 持久化 | 架构复审和漏洞终审的 append-only 留痕 | Web 展示，报告可间接体现最终态 |
| `blackboard_facts` | ArchAuditAgent 后置持久化 | 全局过滤/防护事实 | 当前主漏洞初扫不消费；部分门控函数存在但当前最终判定没有实际使用它 |
| `project_overview` | MainAgent | 项目概览、业务域、技术框架摘要 | Report 读取 |
| `interface_summary` | MainAgent | 接口粗粒度功能分类 | Report/Web 展示 |
| `dispute_case` | Dispute 模块 | 复审无法定论时的争议单、补证动作、状态 | LangGraph reproof 节点和 Report 读取 |
| `reports` | ReportAgent | 最终报告内容 | Web 下载/展示 |

## 2. 任务创建：前端到 `tasks`

### 2.1 前端配置卡

有效源码：

- `web/static/app.js` 的 `appendConfigCard()`
- `web/api/routes.py` 的 `api_create_task()`
- `web/services/task_service.py` 的 `create_task()`

前端不是只传漏洞类型。它当前提交这些字段：

| 前端字段 | 写入请求 body | 含义 |
|---|---|---|
| 仓库路径 | `repo_path` | 用户输入的本地路径或 Git 地址 |
| 仓库类型 | `repo_type` | `local` 或 `git` |
| 审计模式 | `audit_mode` | `full_project` 或 `interface` |
| 项目类型 | `project_type` | `toc` 或 `tob` |
| 部署网络 | `is_public` | 公网/内网 |
| 网关鉴权 | `gateway_auth` | `authenticated` 或 `unauthenticated` |
| 最大轮数 | `max_iterations` | Agent 角色循环上限 |
| 目标接口 | `target_interfaces` | 只在 interface 模式使用，逗号分隔 |
| 漏洞类型 | `vuln_types` | 分号或中文分号分隔，例如 `sqli；idor；xss` |
| 软超时 | `timeout_seconds` | 角色/阶段超时相关输入 |
| 硬截止 | `hard_deadline_seconds` | 任务墙钟硬截止 |
| 最大接口数 | `max_endpoints` | 发现接口过多时触发预算闸门 |
| 最大 LLM 调用 | `max_llm_calls` | 任务级 LLM 调用预算 |
| 最大工具调用 | `max_tool_calls` | 任务级工具调用预算 |
| 单接口工具上限 | `max_tool_calls_per_endpoint` | 单 endpoint 工具调用预算 |
| 成本预算 | `max_cost_cents` | LLM 成本预算 |

漏洞类型拆分逻辑在前端已经做一次：

```text
vulnTypes.split(/[;\uFF1B]+/).map(trim).filter(Boolean)
```

所以用户输入：

```text
sqli；idor;xss
```

会变成：

```json
["sqli", "idor", "xss"]
```

### 2.2 API 路由

`web/api/routes.py` 注册：

```text
POST /api/tasks -> api_create_task() -> create_task(body)
```

这个 API 不执行审计，只创建数据库任务。

### 2.3 后端入库

`web/services/task_service.py::create_task()` 做这些事：

1. 生成任务 id：`task_<timestamp>_<uuid8>`。
2. 规范化 `gateway_auth`，非法值降为 `unauthenticated`。
3. 调 `core.intent.normalize_vuln_types()` 再规范化一次漏洞类型。
4. 插入 `tasks`：

```text
status='pending'
current_phase=NULL
repo_path/repo_type/audit_mode/project_type/is_public
target_interfaces
vuln_types
gateway_auth
max_iterations/timeout_seconds/hard_deadline_seconds
max_endpoints/max_llm_calls/max_tool_calls/max_tool_calls_per_endpoint/max_cost_cents
```

这里没有 LLM，没有 Agent，也没有源码扫描。

## 3. Worker 调度：从 pending 到执行图

有效源码：

- `start.py::start_worker()`
- `core/task_scheduler.py::TaskScheduler`
- `orchestration/executor.py::graph_task_executor()`
- `orchestration/runtime.py`

### 3.1 服务启动

`python start.py` 完整模式下：

1. FastAPI 启动。
2. Lifespan 检查 DB。
3. 若允许自动迁移，执行 `ensure_database()`。
4. 调 `start_worker()`。
5. `start_worker()` 创建 `TaskScheduler(task_executor=task_executor, progress_emitter=progress_emitter)`。
6. 后台启动 `scheduler.run_worker_loop()`。

### 3.2 Scheduler 领取任务

`TaskScheduler.claim_next_task()`：

1. 从 `tasks` 里领取一条 `pending` 任务。
2. 写租约：

```text
status='preparing'
current_phase='preparing'
lease_owner=<worker_id>
lease_expires_at=<now + lease_seconds>
worker_heartbeat_at=<now>
```

3. 返回 `LeaseInfo`。

### 3.3 Scheduler 执行任务

`TaskScheduler.execute_task(task_id)`：

1. 读 `tasks` 行。
2. 从任务字段构造 `RuntimeLimits`：

```text
hard_deadline_seconds
max_llm_calls
max_tool_calls
max_tool_calls_per_endpoint
max_cost_cents
max_endpoints
```

3. 启动 heartbeat loop，持续续租。
4. 发 `task_start` 事件。
5. 调传入的 `task_executor()`。
6. 根据返回结果写最终状态：

```text
completed / degraded / failed / stuck / cancelled
```

### 3.4 `task_executor` 创建 LLM 和事件桥

`start.py` 内部的 `task_executor()`：

1. 创建任务级 `EventManager`。
2. 创建 `LLMClient`，使用当前激活 LLM 配置。
3. 设置事件回调 `_event_cb()`，让 BaseAgent/LLM 事件进入 EventManager。
4. 调 `graph_task_executor(task, runtime_limits, cancel_callback, progress_callback, llm)`。
5. 任务结束后关闭 LLM HTTP 连接池，等待未 flush 的进度事件。

## 4. Executor 和 Runtime：把任务接到 LangGraph

### 4.1 `graph_task_executor()`

有效源码：`orchestration/executor.py::graph_task_executor()`

它做这些事：

1. 创建或复用 `Orchestrator`。
2. 构造 `TaskRuntime`：

```text
task_id
llm
config
cancel_callback
progress_callback
runtime_limits
orchestrator
```

3. `attach_runtime(rt)`，让每个 LangGraph node 能用 `get_runtime(task_id)` 取运行时对象。
4. 调 `orch._start_agent_run("main")`，向 `agent_runs` 插入主运行。
5. 设置 LLM 调用上下文 `task_id`，设置 RuntimeLimits 上下文。
6. 打开 LangGraph PostgreSQL checkpointer。
7. 构造 `initial_state(task)`。
8. 执行 `run_audit(graph, state, task_id)` 或 `resume_audit()`。
9. 合并 graph state 和 `orch._result.phase_errors`。
10. 调 `evaluate_task_outcome()` 计算终态。
11. 结束 `agent_runs`。

### 4.2 Runtime 为什么不放进 Graph State

`orchestration/runtime.py` 说明了一个重要设计：

- LangGraph 的 `AuditState` 只能放可序列化数据，用于 checkpoint。
- LLMClient、工具、回调、RuntimeLimits 不能序列化。
- 所以这些对象放到进程内 registry：`attach_runtime()` / `get_runtime()` / `detach_runtime()`。

进程重启后，checkpoint 可以恢复图状态，但 Runtime 需要由 Scheduler 重新 attach。

## 5. LangGraph 当前有效节点顺序

有效源码：

- `orchestration/graph.py`
- `orchestration/nodes.py`
- `orchestration/phases.py`

默认 canonical phases：

```text
gitnexus_index
asset_mapping
project_overview
arch_audit
reflection_auth
audit
reflection_vuln
dispute_resolve
report
```

旧 phase 名兼容：

- `recon` 会展开成 `gitnexus_index + asset_mapping + project_overview + arch_audit`
- `summary` 会被忽略，因为 SummaryAgent 已并入 report 阶段内部

### 5.1 `intent`

`node_intent()`：

1. 从 Runtime 取 `Orchestrator`。
2. 调 `orch._intent_from_task(task)`。
3. 不走 LLM 意图解析，直接使用 `tasks` 里的结构化字段。
4. 写入 `orch._intent`。
5. 返回：

```text
current_phase='intent'
completed_phases=['intent']
phases=<intent.phases>
need_report=<intent.need_report>
enable_reflection=<config.enable_reflection>
```

### 5.2 `prepare`

`node_prepare()`：

1. 检查是否取消。
2. `orch._ensure_task_row(orch._intent)`，用于 CLI/测试绕过 Web 的兜底；Web 正常路径下 `tasks` 已存在。
3. `orch.prepare_repo(orch._intent)`：
   - Git 仓库：clone。
   - 本地仓库：校验路径。
   - 构建文件树摘要。
   - 构建工具集 `read_file/search_code/list_files/route_map` 等。
   - 创建 fallback tool executor。
4. 返回 `completed_phases=['preparing']`。

### 5.3 `gitnexus_index`

`node_gitnexus_index()` 调 `orch.dispatch_gitnexus_index()`。

实际阶段函数是 `orchestration/stages/recon.py::dispatch_gitnexus_index_stage()`：

1. 调 `ensure_gitnexus_index(repo_path, config)`。
2. 成功后调 `orch._export_gitnexus_endpoints(repo_info, intent)`。
3. `_export_gitnexus_endpoints()` 继续调用 `export_gitnexus_endpoints()`：
   - 导入 `export_java_apis`。
   - 导出 routes。
   - `parse_endpoints_from_route_map(routes)` 转 `EndpointData`。
   - `persist_discovery_endpoints()` 写 `endpoints` 发现字段。
   - 转 dict。
   - 把 DB id 映射回 endpoint。
   - 若是 interface 模式，过滤 `target_interfaces`。
4. 成功后 `orch._endpoints_dispatched=True`，发 `recon_done`。

失败时：

```text
index_status='failed'
require_asset_fallback=True
audit_mode_restricted=(audit_mode == 'interface')
phase_errors.gitnexus_index=<error>
```

当前实际路由注意点：

- `graph.py::_route_after_index()` 里，如果 `task.audit_mode == "interface"`，会优先返回 `arch_audit`，不会进入 `asset_mapping restricted` 分支。
- 所以 interface 模式下如果 GitNexus 导出失败，源码注释说的 restricted fallback 和当前实际路由不完全一致。这是当前有效源码里的风险点。

### 5.4 `asset_mapping`

`node_asset_mapping()` 根据 state 选择 mode：

```text
index_status == success -> completion
audit_mode_restricted -> restricted
其他 -> full_scan
```

然后调 `orch.dispatch_asset_mapping(intent, repo_info, mode=mode)`。

此阶段创建 `AssetMappingAgent`。详细见第 8 节。

### 5.5 `project_overview`

`node_project_overview()`：

1. 若 `config.enable_project_overview` 关闭、没有 LLM、或已完成，则跳过。
2. hydrate endpoints。
3. 创建 `MainAgent`。
4. 调 `MainAgent.run_project_overview(...)`。
5. `persist_project_overview()` 写：
   - `project_overview`
   - `interface_summary`
   - `endpoints.function_tag/module_tag/asset_note`

### 5.6 `arch_audit`

`node_arch_audit()`：

1. hydrate endpoints。
2. 判断是否 restricted。
3. 调 `orch.dispatch_arch_audit(intent, repo_info, restricted=restricted)`。
4. 此阶段创建 `ArchAuditAgent`。详细见第 10 节。

### 5.7 `reflection_auth`

`node_reflection_auth()`：

1. hydrate endpoints。
2. 调 `orch.dispatch_reflection_auth(orch._endpoints, orch._security_profile)`。
3. 创建 `ReflectionAgent`，对全局 auth 和 filter 做复审。
4. `persist_arch_reviews()` 写架构复审。

### 5.8 `audit`

`node_audit()`：

1. hydrate endpoints。
2. 调 `orch.dispatch_audit(orch._endpoints, orch._security_profile, orch._intent)`。
3. 创建 `AuditAgent`。
4. `AuditAgent` 再为每个接口创建 `EndpointAuditor`。
5. 如果 audit 返回 blocking error，图在 `audit` 后停止，不进入 vuln reflection/report。

### 5.9 `reflection_vuln`

`node_reflection_vuln()`：

1. 调 `orch.dispatch_reflection_vuln(orch._findings, orch._endpoints, orch._audit_plan)`。
2. 创建 `ReflectionAgent`，逐条漏洞 findings 复审，同时对无 finding 但存在访问控制风险的接口构造 `access_control` 目标。
3. 调 `persist_vuln_reviews()`：
   - 写 `review_log(stage=final_review)`。
   - 回写 `vulnerabilities` 最终状态。
   - 聚合更新 `endpoints` 终审字段。

### 5.10 `dispute_resolve` / `reproof`

如果 `config.enable_dispute_flow` 开启：

1. `node_dispute_resolve()` 调 `create_dispute_cases()`，把 `ReflectionResult.requires_dispute_case=True` 的结果写入 `dispute_case`。
2. `resolve_or_escalate()` 根据 `required_action` 分流：
   - `missing_call_chain` -> `reproof_audit`
   - `missing_auth_evidence` -> `reproof_auth`
   - 无法映射或超过轮数 -> `manual_review`
3. `node_reproof_audit()` 重新审计指定 endpoint，并再次 reflection。
4. `node_reproof_auth()` 重新做指定 endpoint 的 auth reflection。
5. 补证通过后 `close_dispute()` 写 `status='resolved'`。

### 5.11 `report`

`node_report()` 调 `orch.dispatch_report()`：

1. 先调用 `orch.dispatch_summary()`，内部创建 `SummaryAgent`。
2. 再创建 `ReportAgent`。
3. 优先 `ReportAgent.generate_from_db(task_id, templates)` 读库生成。
4. 成功后 `persist_report()` 写 `reports`。

## 6. 共同机制：BaseAgent、LLM、事件和预算

### 6.1 BaseAgent 怎么跑

有效源码：`core/agent_base.py::BaseAgent`

所有 ReAct 型 Agent 都继承它。

`BaseAgent.run(initial_prompt)` 做：

1. 把 user prompt 加入上下文。
2. 进入循环，最多 `RoleLimits.max_iterations`。
3. 每轮发 `llm_request` 事件，metadata 里带 messages、tools_count、iteration。
4. 调 `LLMClient.chat(messages, tools=tool_schemas)`。
5. 如果 LLM 返回 tool calls：
   - 发 `tool_call` 事件。
   - 调工具。
   - 发 `tool_result` 事件。
   - 把 tool result 作为 tool message 塞回上下文。
   - 下一轮继续。
6. 如果没有 tool calls，正文视为 final answer。
7. 如果连续空响应、格式错误或达到最大轮数，走强制总结兜底。

`complete_once(user_prompt)` 是单次 LLM 调用：

1. 不传工具。
2. 发 `llm_request`。
3. 调 LLM。
4. 发 `llm_response`。
5. 返回文本。

当前使用 `complete_once()` 的有效 Agent：

- `MainAgent`
- `EndpointAuditor` 的单接口规划阶段
- `SummaryAgent`

### 6.2 LLMClient 怎么入库和计预算

有效源码：`core/llm.py::LLMClient.chat()`

每次 LLM 调用：

1. 走全局 LLM 并发闸门。
2. 带 retry 和 circuit breaker。
3. 写监控。
4. best-effort 插入 `llm_calls`：

```text
task_id
agent_role
endpoint_id
model
input_tokens
output_tokens
elapsed_ms
caller
is_error
error
```

5. 调 `RuntimeLimits.record_llm_call(cost_cents=...)`，超过任务级 LLM 次数或成本会抛 `BudgetExceededError(per_endpoint=False)`。

### 6.3 工具调用怎么计预算

`BaseAgent._execute_tool()` 在执行工具前调用 `_charge_tool_budget()`：

1. 从上下文取 `RuntimeLimits`。
2. 如果当前有 endpoint_id，就按单接口计数。
3. 超过任务级工具数：`BudgetExceededError(per_endpoint=False)`，任务最终 stuck。
4. 超过单接口工具数：`BudgetExceededError(per_endpoint=True)`，理论上应让该 endpoint 失败而不是整任务 stuck。

### 6.4 事件怎么入库

有效源码：

- `start.py` 设置 event callback。
- `core/event_manager.py::PgEventDBOps`

事件流程：

```text
BaseAgent / LLM monitor emit_event()
  -> start.py 的 _event_cb
  -> EventManager.emit()
  -> tasks.event_sequence + 1
  -> insert agent_events
  -> SSE queue 推送给前端
```

`agent_events` 里保存：

```text
sequence
event_type
agent_name
phase
message
metadata
tool_name
finding_id
target_type
target_id
tokens_used
```

## 7. Orchestrator：调度层，不亲自审计

有效源码：`orchestration/orchestrator.py::Orchestrator`

### 7.1 谁创建它

`graph_task_executor()` 创建：

```text
Orchestrator(llm, task_id, cancel_callback, progress_callback)
```

### 7.2 它保存哪些中间态

```text
_intent
_repo_info
_endpoints
_security_profile
_audit_plan
_findings
_reflection_auth
_reflection_vuln
_open_disputes
_report
_vuln_summary
_chain_attack_analysis
_summary_struct
_handoffs
_sub_agents
_preextracted_sources
```

### 7.3 它做哪些真实调度

| 方法 | 图节点调用 | 创建/调度什么 |
|---|---|---|
| `dispatch_gitnexus_index()` | `node_gitnexus_index` | 不创建 Agent，调用 GitNexus 索引和导出 |
| `dispatch_asset_mapping()` | `node_asset_mapping` | 创建 `AssetMappingAgent` |
| `dispatch_arch_audit()` | `node_arch_audit` | 创建 `ArchAuditAgent` |
| `dispatch_reflection_auth()` | `node_reflection_auth` | 创建 `ReflectionAgent` |
| `dispatch_audit()` | `node_audit` | 创建 `AuditAgent` |
| `dispatch_reflection_vuln()` | `node_reflection_vuln` | 创建 `ReflectionAgent` |
| `reproof_endpoints()` | `node_reproof_audit` | 重新创建 `AuditAgent` 审计子集 endpoint |
| `reproof_auth()` | `node_reproof_auth` | 创建 `ReflectionAgent` 复验鉴权 |
| `dispatch_summary()` | `dispatch_report_stage` 内部 | 创建 `SummaryAgent` |
| `dispatch_report()` | `node_report` | 创建 `ReportAgent` |

### 7.4 重复调度保护

`BaseAgent.add_sub_agent_dispatch(agent_name)` 用 `_sub_agent_history` 记录。某个子 Agent 名重复超过阈值会返回 True，阶段函数就会跳过或复用已有结果。

## 8. AssetMappingAgent：接口发现和补漏

有效源码：

- `orchestration/stages/recon.py::dispatch_asset_mapping_stage()`
- `agents/asset_mapping_agent.py`
- `agents/recon_common.py`

### 8.1 谁创建它

`dispatch_asset_mapping_stage()` 调：

```text
asset = orch._make_asset_agent(intent, repo_info, existing_endpoints=existing)
```

底层默认工厂：

```text
AssetMappingAgent(llm, task_id, repo_path, repo_name, tool_executor, tools, task_attrs, existing_endpoints)
```

### 8.2 什么时候运行

LangGraph 的 `asset_mapping` 节点运行。

运行 mode 由索引状态决定：

| mode | 什么时候 | 行为 |
|---|---|---|
| `completion` | GitNexus 索引和导出成功后 | 以已有接口为基准，用 route_map/LLM 补漏 |
| `restricted` | 设计上用于 interface + 索引失败 | 全量发现后过滤 target_interfaces；但当前图路由可能跳过它 |
| `full_scan` | 普通兜底 | GitNexus/route_map/LLM 全量发现 |

### 8.3 System Prompt

`AssetMappingAgent.__init__()` 写入 system：

```text
你是白盒代码审计流水线的资产测绘 Agent。
职责:发现全部 HTTP 接口入口(Spring + 非 Spring),补漏入库。
你不做鉴权判定,也不做输入/输出过滤画像。

工具有 read_file / search_code / list_files,用于 LLM 辅助发现非 Spring 入口。
所有 path / file_path / start_line 必须来自真实读取的源码,禁止编造。
```

### 8.4 确定性扫描

`_full_tool_discovery()` 顺序：

1. `_discover_via_gitnexus()`
   - 如果 GitNexus export 可用，导入 `export_java_apis` 导出 routes。
2. 如果 GitNexus 不可用，走 `_discover_via_route_map()`
   - 调工具 `route_map.execute()`。
   - 发 `tool_call/tool_result/tool_error` 事件。
3. `parse_endpoints_from_route_map(routes)` 解析成 `EndpointData`。
4. 再进入 LLM 补扫。

### 8.5 LLM 补扫 Prompt

`build_llm_discovery_prompt(existing)` 构造用户 prompt：

```text
## 资产测绘 — LLM 辅助接口发现
你是接口发现专员。route_map 已扫描 Spring 注解路由,你的任务是补扫非 Spring 入口。

扫描目标:
- Servlet: web.xml <servlet-mapping>、@WebServlet
- Struts: struts.xml action mapping、继承 ActionSupport 的类
- JAX-RS: @Path + @GET/@POST 等
- 老式 WebService: @WebService、@WebMethod

纪律:
- 只输出真实读到源码的入口,禁止凭框架名臆造 path。
- 读不到源码的条目不要输出。
- 与已有接口重复的不要输出。

已有接口:
- METHOD path

输出 JSON 数组:
[
  {
    "path": "/servlet/foo",
    "method": "GET",
    "controller": "FooServlet",
    "function": "doGet",
    "file_path": "FooServlet.java",
    "start_line": 10
  }
]

只输出 JSON 数组作为 Final Answer,不要额外解释。
```

这个 prompt 是 ReAct 方式跑，LLM 可以调工具读源码。

### 8.6 输出解析

`parse_endpoints_from_route_map()` 接受 list，每项取：

```text
path/url
method/http_method
controller/class/controller_class
function/function_name/method_name
file_path/filePath/file
start_line/startLine/line
end_line/endLine
description
security_annotations
```

非法或缺 path 的条目丢弃。

### 8.7 入库

`persist_discovery_endpoints()` 写 `endpoints` 发现字段：

```text
task_id
http_method
path
controller
function_name
file_path
start_line
end_line
description
security_annotations
```

冲突键：

```text
UNIQUE(task_id, http_method, path)
```

注意：资产测绘专用 upsert 不覆盖 `auth_*` 字段。

### 8.8 Handoff

阶段结束写 `orch._handoffs["recon"]`，内容包括：

```text
from_phase='asset_mapping'
to_phase='arch_audit'
summary='资产测绘完成: N 个接口'
artifact_refs=[endpoint_collection/default]
context_data.endpoint_count=N
known_gaps=[失败信息]
next_action='continue' 或 'manual_review'
```

## 9. MainAgent：项目概览和接口粗分类

有效源码：

- `orchestration/nodes.py::node_project_overview()`
- `agents/main_agent.py`

### 9.1 谁创建它

`node_project_overview()` 直接创建：

```text
MainAgent(llm=rt.llm, task_id=task_id, config=...)
```

### 9.2 什么时候运行

资产测绘后、架构审计前。必须满足：

```text
rt.llm 存在
config.enable_project_overview 开启
state.overview_done 不是 true
endpoints 非空
```

### 9.3 System Prompt

```text
你是白盒代码审计流水线的认知主 Agent(MainAgent)。
职责:在资产测绘之后产出项目概览 + 接口粗粒度功能分类,为后续 Agent 提供全局业务背景。
工作纪律:
1. 只依据给定的目录结构、接口清单、安全画像归纳,不臆测、不夸大、不编造。
2. 功能分类保持粗粒度(3~8 大类),endpoint_ids 只能引用给定清单中真实存在的 id。
3. 你不负责漏洞判定与结论冲突仲裁;不确定就省略。
4. 输出必须是单个 JSON 对象,字段名固定,不带任何额外解释。
```

### 9.4 User Prompt 结构

`build_overview_prompt()` 给 LLM：

```text
# 角色
你是白盒代码审计流水线中的「认知主 Agent」...

# 目标
1. 判断项目类型、主要模块、技术框架、业务领域,并写 summary。
2. 把接口按粗粒度业务功能归类。

# 判定方法
- 技术框架看目录结构、包名、安全画像技术栈。
- 业务域看 controller 命名、路由路径语义、模块名。
- 功能分类按路径前缀和 controller 归属。

# 硬约束
- endpoint_ids 只能引用给定接口清单。
- 分类控制在 3~8 个大类。
- 不做漏洞判断。
- 不确定就省略。
- 严格只输出 JSON。

## 仓库
## 目录结构摘要
## GitNexus 索引
## 安全画像(技术栈)
## 接口清单

# 输出 Schema
{
  "project_type_desc": "...",
  "main_modules": ["用户模块"],
  "tech_frameworks": ["Spring Boot"],
  "business_domain": "...",
  "summary": "...",
  "function_summaries": [
    {
      "function_tag": "用户管理",
      "module_tag": "user",
      "endpoint_ids": [1,2],
      "description": "..."
    }
  ]
}
```

它用 `complete_once()`，不带工具。

### 9.5 输出解析

`parse_overview_result()`：

1. JSON 解析失败时正则抽取第一个 `{...}`。
2. `endpoint_ids` 必须在真实 endpoint id 集合中。
3. 没有合法 endpoint id 的分类丢弃。
4. 构造 `endpoint_tags`：

```text
endpoint_id -> function_tag/module_tag/asset_note
```

### 9.6 入库

`persist_project_overview()` 写：

1. `project_overview`：

```text
task_id
project_type_desc
main_modules
tech_frameworks
business_domain
summary
```

2. `interface_summary`：

```text
task_id
function_tag
module_tag
endpoint_ids
description
```

3. `endpoints` 标签：

```text
function_tag
module_tag
asset_note
```

入库失败不阻断主流程。

## 10. ArchAuditAgent：全局鉴权、接口鉴权、过滤画像

有效源码：

- `orchestration/stages/recon.py::dispatch_arch_audit_stage()`
- `agents/arch_audit_agent.py`
- `agents/auth_rule_engine.py`
- `agents/recon_common.py`

### 10.1 谁创建它

`dispatch_arch_audit_stage()`：

```text
arch = orch._make_arch_agent(intent, repo_info)
```

默认构造：

```text
ArchAuditAgent(
  llm,
  task_id,
  repo_path,
  repo_name,
  tool_executor,
  tools,
  task_attrs,
  preextracted_sources
)
```

### 10.2 什么时候运行

`arch_audit` 图节点。输入 endpoints 来自：

- GitNexus export 成功后的 endpoints
- 或 AssetMappingAgent 发现后的 endpoints
- 或续跑时从 DB hydrate 的 endpoints

### 10.3 System Prompt

```text
你是白盒代码审计流水线的架构审计 Agent。
职责:顶层鉴权判定 + 全局输入/输出过滤画像。
阶段2 架构审计: 2a 全局鉴权机制扫描 → 2b 逐接口鉴权判定 → 3 全局过滤画像。

你有工具(read_file/search_code/list_files)可主动读源码取证。核心工作纪律:
1. 区分「组件存在」与「组件对当前接口真实生效」——只有读到注册 + 覆盖证据才算生效。
2. 反漏报优先: 拿不准鉴权是否覆盖时标 false,绝不乐观假设为已鉴权、已防护。
3. 全局过滤结论会进黑板供复审降级门控,误判为 global 生效会放过真实漏洞,故 coverage 宁窄勿宽。
4. 所有 evidence / file_path / line 必须来自真实读取的源码,禁止编造;索引缺失时如实标不可判定。
5. 每个阶段的结论都以单个 JSON 作为 Final Answer,字段名固定。
```

### 10.4 Phase 2a：全局鉴权机制扫描

函数：`build_auth_scan_prompt()`

Prompt 结构：

```text
## 架构审计 — 阶段2a 全局鉴权机制扫描

目标:
识别项目顶层全局鉴权体系，搞清楚这个项目用什么拦住未授权请求。

审计方法:
1. 定位鉴权组件:
   Spring Security / Shiro / 自研 Filter / HandlerInterceptor / AOP / JWT / Session
2. 读注册与配置:
   是否真正注册生效、URL pattern 覆盖范围、放行白名单
3. 区分存在与生效:
   仅有依赖或类不等于生效

反漏报纪律:
- permitAll / anon 是合法放行，但意味着该范围无鉴权。
- 只有明确证据才写 is_effective=true。

多机制硬约束:
- 多个 Filter / 拦截器 / AOP / 注解 / 网关 / Session 必须逐条列全。

生效硬约束:
- is_effective=true 必须同时满足注册、覆盖范围明确、无放行绕过。
- location/source_code 缺失不得 true。

注解识别:
- auth_annotations
- method_security_enabled

URL 覆盖规则:
- protect_patterns / whitelist_patterns
- 支持 {"method":"GET","path":"/api/**"}

接口列表
任务属性 project_type/is_public

输出 JSON:
{
  "auth_framework": "...",
  "auth_mechanism": "...",
  "method_security_enabled": true,
  "auth_methods_found": [
    {
      "type": "filter|interceptor|aop|annotation|gateway",
      "location": "文件路径:行号",
      "source_code": "关键源码片段",
      "evidence": "为何判定生效/不生效",
      "coverage": "global|endpoint",
      "is_effective": true,
      "conclusion": "..."
    }
  ],
  "auth_annotations": [
    {
      "annotation_names": ["RequireLogin"],
      "enforced_by": "AOP LoginAspect",
      "is_effective": true,
      "ineffective_reason": "",
      "evidence": {"file":"LoginAspect.java","line":20}
    }
  ],
  "url_coverage": [
    {
      "mechanism": "SpringSecurity-JWT",
      "protect_patterns": [{"method":"GET","path":"/api/**"}],
      "whitelist_patterns": [{"method":"GET","path":"/api/login"}],
      "is_effective": true,
      "evidence": {"file":"SecurityConfig.java","line":42}
    }
  ],
  "summary": "..."
}
```

运行方式：`super().run(prompt)`，是 ReAct，可调工具。

解析：`_extract_json()` 抽 JSON dict，保存为 `self.auth_scan`。

### 10.5 Phase 2b：接口级鉴权判定

执行入口：`run_phase2b_endpoint_auth()`

它先看 `config.auth_rule_engine_enabled`：

#### 10.5.1 规则引擎

`_apply_rule_engine()`：

1. 从 phase2a 的 `auth_scan` 构造 inventory。
2. 对每个 endpoint 的 path/method/security_annotations 调 `classify_endpoints()`。
3. 确定性结论直接写回 endpoint：

```text
auth_status
auth_type
auth_methods
auth_evidence
```

4. 返回不确定的 endpoint 子集。

如果规则引擎能确定全部接口，就不调用 LLM 2b。

#### 10.5.2 LLM 2b Prompt

如果还有不确定接口，按 controller 分组，每批最多 30 个，调用 `_build_endpoint_auth_prompt(batch)`。

Prompt 结构：

```text
## 架构审计 — 阶段2b 接口级鉴权判定

依据阶段2a 得出的全局鉴权机制，逐个接口判定真实鉴权状态。
核心问题:
不是项目有没有鉴权，而是这个具体接口、这个 HTTP method、这个路径是否真的被鉴权覆盖。

判定方法:
- URL pattern / method 是否命中全局拦截规则，是否落在放行白名单。
- 接口是否有方法级/类级鉴权注解，且有实际处理逻辑。
- 注意默认放行、permitAll、多模块过滤器链缺失。

auth_status 两态:
- auth: 确有生效鉴权覆盖该接口。
- unauth: 无鉴权保护，包括 permitAll、白名单、证据不足。

反漏报纪律:
- 没有读到真实覆盖证据，一律标 unauth。
- auth_evidence file_path/line 必须真实。

auth_description 展示要求:
- 一句话，10~30 中文字符。
- 写清楚校验方式。

全局鉴权框架
接口列表

输出 JSON 数组:
[
  {
    "path": "/api/x",
    "method": "GET",
    "auth_status": "auth|unauth",
    "auth_description": "校验登录态 Session",
    "auth_type": "JWT|Session|注解|无",
    "auth_methods": [{"type":"...","location":"文件:行号"}],
    "auth_evidence": {
      "rule": "命中的规则",
      "annotation": "接口注解",
      "file_path": "...",
      "line": 1
    }
  }
]
```

解析：`parse_auth_results()`。

合并：`merge_auth_into_endpoints()` 按 `(method,path)` 回写。

### 10.6 Phase 3：全局输入/输出过滤画像

函数：`build_phase3_prompt()`

Prompt 结构：

```text
## 架构审计 — 阶段3 全局输入/输出过滤画像

识别项目顶层全局输入/输出防护机制。
这些结论会作为防护线索写入黑板。

审计方法:
1. 输入过滤:
   Filter / @ControllerAdvice / HandlerInterceptor / XSS 过滤器 / SQL 关键字拦截 / WAF 类组件
2. 输出过滤:
   ResponseBodyAdvice / 模板自动转义 / 脱敏组件
3. 判定 coverage 和是否真正生效。

反漏报纪律:
- has_global_input_filter / has_global_output_filter 只有注册生效 + 覆盖全项目才 true。
- coverage 不确定时禁止夸大为 global。
- 防护只是线索，不代表接口安全。
- 绕过路径必须写明。

输出 JSON:
{
  "auth_framework": "...",
  "auth_mechanism": "...",
  "tech_stack": ["Spring Boot","MyBatis"],
  "has_global_input_filter": true,
  "has_global_output_filter": true,
  "input_filter_conclusion": {
    "component": "...",
    "file_path": "文件:行号",
    "coverage": "global|部分路径",
    "evidence": "注册与覆盖证据"
  },
  "output_filter_conclusion": {...},
  "summary": "..."
}
```

解析：`parse_security_profile()`。

如果 Phase 3 失败，代码会降级创建只含鉴权框架的 `SecurityProfileData`。

### 10.7 入库

ArchAuditAgent 完成后：

1. `persist_endpoints()` 写 `endpoints` 全量字段，包括鉴权：

```text
auth_status
auth_type
auth_methods
auth_evidence
inputs
outputs
security_annotations
```

2. `persist_security_profile()` upsert `security_profile`：

```text
auth_framework
auth_mechanism
tech_stack
has_global_input_filter
has_global_output_filter
input_filter_conclusion
output_filter_conclusion
summary
auth_methods
```

3. `dispatch_arch_audit_stage()` 调 `persist_filter_blackboard_facts()`，把全局 input/output filter 写 `blackboard_facts`。

4. 写 `agent_artifacts`：

```text
phase='arch_audit'
agent='arch_audit'
artifact_type='security_profile'
artifact_key='default'
status='success|partial|failed'
result_json.has_security_profile
result_json.auth_framework
result_json.endpoint_count
```

### 10.8 Handoff

`orch._handoffs["arch"]`：

```text
from_phase='arch_audit'
to_phase='reflection_auth'
summary='架构审计完成: security_profile=有/无'
artifact_refs=[security_profile/default]
context_data.has_security_profile
context_data.auth_framework
known_gaps=[arch_audit error]
```

## 11. ReflectionAgent：架构复审、漏洞终审、访问控制复审

有效源码：

- `orchestration/stages/reflection.py`
- `agents/reflection_agent.py`
- `orchestration/support/reflection_targets.py`
- `orchestration/review.py`
- `orchestration/review_support/decision.py`

### 11.1 谁创建它

`Orchestrator._make_reflection_agent()`：

```text
ReflectionAgent(llm, tool_executor, tools, config, cancel_callback)
```

每个阶段新建，避免上下文污染。

`reflect_batch()` 内部还会 `_spawn_child()`，给每个 target 复制一个独立上下文的复审子 Agent。

### 11.2 什么时候运行

| 阶段 | 调用点 | 目标 |
|---|---|---|
| `reflection_auth` | arch_audit 后 | 全局鉴权、全局过滤画像 |
| `reflection_vuln` | audit 后 | 每条漏洞 finding、访问控制风险 |
| `reproof_auth` | 争议补证 | 指定 endpoint 鉴权复验 |
| reproof 后漏洞复审 | 争议补证 | 指定 endpoint 新 findings 复审 |

### 11.3 System Prompt

```text
你是白盒代码审计流水线的独立复审 / 反思审计员(复审 Agent)。
你的职责是对其他 Agent 的结论(鉴权、全局过滤、漏洞、访问控制风险)做独立二次验证。

你在 ReAct 循环中工作:先 Thought 规划验证点,再调工具(read_file/search_code/list_files)独立读源码取证,再据真实观测下结论。

关键原则:
1. 独立取证:自己调工具读源码,不依赖原 Agent 喂的预提取上下文。
2. 中立:不预设原结论对错。
3. 只产出结构化 agree/disagree 反馈，不直接覆盖原结论。
4. evidence_grade 必须据实声明，只有完整证据链才写 complete。
5. 反漏报优先，证据不足以推翻原漏洞结论时，标 insufficient_evidence 或低 grade。
6. 无法独立定论时，置 requires_dispute_case=true 并给 required_action。
7. 只输出固定字段 JSON。
```

### 11.4 Auth 复审 Prompt

目标由 `build_auth_reflection_targets()` 构造。当前主链路不是逐接口 auth 复审，而是全局 auth 复审：

```text
target_type='auth'
target_id='global_auth'
original_conclusion={
  auth_framework,
  auth_mechanism,
  auth_methods,
  endpoint_count
}
```

Prompt 结构：

```text
你是独立复审审计员。这是对项目全局鉴权结论的架构后复审。
只校验架构审计 Agent 识别的全局鉴权体系是否正确，不逐接口审查。

待验证结论:
- auth_framework
- auth_mechanism
- endpoint_count
- auth_methods_found / auth_annotations / url_coverage / method_security_enabled

任务:
1. 独立定位鉴权组件并读取配置源码。
2. 逐条验证 auth_methods_found。
3. 验证 url_coverage。
4. 验证 auth_annotations。
5. 验证 method_security_enabled。
6. 检查遗漏的并行鉴权链路。

反漏报纪律:
- 组件存在不等于生效。
- permitAll/anon 要如实反映。
- 拿不准则 insufficient_evidence。

输出 JSON:
{
  "conclusion": "agree|disagree|insufficient_evidence",
  "evidence": [{"tool":"...","query":"...","finding":"..."}],
  "suggestion": "...",
  "evidence_grade": "complete|partial|weak",
  "auth_effective": true,
  "has_bypass_path": false
}
```

### 11.5 Filter 复审 Prompt

目标：

```text
target_type='filter'
target_id='security_profile'
original_conclusion=<security_profile>
```

Prompt 结构：

```text
这是对项目级全局输入/输出过滤结论的架构后复审。
这些结论会作为防护事实写入黑板，因此必须严谨。

待验证:
- has_global_input_filter
- has_global_output_filter
- input_filter_conclusion
- output_filter_conclusion
- tech_stack

任务:
1. 独立验证全局过滤组件的存在、注册和真实覆盖范围。
2. 核实 global 覆盖是否真的全局，有无绕过。
3. 产出结论。

输出 JSON:
{
  "conclusion": "agree|disagree",
  "evidence": [...],
  "suggestion": "真实覆盖范围",
  "evidence_grade": "complete|partial|weak",
  "filter_effective": true
}
```

### 11.6 Vuln 复审 Prompt

每条 finding 构造一个目标：

```text
target_type='vuln'
target_id=<idx>
endpoint_id=<endpoint_id>
original_conclusion={
  method,
  path,
  vuln_type,
  vuln_name,
  severity,
  status,
  business_description,
  description,
  proof,
  exploit_conditions,
  poc,
  fix_suggestion,
  evidence_summary
}
```

Prompt 结构：

```text
这是对某漏洞发现的漏洞后终审。

待验证:
- 接口 METHOD PATH
- vuln_type
- severity
- evidence_summary

审计计划:
<audit_plan JSON>

任务:
1. 独立追踪污点链 source -> sink。
2. 判定漏洞是否真实。
3. 判定是否有遗漏 sanitizer。
4. 判定 severity 是否合理。

结论:
- agree
- disagree_false_positive
- disagree_severity
- disagree_missed
- insufficient_evidence

注意:
- 独立读源码。
- MyBatis #{} 安全，${} 危险。
- 证据不足时不要轻易判误报。

输出 JSON:
{
  "conclusion": "...",
  "evidence": [...],
  "suggestion": "...",
  "suggested_severity": "high|medium|low|critical",
  "evidence_grade": "complete|partial|weak",
  "has_bypass_path": false,
  "requires_dispute_case": false,
  "conflict_type": "",
  "missing_evidence": [],
  "required_action": ""
}
```

这个 prompt 后面还追加置信度 schema：

```text
review_verdict: confirmed | false_positive | severity_adjusted
tp_confidence: 0-100
fp_confidence: 0-100
false_positive_reason:
  claim_mismatch
  no_attacker_controlled_source
  dataflow_not_proven
  safe_sink
  effective_protection
  unreachable_endpoint
  insufficient_evidence_to_report
metric_scores:
  claim_accuracy
  source_controllability
  dataflow_integrity
  sink_danger
  protection_analysis
  triggerability
  impact_severity
  evidence_quality
core_gates:
  has_source
  has_sink
  has_complete_flow
  has_effective_protection
  is_triggerable
```

### 11.7 Access Control 复审 Prompt

如果某个 endpoint 没有 finding，但满足：

```text
auth_status == unauth
或 auth_effective is False
或 auth_bypass_risk is True
```

`build_vuln_reflection_targets()` 会额外构造：

```text
vuln_type='access_control'
severity='critical' 或 'high'
```

Prompt 结构：

```text
这是对某接口访问控制风险的漏洞后终审。
背景:该接口本轮未扫出注入类漏洞，但存在无鉴权/鉴权无效/可绕过/公网可达迹象。

任务:
1. 读源码确认该接口真实访问控制状态。
2. 判定访问控制风险是否真实。
3. 结合公网可达性 + 业务属性给最终风险等级。
4. 证据不足以证明已鉴权且有效时，不得判 false_positive。

输出 JSON:
{
  "conclusion": "agree|disagree_false_positive|disagree_severity|insufficient_evidence",
  "evidence": [...],
  "suggestion": "...",
  "suggested_severity": "...",
  "evidence_grade": "complete|partial|weak",
  "has_bypass_path": false,
  "requires_dispute_case": false,
  "conflict_type": "",
  "missing_evidence": [],
  "required_action": ""
}
```

### 11.8 输出解析

`parse_reflection_result()`：

1. JSON 解析失败时正则抽 `{...}`。
2. `conclusion` 不合法则降为 `agree`。
3. `evidence_grade` 只允许合法等级，否则变 weak。
4. 规范化：

```text
requires_dispute_case
conflict_type
missing_evidence
required_action
review_verdict
tp_confidence
fp_confidence
false_positive_reason
confidence_breakdown
```

### 11.9 架构复审入库

`persist_arch_reviews(task_id, results)`：

1. 对 `auth`：
   - 全局 auth 目标没有 endpoint_id，只写 `review_log`。
   - reproof_auth 的逐接口目标会更新 `endpoints`：

```text
auth_review_status
auth_effective
auth_bypass_risk
auth_review_reason
auth_review_evidence
auth_review_evidence_grade
auth_reflection_status
auth_reflection_feedback
has_quality_issue
```

2. 对 `filter` 更新 `security_profile`：

```text
filter_review_status
filter_effective
filter_scope
filter_review_reason
filter_review_evidence
filter_review_evidence_grade
reflection_status
reflection_feedback
```

3. 每条都写 `review_log(stage='arch_review')`。

### 11.10 漏洞终审入库

`node_reflection_vuln()` 调 `persist_vuln_reviews()`：

1. 先加载 `blackboard_facts`。
2. 对每个 `ReflectionResult` 调 `decide_vuln_review(result, blackboard)`。
3. 当前真实源码里，`decide_vuln_review()` 第一行是：

```text
_ = blackboard
```

也就是说：虽然传了 blackboard，但当前最终判定没有实际使用 blackboard 命中结果。真实判定主要依据：

```text
conclusion
review_verdict
tp_confidence
fp_confidence
evidence_grade
vuln_type 对应 threshold
suggested_severity
false_positive_reason
```

4. 写 `review_log(stage='final_review')`。
5. 如果找到对应 `vulnerabilities` 行，回写：

```text
evidence_grade
reflection_status='confirmed'
reflection_verdict
risk_adjustment_evidence
risk_adjustment_reason
tp_confidence
fp_confidence
false_positive_reason
confidence_breakdown
quality_issue_flag
quality_issue_reason
status
final_severity
original_severity
```

6. 聚合 endpoint 最终态：

```text
max_final_risk_level
has_confirmed_vulnerability
has_sensitive_data_leak
has_access_control_risk
has_quality_issue
final_review_status
final_review_summary
```

### 11.11 当前黑板真实接入状态

当前有效写入：

- `arch_audit` 后 `persist_filter_blackboard_facts()` 会写 `blackboard_facts`。

当前未形成闭环：

- `AuditAgent` / `EndpointAuditor` 初扫 prompt 不消费 `blackboard_facts`。
- `persist_protection_clues()` 存在，但当前主链路没有调用点。
- `orchestration.blackboard.evaluate_downgrade()` 存在，但当前 `decide_vuln_review()` 没有用它。

所以文档不能写成“黑板已经在漏洞终审里严格门控降级”。当前真实行为是：黑板表会写，展示/未来门控可用，但最终漏洞判定主要看 ReflectionAgent 输出的置信度和阈值。

## 12. AuditAgent：漏洞审计编排层

有效源码：

- `orchestration/stages/audit.py`
- `agents/audit_agent.py`
- `agents/endpoint_auditor.py`

### 12.1 谁创建它

`dispatch_audit_stage()`：

```text
audit = _make_audit_agent(orch, endpoints=endpoints, task_attrs=_task_attrs_from_intent(intent))
```

`_make_audit_agent()` 传入：

```text
llm
task_id
endpoints
vuln_catalog=_vuln_catalog(task_attrs.vuln_types)
task_attrs
gitnexus_preextractor=orch._gitnexus_preextractor
tool_executor
tools
repo_path
config
cancel_callback
```

注意：`dispatch_audit_stage()` 收到 `security_profile` 参数，但 `_make_audit_agent()` 没有把它传给 `AuditAgent`。`AuditAgent.__init__(**kwargs)` 里也明确忽略旧调用方可能传来的 `security_profile / blackboard_hints / tech_stack` 等。

### 12.2 System Prompt

```text
你是白盒代码审计流水线的漏洞审计编排 Agent。
职责: 为每个接口派生 Endpoint Sub-Agent,受控并发执行 source-to-sink 审计。
类型裁剪在 Endpoint Sub-Agent 内按接口完成;编排层传递任务级漏洞目录与业务 JSON。
```

当前主链路里 `AuditAgent` 自己不调用 `super().run()`，所以这个 system prompt 基本不触发 LLM。真正生效的审计 prompt 在 `EndpointAuditor`。

### 12.3 漏洞目录构造

`orchestration/stages/audit.py::_vuln_catalog(vuln_types)`：

1. `get_catalog()` 读 `data/vuln_catalog.json`。
2. 如果用户没有传 `vuln_types`：使用完整 catalog。
3. 如果用户传了 `vuln_types`：
   - 按 id 精确匹配。
   - 再按小写 id 匹配，支持 `SQLI` -> `sqli`。
   - 去重。
   - 未知 id 记录 warning，然后忽略。
4. 返回每项只有：

```json
{
  "id": "sqli",
  "name": "SQL Injection",
  "severity_default": "high"
}
```

当前不传 catalog 的 `description/check_hints/category/maturity` 给 EndpointAuditor。

### 12.4 用户输入漏洞类型的当前真实行为

| 用户输入 | 当前 catalog | 后果 |
|---|---|---|
| 空 | 完整 `data/vuln_catalog.json` | 默认扫全部目录 |
| `sqli；idor` | 只保留 sqli、idor | 每个 EndpointAuditor 只能从这两个里规划 |
| `SQLI；IDOR` | 匹配成 canonical `sqli`、`idor` | 正常 |
| `my_custom_type` 且目录没有 | 被忽略 | 如果没有其他合法类型，catalog 为空 |
| 全是未知类型 | `[]` | `AuditAgent.run_all()` 阻断，`blocked:vuln_catalog` |

如果要实现“用户输入不存在也要进入提示词，由调度构造本次 catalog”，需要改 `_vuln_catalog()`：用户有输入时不要只过滤已有目录，而是把用户输入直接构造成本次 catalog entry，让 `AuditAgent` 和 `EndpointAuditor` 都只认这个“本次 catalog”。当前代码还没这么做。

### 12.5 `AuditAgent.run_all()`

执行顺序：

1. 检查取消。
2. 如果 `self.vuln_catalog` 为空：
   - upsert `agent_artifacts`：

```text
phase='audit'
agent='audit'
artifact_type='audit_plan'
artifact_key='global'
status='blocked'
errors=[vuln_catalog_empty]
next_action='manual_review'
```

   - 返回：

```text
success=False
termination_reason='blocked:vuln_catalog'
error='audit blocked: vuln_catalog is empty'
```

3. 如果 catalog 非空，构造任务级 `audit_plan`。

### 12.6 任务级 `audit_plan`

函数：`build_task_scope_plan(vuln_catalog)`

它不调用 LLM，只把本次 catalog 镜像成：

```json
{
  "selected_types": ["sqli", "idor"],
  "skipped_types": [],
  "priority": {
    "sqli": "high",
    "idor": "medium"
  },
  "rationale": "任务级漏洞目录(调度层构造);逐接口类型选择在 EndpointAuditor 完成"
}
```

入库：

1. `persist_audit_plan()` 合并写 `tasks.audit_plan`：

```text
selected_types
skipped_types
priority
rationale
planning_status
```

2. upsert `agent_artifacts`：

```text
phase='audit'
agent='audit'
artifact_type='audit_plan'
artifact_key='global'
status='success'
result_json={"audit_plan": plan}
consumable_by=["endpoint_auditor","reflection_vuln","report"]
```

注意：这个 `audit_plan` 不是旧的全局 LLM 粗规划。它只是“本次任务允许的漏洞类型目录快照”。

### 12.7 endpoint 队列

`run_per_endpoint()`：

1. 取得 endpoints：
   - 优先用构造时传入的 `self._endpoints`。
   - 如果没有，就从 DB `load_endpoints(task_id)` 读。
2. 把每个 endpoint 插入 `endpoint_audit_task`：

```text
task_id
endpoint_id
status='pending'
```

`ON CONFLICT DO NOTHING`，用于断点续跑。

3. 读取已成功的 endpoint：

```text
SELECT endpoint_id FROM endpoint_audit_task WHERE status='success'
```

4. 调 `run_sub_agents(endpoint_ids, _worker, skip_done=done_ids)`。

### 12.8 单 endpoint worker

每个 endpoint：

1. `_eat_mark(eid, "running", inc_attempt=True)`：

```text
status='running'
attempts=attempts+1
started_at=NOW()
updated_at=NOW()
```

2. 设置 LLM 调用上下文：

```text
task_id=<task_id>
endpoint_id=<eid>
```

3. 调 `_audit_single_endpoint(ep, self.vuln_catalog)`。
4. 成功后 `_persist_endpoint_findings()` 写漏洞。
5. `_eat_mark(eid, "success")`。
6. 异常后 `_eat_mark(eid, "failed", error=...)`。

单接口失败不会阻断其他接口。`run_sub_agents()` 收集每个 endpoint 的结果。

### 12.9 预提取源码

`_audit_single_endpoint()`：

1. 如果有 `gitnexus_preextractor`，调用 `orch._gitnexus_preextractor(endpoint)`。
2. `orch._gitnexus_preextractor()` 优先走 GitNexus call graph，失败时回退本地预提取。
3. 预提取结果用于构造 `EndpointContext`：

```text
handler_source
callee_sources
inputs
outputs
direct_callees
file_path
start_line
end_line
```

### 12.10 业务 JSON

`build_business_data_json()` 当前实际给 EndpointAuditor 的业务数据只有：

```json
{
  "endpoint": {
    "id": 1,
    "method": "GET",
    "path": "/api/x",
    "controller": "...",
    "function": "...",
    "file_path": "...",
    "start_line": 1,
    "end_line": 10,
    "description": ""
  },
  "source_code": {
    "handler_source": "...",
    "callee_sources": [],
    "direct_callees": [],
    "inputs": [],
    "outputs": {}
  },
  "auth": {
    "auth_status": "auth|unauth",
    "auth_type": "...",
    "auth_methods": [],
    "auth_evidence": {},
    "is_effective": null
  },
  "vuln_catalog": [
    {"id":"sqli","name":"SQL Injection","severity_default":"high"}
  ],
  "task_attrs": {
    "project_type": "toc|tob",
    "is_public": true,
    "gateway_auth": "authenticated|unauthenticated|unknown",
    "vuln_types": ["sqli"]
  }
}
```

当前不包含：

- `security_profile` 整体
- `blackboard_facts`
- 全局 filter review 结果
- `data/vuln_catalog.json` 里的 description/check_hints

### 12.11 findings 入库

`_persist_endpoint_findings()`：

1. `finding_to_params()` 构造参数。
2. `vulnerability_upsert_sql()` 写 `vulnerabilities`。
3. 冲突键：

```text
UNIQUE(task_id, endpoint_id, vuln_type)
```

4. 冲突更新时：

```text
evidence = dedupe_and_cap_evidence(existing, incoming, 30)
status = EXCLUDED.status
updated_at = NOW()
```

5. 每条 finding 入库后发 `finding_new` 事件。

## 13. EndpointAuditor：单接口规划和深审

有效源码：`agents/endpoint_auditor.py`

### 13.1 谁创建它

`AuditAgent._audit_single_endpoint()` 为每个 endpoint 创建：

```text
EndpointAuditor(
  llm,
  endpoint_context=ctx,
  vuln_catalog=vuln_catalog,
  task_attrs=task_attrs,
  tool_executor=tool_executor,
  tools=tools,
  repo_path=repo_path,
  config=config,
  cancel_callback=cancel_callback
)
```

### 13.2 System Prompt

```text
你是白盒代码审计流水线的 Endpoint Sub-Agent，负责对单个接口做深度漏洞审计。

你在一个 ReAct 循环中工作，每一步先用 Thought 分析当前证据缺口，再调用工具取证，
再根据真实细节推进判断，直到证据足以下结论时给出 Final Answer。

两条源码通道:
通道1 是初始消息里预提取的 handler + callee 源码；
通道2 是工具(read_file/search_code/list_files)，用于补读调用链上更深的源码。

预提取不足以闭合 source->sink 调用链时，必须走通道2补读，禁止凭空推断路径或行号。

核心纪律:
1. 一切结论以真实读到的源码为准(call_chain/file_path/line 必须来自工具读取结果，严禁编造)。
2. 反漏报优先: source 可达 sink 且无可靠 sanitizer 即应上报；证据不足时在 proof 里写清已读到的源码证据，不轻易判 not_vuln。
3. 最终以固定字段的 findings JSON 作为 Final Answer。
```

### 13.3 Step 1：单接口漏洞类型规划

函数：`build_endpoint_planning_prompt(ctx, vuln_catalog, task_attrs)`

运行方式：`complete_once()`，不带工具。

Prompt 结构：

```text
## 审计目标: METHOD PATH
- auth_status: auth|unauth

不可信输入声明

## 完整业务数据 JSON
<trim_business_data_for_prompt 后的 JSON，用 UNTRUSTED 包裹>

## 接口源码(预提取)
<handler + callees，用 UNTRUSTED 包裹>

## 漏洞类型目录(id 为唯一合法取值)
- sqli: SQL Injection (high)
- idor: IDOR (medium)

## 你的任务: 判断本接口需要审计哪些漏洞类型
基于接口源码、输入输出、调用链，判断哪些漏洞类型与本接口相关。

判断依据:
1. 输入来源: @RequestParam / @PathVariable / @RequestBody / header / cookie 等。
2. 调用链上的 sink: JDBC / Runtime.exec / 文件操作 / 反序列化 / 重定向 / 模板渲染等。
3. 鉴权状态: auth_status=unauth 的接口重点考虑越权类。

反漏报原则:
拿不准就纳入，不要轻易跳过。

输出 JSON:
{
  "selected_types": ["sqli", "idor"],
  "reasoning": {
    "sqli": "使用目录中的合法 id，结合输入源和 sink 判断"
  }
}

只输出 JSON，不要额外解释。
```

### 13.4 Step 1 输出校验

`parse_endpoint_plan(raw, valid_vuln_type_ids)`：

1. JSON 解析失败 -> `endpoint_plan_parse_failed`。
2. 输出不是 object -> `endpoint_plan_parse_failed`。
3. `selected_types` 不是 list -> `endpoint_plan_parse_failed`。
4. 对每个 selected type：
   - 必须在当前 `vuln_catalog` id 集合里。
   - 非法 id 被过滤并记录 `endpoint_plan_invalid_vuln_types`。
5. 去重。

分支：

| 规划结果 | 行为 |
|---|---|
| 有合法 `selected_types` | 进入 Step 2 深审 |
| 无合法类型且有 errors | 返回失败，`blocked:no_valid_types` |
| 无合法类型且无 errors | 返回成功但 skipped，`findings=[]` |

### 13.5 Step 2：source-to-sink 深审

函数：`build_endpoint_prompt(ctx, selected_types, task_attrs)`

运行方式：`super().run(scan_prompt)`，是 ReAct，可调工具。

Prompt 结构：

```text
## 审计目标: METHOD PATH
- auth_status: auth|unauth

## 完整业务数据 JSON
包含接口信息、鉴权结论、漏洞目录、任务属性。

## 审计计划(本接口规划)
本次审计漏洞类型: sqli, idor

## 接口源码(预提取)
handler + callee source

## 你的任务: 逐类型做 source-to-sink 汇点审计

你有两条源码通道:
通道1: 预提取的 handler + callee 源码。
通道2: 工具 read_file/search_code/list_files。
预提取不足以闭合调用链时，必须主动调工具补读。

对每个漏洞类型执行:
1. 定位 source:
   @RequestParam / @PathVariable / @RequestBody / header / cookie
2. 追踪汇点传播:
   Controller -> Service -> DAO/Mapper -> sink
3. 检查 sanitization:
   白名单、编码、参数绑定、类型转换、本地或调用链防护，判断可绕过性。
4. 结合鉴权结论:
   unauth 看未授权访问与可达性；auth 看 IDOR。

反漏报纪律:
- source 能到 sink 且未见可靠 sanitizer，即使利用条件苛刻也应上报。
- 证据不足以断定安全时，倾向上报，并在 proof 写清证据。

漏洞证明要求:
- proof 必须写 source、sink、Controller->Service->DAO/Mapper 调用链、源码位置、判断结论。
- call_chain / file_path / line 必须来自真实读取结果。

最终输出:
{
  "findings": [
    {
      "business_description": "...",
      "vuln_name": "SQL注入",
      "vuln_type": "sqli",
      "severity": "high",
      "description": "...",
      "exploit_conditions": "...",
      "proof": [
        {
          "source": "请求参数 id",
          "sink": "SQL 执行",
          "call_chain": [
            {"function":"UserController.get","file":"...","line":18}
          ],
          "file_path": "...",
          "line": 42,
          "code_snippet": "...",
          "explanation": "..."
        }
      ],
      "poc": "GET /api/users?id=...",
      "fix_suggestion": "..."
    }
  ]
}

确认无漏洞时输出:
{"findings":[]}
```

### 13.6 findings 解析

`parse_findings(llm_output, task_id, endpoint_id)`：

1. 解析 JSON object。
2. 取 `findings` list。
3. 每条 finding 规范化：

```text
vuln_type
vuln_name
severity
business_description
description
exploit_conditions
fix_suggestion
proof
poc
evidence
```

4. severity 支持中英文归一：

```text
严重/critical -> critical
高危/high -> high
中危/medium -> medium
低危/low -> low
信息/info -> info
```

5. proof 可以是 string/object/list，都会规范化成 list。
6. 如果没有 evidence，但有 proof，会从 proof 派生 evidence。
7. evidence 里计算 `evidence_hash`。

当前缺口：

- `parse_findings()` 没有再次校验 `finding.vuln_type` 是否属于本接口 `selected_types` 或本次 catalog。
- `vulnerabilities.vuln_type` 是 varchar，也没有 DB 级 catalog 外键。
- 所以如果 LLM Step 2 输出非法 `vuln_type`，当前初扫入库层不会拦截。

## 14. SummaryAgent：报告前全局总结

有效源码：

- `orchestration/stages/reporting.py::dispatch_summary_stage()`
- `agents/summary_agent.py`

### 14.1 谁创建它

`dispatch_report_stage()` 开始先调：

```text
await orch.dispatch_summary(...)
```

内部：

```text
agent = SummaryAgent(llm=orch.llm, task_id=orch.task_id)
```

### 14.2 什么时候运行

它不是 LangGraph 独立节点。它在 `report` 阶段内部、ReportAgent 生成报告前运行。

### 14.3 System Prompt

```text
你是安全审计汇总专家,产出全局风险总结与组合链攻击分析。
统计以给定的确定性统计为准(不自行数数),组合链 finding_ids 只引用真实存在的 id 且需有因果/数据流关系,
无有效组合链则返回空数组,只输出固定字段的 JSON。
```

### 14.4 确定性统计

`compute_stats(findings)` 不经过 LLM，直接算：

```text
total
by_severity
by_type
by_status
```

### 14.5 User Prompt

`build_summary_prompt()`：

```text
# 角色
你是安全审计汇总专家，在所有单接口漏洞审计完成后产出全局风险总结与组合链攻击分析。

# 目标
1. 用自然语言总结整体风险态势，引用确定性统计。
2. 识别组合链攻击。

# 硬约束
- 统计数字以确定性统计为准。
- finding_ids 只能引用真实存在的 finding_id。
- 每条组合链至少 2 个真实 finding。
- 组合链必须有因果/数据流关系，不能硬凑。
- 无组合链返回空数组。
- 只输出 JSON。

## 安全画像
## 确定性统计
## 漏洞清单(finding_id 为引用锚点)

输出:
{
  "vuln_summary": "整体风险叙述",
  "chain_attacks": [
    {
      "name": "未鉴权越权读取链",
      "severity": "critical",
      "finding_ids": [0,3],
      "description": "..."
    }
  ]
}
```

### 14.6 输出解析和入库

`parse_summary_output()`：

1. JSON/正则解析。
2. 过滤不存在的 `finding_id`。
3. 少于 2 个真实 finding 的组合链丢弃。

`persist_summary()` 合并写 `tasks.audit_plan`：

```text
vuln_summary
chain_attack_analysis
summary
```

LLM 失败时降级为确定性 `_fallback_summary()`，不阻断 report。

## 15. ReportAgent：读库渲染报告

有效源码：

- `orchestration/stages/reporting.py::dispatch_report_stage()`
- `agents/report_agent.py`
- `core/report_renderer.py`

### 15.1 谁创建它

`dispatch_report_stage()`：

```text
report_agent = ReportAgent(llm=orch.llm, task_id=orch.task_id, config=..., cancel_callback=...)
```

### 15.2 什么时候运行

LangGraph `report` 节点。

### 15.3 System Prompt

```text
你是白盒代码审计流水线的报告生成 Agent。
职责:读取已有审计数据(接口主表/漏洞结果表/鉴权结论/review_log/争议单/项目概览),
组装报告上下文,并按模板渲染最终报告。
纪律:当前阶段只生成报告;不重新判定漏洞真假、不覆盖复审的证据裁决,
也不生成业务风险打分或结构化推修项。
```

当前有效生成路径不调用 LLM。这个 system prompt 存在，但不触发模型请求。

### 15.4 读库

`ReportAgent.generate_from_db(task_id, templates)` 读取：

1. `tasks`：

```text
id
repo_path
audit_mode
project_type
is_public
has_auth
gateway_auth
audit_plan
report_template_id
```

并从 `audit_plan` 取：

```text
vuln_summary
chain_attack_analysis
summary
```

2. `endpoints`：

```text
id
http_method
path
controller
function_name
file_path
start_line/end_line
auth_status/auth_type/auth_methods/auth_evidence
inputs/outputs/description
auth_effective/auth_bypass_risk/auth_review_status
max_final_risk_level
has_confirmed_vulnerability
has_sensitive_data_leak
has_access_control_risk
has_quality_issue
final_review_status
final_review_summary
```

3. `vulnerabilities`：

```text
id
endpoint_id
vuln_type
severity
vuln_name
business_description
description
proof
exploit_conditions
poc
fix_suggestion
evidence
status
reflection_status
reflection_feedback
final_severity
original_severity
evidence_grade
maturity
sensitive_data_impact
business_impact
risk_adjustment_reason
risk_adjustment_evidence
quality_issue_flag
quality_issue_reason
reflection_verdict
tp_confidence
fp_confidence
false_positive_reason
confidence_breakdown
```

4. `security_profile`
5. `endpoint_audit_task` 统计和失败接口
6. `project_overview`
7. `dispute_case` 未关闭争议单

### 15.5 模板选择

当前 Worker 传入的是内存 `SEED_TEMPLATES`，不是自动从 `report_templates` 表加载。

`select_template()`：

1. 优先任务绑定的 `report_template_id` 且 enabled。
2. 否则选 `is_default=true`。
3. 否则选任意 enabled。
4. 都没有则失败。

### 15.6 渲染

`build_report_context()` 组装：

```text
task
security_profile
endpoints，每个 endpoint 内挂 vulnerabilities
summary
generated_at
findings
disputes
overview
```

`render_template()` 用 Jinja2：

```text
{{ task.repo_path }}
{{ endpoints }}
{{ summary }}
{{ security_profile }}
{{ disputes }}
{{ overview }}
```

### 15.7 入库

`persist_report()` 插入 `reports`：

```text
task_id
template_id
format
content
generated_at
```

当前主链路没有调用 `ReportAgent.export_to_file()`，也没有调用 `report_cleanup_sql()`。

## 16. Dispute / Reproof：争议补证

有效源码：

- `orchestration/dispute.py`
- `orchestration/nodes.py::node_dispute_resolve/node_reproof_audit/node_reproof_auth`

### 16.1 争议单创建

`ReflectionAgent` 输出：

```text
requires_dispute_case=true
required_action=missing_call_chain|missing_auth_evidence|protection_conflict|business_impact_unclear
```

`create_dispute_cases()` 写 `dispute_case`：

```text
dispute_id
task_id
target_type
target_id
endpoint_id
source_agent='reflection'
challenged_agent=''
original_conclusion
review_conclusion
conflict_type
missing_evidence
required_action
status='open'
```

### 16.2 分流

`resolve_or_escalate()`：

| required_action | 去哪里 |
|---|---|
| `missing_call_chain` | `reproof_audit` |
| `missing_auth_evidence` | `reproof_auth` |
| 其他或超过最大轮数 | `manual_review` |

### 16.3 reproof_audit

`node_reproof_audit()`：

1. 找到需要补调用链证据的 endpoint。
2. 调 `orch.reproof_endpoints(ids, reason, dispute_round)`。
3. 重新创建 `AuditAgent`，只审计这些 endpoint。
4. 对新 findings 再跑 ReflectionAgent。
5. 如果 resolved，`close_dispute()`。

### 16.4 reproof_auth

`node_reproof_auth()`：

1. 找到需要补鉴权证据的 endpoint。
2. 调 `orch.reproof_auth(ids, dispute_round)`。
3. 构造逐接口 auth ReflectionTarget。
4. 跑 ReflectionAgent。
5. 如果 conclusion 为 `agree`，关闭争议。

## 17. 任务终态怎么判

有效源码：`orchestration/outcome.py`

`evaluate_task_outcome()` 规则：

1. cancelled 优先：

```text
status=cancelled
success=False
```

2. graph-level fatal error：

```text
status=failed
success=False
```

3. phase_errors 里有 blocking error：

blocking 判断：

```text
error.startswith("blocked:") or " blocked:" in error
```

则：

```text
status=failed
success=False
```

例如 audit 阶段 `blocked:vuln_catalog` 会导致任务 failed。

4. 有非阻断 phase_errors：

```text
status=degraded
success=True
warnings=[...]
```

5. 无错误：

```text
status=completed
success=True
```

## 18. 取消、删除、续跑

### 18.1 取消

`web/services/task_service.py::cancel_task()`：

```text
UPDATE tasks SET status='cancelled'
WHERE status IN ('pending','preparing','recon_running','audit_running','report_running')
```

这不是直接杀线程。运行中的 Agent 通过 Scheduler 注入的 `cancel_callback` 在检查点发现取消后退出。

### 18.2 删除

`delete_task()`：

```text
DELETE FROM tasks
WHERE status NOT IN ('recon_running','audit_running','report_running')
```

因为外键 `ON DELETE CASCADE`，相关 endpoints/vulnerabilities/reports 等会级联删除。

### 18.3 续跑

Executor 会：

1. 尝试从 LangGraph checkpointer 发现未完成状态。
2. 也支持从 `tasks.audit_plan._checkpoint` 读取部分 checkpoint 字段。
3. Endpoint 层通过 `endpoint_audit_task.status='success'` 跳过已成功接口。

## 19. 当前有效链路里的“存在但未接入/容易误判”代码

这一节专门防止把“搜得到”误写成“正在跑”。

| 代码/能力 | 当前状态 |
|---|---|
| 旧 imperative `_run_phases` | `Orchestrator` 注释明确已移除，当前由 LangGraph 接管 |
| 全局 LLM 粗规划 | 当前 audit 主链路没有 `run_planning/build_planning_prompt` 这类全局 LLM 粗规划调用 |
| `tasks.audit_plan` | 当前是任务级 catalog 快照 + summary 存储，不是旧全局 LLM 粗规划 |
| `db.catalog.validate_audit_plan_types()` | 存在，但当前 audit 主链路没有调用它 |
| `AuditAgent` system prompt | 存在，但当前 `AuditAgent.run_all()` 不调 LLM，主要不生效 |
| `security_profile` 传入 audit stage | `dispatch_audit_stage()` 参数有，但 `_make_audit_agent()` 没传给 `AuditAgent` |
| `blackboard_facts` 给 EndpointAuditor | 当前没有传入业务 JSON 或 prompt |
| `persist_protection_clues()` | 存在定义，当前主链路没有调用点 |
| `evaluate_downgrade()` | 存在，但当前 `decide_vuln_review()` 没使用 blackboard |
| `ReportAgent.export_to_file()` | 存在，当前主 report 链路不调用 |
| `report_cleanup_sql()` | 存在，当前主 report 链路不调用 |
| `orchestrator._preextract_all_endpoints()` | 存在，当前 audit 主链路是每 endpoint on-demand 预提取 |
| Interface 模式索引失败 restricted fallback | state 会标 `audit_mode_restricted=True`，但 `_route_after_index()` 对 interface 模式优先去 `arch_audit`，可能跳过 `asset_mapping restricted` |
| EndpointAuditor finding 类型再校验 | endpoint plan 校验了 selected_types，但最终 findings 的 `vuln_type` 没有二次校验 |

## 20. 按 Agent 汇总：每个 Agent 一句话定位

| Agent / 模块 | 是否真实运行 | 定位 |
|---|---:|---|
| `Orchestrator` | 是 | LangGraph 节点调用的调度层，创建各阶段 Agent，保存中间态和 handoff |
| `AssetMappingAgent` | 是 | 接口发现，GitNexus/route_map/LLM 补漏，写 endpoints |
| `MainAgent` | 是，取决于配置 | 项目概览和接口粗分类，写 project_overview/interface_summary/endpoints tags |
| `ArchAuditAgent` | 是 | 2a 全局鉴权，2b 接口鉴权，3 全局过滤画像，写 endpoints/security_profile/blackboard |
| `AuditAgent` | 是 | 漏洞审计编排层，构造任务级 audit_plan，排 endpoint 队列，创建 EndpointAuditor |
| `EndpointAuditor` | 是 | 单接口 LLM 规划 + ReAct 深审，产出 findings |
| `ReflectionAgent` | 是，取决于配置 | auth/filter/vuln/access_control 独立复审，写 review_log 和最终态 |
| `SummaryAgent` | 是，在 report 内部 | 确定性统计 + LLM 风险总结/组合链，写 tasks.audit_plan summary 字段 |
| `ReportAgent` | 是 | 读库组装 context，用 Jinja2 渲染并写 reports；当前不调用 LLM |

## 21. 用户自定义 `vuln_types` 的改造建议

当前真实行为是“用户输入必须存在于全局 `data/vuln_catalog.json`，否则被忽略”。

你提出的目标是：

```text
用户没输入 -> 用漏洞目录
用户有输入 -> 直接拼接用户输入，哪怕全局目录没有，也作为本次合法 ID 进入 prompt
```

这个方向是可行的，最小改造点应该在 `orchestration/stages/audit.py::_vuln_catalog()`：

1. 用户未输入：

```text
return 全局 catalog
```

2. 用户输入了：

```text
对每个用户 token:
  如果全局 catalog 有这个 id:
    用全局 catalog 的 name/severity_default
  如果全局 catalog 没有:
    构造本次临时 entry:
      id=<用户输入原值或规范化值>
      name=<用户输入>
      severity_default='medium'
      source='user_input'
```

3. 这样 `AuditAgent` 和 `EndpointAuditor` 只认“调度构造后的本次 catalog”。
4. `parse_endpoint_plan()` 的合法性校验不用废掉，因为 unknown 类型已经被调度层放进本次 catalog，变成“本次合法 ID”。

需要同时注意两个后续补强：

1. `EndpointAuditor.parse_findings()` 最终 findings 也应该校验 `vuln_type in selected_types/catalog`，否则 Step 2 仍可能输出非法类型入库。
2. 自定义类型如果只有 id/name，没有 description/check_hints，LLM 判断会比较弱。可以把用户输入原文也作为 `description` 或 `check_hints` 传进 prompt。

## 22. 一条完整任务的逐步流水账

下面把所有步骤按“发生顺序”串成一条。

1. 用户在前端填写仓库、模式、项目属性、接口范围、漏洞类型、预算。
2. 前端 POST `/api/tasks`。
3. `create_task()` 插入 `tasks(status=pending)`。
4. Worker loop 领取 pending，写 `status=preparing/current_phase=preparing/lease_*`。
5. Scheduler 创建 RuntimeLimits，启动 heartbeat。
6. `task_executor()` 创建 LLMClient、EventManager、事件桥。
7. `graph_task_executor()` 创建 Orchestrator、attach Runtime、启动 main agent_run。
8. `node_intent` 从 `tasks` 构造 AuditIntent，不走 LLM。
9. `node_prepare` 校验/clone 仓库，构建工具集。
10. `node_gitnexus_index` 确保 GitNexus 索引，成功则导出 endpoints 并写库。
11. 如果需要，`node_asset_mapping` 创建 AssetMappingAgent 补扫接口，并写 endpoints。
12. `node_project_overview` 创建 MainAgent，生成项目概览和接口分类，并写 project_overview/interface_summary/endpoints tags。
13. `node_arch_audit` 创建 ArchAuditAgent：
    - 2a LLM + 工具扫全局鉴权。
    - 2b 规则引擎 + LLM 判接口鉴权。
    - 3 LLM + 工具扫全局过滤画像。
    - 写 endpoints/security_profile/blackboard_facts/agent_artifacts。
14. `node_reflection_auth` 创建 ReflectionAgent：
    - 复审 global_auth。
    - 复审 filter。
    - 写 review_log/security_profile，必要时写 endpoints 复审字段。
15. `node_audit` 创建 AuditAgent：
    - 根据用户 `vuln_types` 构造本次 catalog。
    - 如果 catalog 空，写 blocked artifact，任务后续失败。
    - 构造任务级 audit_plan，写 tasks.audit_plan 和 agent_artifacts。
    - 给每个 endpoint 写 endpoint_audit_task pending。
    - 并发创建 EndpointAuditor。
16. 每个 EndpointAuditor：
    - Step 1 `complete_once()` 做本接口漏洞类型规划。
    - 校验 selected_types 在本次 catalog。
    - Step 2 ReAct 深审，必要时调 read_file/search_code/list_files。
    - 输出 findings JSON。
    - parse_findings 规范化 proof/evidence/severity。
17. AuditAgent 写 vulnerabilities，更新 endpoint_audit_task success/failed，发 finding_new。
18. `node_reflection_vuln` 创建 ReflectionAgent：
    - 复审每条 finding。
    - 对无 finding 但访问控制风险的 endpoint 补 access_control 复审。
    - 写 review_log。
    - 回写 vulnerabilities 最终状态和 endpoints 聚合字段。
19. 如果启用争议流，`node_dispute_resolve` 创建 dispute_case，并根据 required_action 进入 reproof 或人工。
20. `node_report`：
    - 先创建 SummaryAgent，总结漏洞和组合链，写 tasks.audit_plan。
    - 再创建 ReportAgent，从 DB 读所有数据，Jinja2 渲染，写 reports。
21. Executor 计算 outcome。
22. Scheduler 写 `tasks.status` 最终状态，释放 lease。

