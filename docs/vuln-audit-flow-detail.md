# 漏洞审计阶段（audit）完整说明

> **版本**：与当前代码一致（2026-07）。  
> **范围**：LangGraph `node_audit` → findings 入库 → handoff 至 `reflection_vuln`。  
> **架构**：**无 AuditAgent 类**；编排内联在 `orchestration/stages/audit.py`，**唯一 Sub-Agent 是 `EndpointAuditor`**。

---

## 1. 架构一句话

```text
调度层（不调 LLM）为每个 HTTP 接口拼好「业务 JSON + 真实预提取源码」
    → 创建一个 EndpointAuditor
        → LLM#1 选本接口要审的漏洞类型
        → LLM#2 ReAct 深审（预提取源码不够时必须 read_file/search_code 补读）
    → findings 入库
```

---

## 2. 在流水线中的位置

```text
… → arch_audit → reflection_auth → 【audit】 → reflection_vuln → report
```

| 组件 | 路径 | 职责 |
|------|------|------|
| 图节点 | `orchestration/nodes.py` → `node_audit` | 触发 audit 阶段 |
| **编排（无 LLM）** | `orchestration/stages/audit.py` | catalog、并发、预提取、拼数据、入库、handoff |
| 上下文组装纯函数 | `agents/audit_context.py` | `build_business_data_json` 等 |
| **唯一 Sub-Agent** | `agents/endpoint_auditor.py` → `EndpointAuditor` | 每接口 1 次规划 + 1 次 ReAct 深审 |
| 源码预提取 | `core/gitnexus_preextractor.py` + `orchestration/support/preextract.py` | GitNexus 图导出；失败则 `read_file` 降级 |

---

## 3. 两层职责

| 层级 | 谁 | 干什么 | LLM |
|------|-----|--------|-----|
| 任务级调度 | `run_vulnerability_audit()` | 构造 catalog、镜像 `audit_plan` 落库、队列表、并发 worker、GitNexus 预提取、拼 business JSON、创建 EndpointAuditor、findings upsert | **否** |
| 接口级审计 | `EndpointAuditor` | 读本接口上下文 + 源码，选类型，source-to-sink 深审 | **是**（每接口 2 段） |

**说明**：任务级 `audit_plan` 写入 `tasks.audit_plan`，供 report / reflection 留痕；**不约束** EndpointAuditor 选类型（接口规划仍看完整 `vuln_catalog`）。

---

## 4. 完整流程

```mermaid
flowchart TD
    A[node_audit] --> B[dispatch_audit_stage]
    B --> C[run_vulnerability_audit]
    C --> D{catalog 空?}
    D -->|是| E[blocked:vuln_catalog]
    D -->|否| F[build_task_scope_plan → 落库 tasks.audit_plan]
    F --> G[_run_per_endpoint 有界并发]
    G --> H[单接口 worker]
    H --> I[GitNexus / local 预提取真实源码]
    I --> J[build_business_data_json + EndpointContext]
    J --> K[EndpointAuditor.run]
    K --> L[LLM 规划 selected_types]
    L --> M[ReAct 深审 + 工具补读]
    M --> N[parse_findings → UPSERT vulnerabilities]
    N --> O[TaskHandoff → reflection_vuln]
```

### 4.1 进入阶段

`node_audit` → `orch.dispatch_audit(endpoints, intent)` → `dispatch_audit_stage()`。

**前置条件**：DB/内存中已有 `endpoints`（含 `auth_status`、`auth_evidence`、路径、handler 位置等）。

**本阶段不再使用**：`security_profile`、黑板 `blackboard_facts`、全局 LLM 粗规划、防护线索识别。

### 4.2 任务级准备（无 LLM）

1. **`resolve_task_vuln_catalog(intent.vuln_types)`** — 本次任务漏洞目录（用户指定则过滤/支持 ad-hoc id）。
2. **catalog 空** → `blocked:vuln_catalog`，整阶段失败。
3. **`build_task_scope_plan(catalog)`** — 镜像为 `audit_plan`，`persist_audit_plan` 写入 `tasks.audit_plan`；`agent_artifacts` 留痕副本（`consumable_by=[]`）。
4. **`_run_per_endpoint`** — 对每个 endpoint_id：
   - 写入/更新 `endpoint_audit_task`（pending → running → success/failed）
   - 跳过已 `success` 的接口（断点续跑）
   - 信号量控制并发（默认 4）

### 4.3 单接口 worker（无 LLM，只做数据 + 调度）

代码：`_audit_single_endpoint()` in `orchestration/stages/audit.py`

1. **预提取源码**（见第 5 节）
2. **`build_business_data_json()`** — 拼业务 JSON
3. **`build_endpoint_context_from_gitnexus()`** — 组装 `EndpointContext`
4. **`EndpointAuditor(...).run()`** — 进入 Sub-Agent

### 4.4 EndpointAuditor（唯一 LLM）

| 步骤 | 方法 | LLM | 工具 |
|------|------|-----|------|
| 规划 | `_run_endpoint_planning()` | `complete_once` × 1 | 无 |
| 深审 | `run()` → `super().run(scan_prompt)` | ReAct 多轮 | `read_file` / `search_code` / `list_files` |

### 4.5 收尾

- findings → **`vulnerabilities` UPSERT** + `finding_new` 事件
- `orch._findings` / `orch._audit_plan` → **TaskHandoff** → `reflection_vuln`

---

## 5. 核心：调度给每个接口的数据包

> **设计原则**：漏洞审计必须基于 **真实、可读的仓库源码**。  
> 调度层的职责是把「能直接读代码的证据」塞进 Sub-Agent 的初始上下文；深审阶段若调用链未闭合，**必须**用工具从磁盘再读，禁止编造路径/行号。

### 5.1 数据从哪来

```text
endpoints 表（arch / asset_mapping 已写入）
    +
GitNexus export_endpoint（优先）或 local_preextract（read_file + search_code 降级）
    +
任务 vuln_catalog + task_attrs（来自 AuditIntent）
    ↓
build_business_data_json(endpoint, gitnexus_context, vuln_catalog, task_attrs)
    ↓
EndpointContext（含 business_data + handler_source + callees）
    ↓
EndpointAuditor 的两份 User Prompt（规划 + 深审）
```

### 5.2 预提取：真实源码的第一来源

**入口**：`Orchestrator._gitnexus_preextractor` → `gitnexus_or_local_preextract()`

| 路径 | 条件 | 产出 |
|------|------|------|
| **GitNexus** | 仓库有 `.gitnexus` 索引 | `export_endpoint` → handler 全文 + 调用链上 callee **完整 source**（max_depth=8） |
| **local 降级** | 无索引或无 gitnexus-audit | `read_file` 读 handler 文件行范围；正则扫 `XxxService.foo(` 再 `search_code` 补 callee 片段 |

**`gitnexus_context` 典型字段**（写入 business JSON 的 `source_code`）：

| 字段 | 含义 | 是否真实源码 |
|------|------|----------------|
| `handler_source` | Controller/Handler 方法体全文 | ✅ 从仓库文件切片 |
| `callee_sources[]` | `{name, source, file_path, start_line}` | ✅ GitNexus 为完整方法体；local 为 search 命中片段（最多 2000 字符） |
| `direct_callees` | 直接调用名列表 | 元数据 |
| `inputs` / `outputs` | 参数与返回类型 | GitNexus 解析；可辅助定 source |
| `handler_file` / `handler_start_line` | handler 定位 | 供 `format_for_audit` 打行号 |

**失败语义**：预提取返回 `{}` 或 handler 为空时，prompt 里会出现 `(extraction failed)`；Sub-Agent **必须**走工具通道 2 自行 `read_file`，不能假设代码存在。

### 5.3 business_data JSON 结构

代码：`agents/audit_context.py` → `build_business_data_json()`

```json
{
  "endpoint": {
    "id", "method", "path", "controller", "function",
    "file_path", "start_line", "end_line", "description"
  },
  "source_code": {
    "handler_source": "<预提取 handler 全文>",
    "callee_sources": [{"name", "source", "file_path", "start_line"}, ...],
    "direct_callees": ["service.method", ...],
    "inputs": [...],
    "outputs": ...
  },
  "auth": {
    "auth_status", "auth_type", "auth_methods",
    "auth_evidence", "is_effective"
  },
  "vuln_catalog": [
    {"id", "name", "description", "check_hints", "severity_default", "source"}
  ],
  "task_attrs": {
    "project_type", "is_public", "gateway_auth", "vuln_types"
  }
}
```

** intentionally 不含**：`security_profile`、`blackboard_hints`（已从 audit 链路移除）。

**裁剪策略**（`trim_business_data_for_prompt`）：

- JSON 里的 `source_code.handler_source` / 大段 callee **会被占位符替换**，避免与下方「接口源码(预提取)」小节重复占 token。
- **完整源码不在 JSON 里消失** —— 同一份 prompt 下方有独立 **`## 接口源码(预提取)`** 小节（见 5.4）。
- 保护字段不被裁：`auth`、`vuln_catalog`、`task_attrs`。

### 5.4 Prompt 里源码如何呈现（双通道）

每接口 **规划** 与 **深审** 两份 User Prompt 结构相同，均包含：

#### 区块 A — 业务 JSON（结构化上下文）

- `## 完整业务数据 JSON` + `wrap_untrusted(...)`
- 含接口元数据、鉴权结论、漏洞目录、任务属性
- `source_code` 在 JSON 中可能是占位说明：「完整 handler/callee 见下方小节」

#### 区块 B — **接口源码(预提取)**（必须可读的真实代码）

- `format_for_audit(extraction, ep_meta, include_callees=True)` 生成
- 内容示例：

```markdown
## GET /api/users
auth: auth

### Inputs
  @RequestParam id:Long

### Handler
```java
  10 | public Result list(@RequestParam Long id) {
  11 |     return userService.find(id);
  12 | }
```

### Callees (2)
```java
// UserService.find @ UserService.java:55
 55 | public Result find(Long id) { ... }

// UserMapper.query @ UserMapper.java:42
 42 | return jdbc.query("SELECT ..." + id);
```
```

- 外层再 `wrap_untrusted(..., "java")`，并带 **安全隔离声明**（防 prompt 注入）

#### 区块 C — 漏洞目录 / 任务说明

- 规划 prompt：要求输出 `{"selected_types":[...], "reasoning":{...}}`
- 深审 prompt：追加 `## 审计计划(本接口规划)` + source-to-sink 步骤说明

### 5.5 源码第二通道：ReAct 工具（深审阶段）

System / User prompt 明确要求：

| 通道 | 内容 | 何时用 |
|------|------|--------|
| **通道 1** | 预提取 handler + callees | 初始证据；规划阶段即可判断 sink 线索 |
| **通道 2** | `read_file` / `search_code` / `list_files` | 预提取不足以闭合 Controller→Service→DAO 调用链时 **必须**补读 |

**纪律**（写入 EndpointAuditor system prompt）：

1. 一切结论以真实读到的源码为准；`call_chain` / `file_path` / `line` 必须来自工具读取结果，**严禁编造**。
2. 深审 proof 要求：`source`、`sink`、`call_chain`、`code_snippet` 可追溯到读过的文件内容。
3. 预提取失败或 callee 不全时，不允许凭 endpoint 表里的路径「猜」代码。

工具注册：`build_tools(repo_path)`，绑定当前任务仓库根目录。

### 5.6 调度数据包一览表（给产品/Review 看）

| 数据块 | 来源 | 给 LLM 的作用 |
|--------|------|----------------|
| 接口 path/method/id | `endpoints` 表 | 定位审计目标 |
| handler 文件与行号 | `endpoints` + GitNexus | 预提取与工具读文件的锚点 |
| **handler 源码全文** | GitNexus / read_file | 定 source、看入口逻辑 |
| **callee 源码** | GitNexus 全量 / search 片段 | 追踪 sink（SQL/exec/文件/反序列化等） |
| inputs/outputs | GitNexus 或 endpoint | 判断外部可控输入 |
| auth_status + auth_evidence | arch 写入 endpoint | 越权/未授权判断 |
| vuln_catalog | `data/vuln_catalog.json` ± 用户过滤 | 规划可选类型；深审按 selected_types |
| task_attrs | AuditIntent | 公网/ToB、网关鉴权等背景 |

---

## 6. EndpointAuditor 两次 LLM 详解

### 6.1 规划（每接口 1 次，无工具）

- **Prompt**：`build_endpoint_planning_prompt(ctx, vuln_catalog, task_attrs)`
- **输入重点**：区块 B 的 **真实预提取源码** + inputs + auth + 完整 catalog
- **输出**：`selected_types`（必须在 catalog id 集合内）
- **失败**：
  - 解析失败 / 全非法 id → `blocked:no_valid_types`
  - LLM 主动不选 → `skipped:no_types`（不算 worker 异常）

### 6.2 深审（ReAct，可用工具）

- **Prompt**：`build_endpoint_prompt(ctx, selected_types, task_attrs)`
- **任务**：对 `selected_types` 逐个做 source → sanitization → auth → sink
- **Final Answer**：`{"findings":[...]}` 或 `{"findings":[]}`（9 字段报告契约）
- **解析**：`parse_findings()` → `Finding` 列表

### 6.3 System Prompt 摘要

```text
Endpoint Sub-Agent，单接口深度审计，ReAct 循环。
两条源码通道：预提取 handler+callee；工具补读更深调用链。
预提取不足以闭合 source→sink 时必须走工具，禁止凭空推断路径或行号。
结论必须以真实源码为准；反漏报优先。
```

---

## 7. 持久化与并发

| 表 | 时机 | 内容 |
|----|------|------|
| `tasks.audit_plan` | 任务开始 audit | catalog 镜像 + 后续 summary 合并 |
| `agent_artifacts` | 同上 | audit_plan 留痕（非下游读取主路径） |
| `endpoint_audit_task` | 每接口 worker | pending/running/success/failed、attempts、error |
| `vulnerabilities` | 每接口成功 | finding upsert，`reflection_status=pending` |
| `agent_events` | 有 finding 时 | `finding_new` SSE |

**并发**：`max_endpoint_concurrency_per_task`（默认 4）；单接口失败不阻塞其他接口。

**取消**：`cancel_callback` 为真 → `run_vulnerability_audit` 返回 `cancelled`。

---

## 8. 已移除（audit 链路）

| 能力 | 状态 |
|------|------|
| `AuditAgent` 类 | 已删除；逻辑在 `audit.py` |
| 全局 LLM 粗规划 `run_planning` | 已删除 |
| 防护识别 `run_protection_discovery` | 已删除 |
| 黑板读入 / `blackboard_hints` | audit 不读不写 |
| `security_profile` 注入 prompt | audit 不消费（arch/reflection/report 仍用） |
| `dispatch_audit(..., security_profile, ...)` | 已改为 `(endpoints, intent)` |

---

## 9. 配置项

| 配置 | 默认 | 影响 |
|------|------|------|
| `max_endpoint_concurrency_per_task` | 4 | 接口并行上限 |
| `endpoint_max_iter` / `endpoint_timeout` | 25 / 600s | 深审 ReAct |
| `endpoint_token_budget` | 50000 | 单接口 token 预算 |

---

## 10. 代码索引

| 能力 | 文件 |
|------|------|
| 阶段入口 | `orchestration/nodes.py` → `node_audit` |
| 编排 + 并发 | `orchestration/stages/audit.py` |
| business JSON | `agents/audit_context.py` |
| Sub-Agent | `agents/endpoint_auditor.py` |
| GitNexus 预提取 | `core/gitnexus_preextractor.py` |
| 本地降级预提取 | `orchestration/support/preextract.py` |
| 工具 | `core/tools/` → `read_file`, `search_code` |
| audit_plan 写库 | `orchestration/support/persistence.py` |
| 漏洞目录 | `db/catalog.py` → `resolve_task_vuln_catalog` |

---

## 11. 附录：单接口时间线

```text
endpoint 行 + GitNexus/read_file 预提取（真实 handler + callee 源码）
  → build_business_data_json
  → EndpointAuditor
       → Prompt: 业务 JSON + 【接口源码(预提取)】+ catalog
       → LLM#1 规划 selected_types
       → Prompt: 同上 + 本接口 selected_types
       → LLM#2 ReAct（不够则 read_file/search_code 补读）
       → findings JSON
  → UPSERT vulnerabilities
  → endpoint_audit_task = success
```

整任务前置：

```text
resolve_task_vuln_catalog
  → build_task_scope_plan → tasks.audit_plan
  → 并发 N ×「单接口时间线」
  → TaskHandoff → reflection_vuln
```
