# 审计系统全流程梳理

> 以一次真实审计任务为例，从用户输入到最终报告，逐步说明系统内部发生了什么、写了哪些数据。
> 每一步都标注了对应的代码文件和方案文档章节号，方便对照。

---

## 0. 假设的用户输入

用户通过 Web 界面（FastAPI `POST /api/tasks`）提交审计请求。
根据方案文档第二节，用户只需提供以下字段：

```json
{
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
}
```

各字段含义：

| 字段 | 含义 | 可选值 | 默认值 |
|------|------|--------|--------|
| repo_path | 代码仓库地址 | Git URL 或本地路径 | （必填） |
| repo_type | 仓库类型 | git / local | local |
| audit_mode | 审计模式 | full_project（全项目扫描）/ interface（指定接口） | full_project |
| project_type | 业务类型 | toc（面向用户）/ tob（面向企业） | toc |
| is_public | 是否开放公网 | true / false | true |
| gateway_auth | 网关鉴权状态 | authenticated（已鉴权）/ unauthenticated（未鉴权）/ unknown（未知） | unknown |
| max_iterations | Agent 最大迭代轮数 | 整数 | 50 |
| timeout_seconds | 单阶段超时（秒） | 整数 | 1800 |
| max_llm_calls | 任务级 LLM 调用上限 | 整数 | 300 |
| max_cost_cents | 任务级费用上限（分） | 整数 | 1000 |

> **注意**：用户输入中只有一个鉴权相关字段 `gateway_auth`（网关鉴权状态）。
> 系统内部使用的 `has_auth` 布尔值是从 `gateway_auth` 自动派生的：
> `gateway_auth == "authenticated"` 时 `has_auth = True`，其余为 `False`（保守策略，不假设鉴权存在）。
> 这样设计是因为方案文档第二节明确要求用户只填写客观的三态鉴权状态，由架构审计和复审基于证据得出真实结论。

本例含义：审计一个公网 ToC 的 Spring Boot 电商项目，全项目扫描，网关鉴权状态未知。

---

## 1. 任务创建（Web 层）

**代码文件**: `web/app.py` -> `create_task()`

用户提交请求后，Web 层只做一件事：往 PostgreSQL 的 `tasks` 表插入一行 `status='pending'` 的记录，
然后立即返回 `{"id": "task_xxx", "status": "pending"}` 给用户。

**关键设计**：Web 层不直接执行审计。审计执行由后台 TaskScheduler Worker 异步拉取，
这样即使用户关闭浏览器，审计任务也会继续运行（支持 7x24 小时不间断）。

写入的 `tasks` 行（关键字段）：

| 字段 | 值 | 说明 |
|------|-----|------|
| id | task_1783090000_a1b2c3d4 | 自动生成的唯一任务 ID |
| repo_path | https://github.com/example/spring-shop.git | 仓库地址 |
| repo_type | git | 仓库类型 |
| audit_mode | full_project | 全项目扫描 |
| project_type | toc | 面向用户 |
| is_public | true | 开放公网 |
| gateway_auth | unknown | 网关鉴权状态未知 |
| has_auth | false | 从 gateway_auth 派生（unknown -> false） |
| status | pending | 待执行 |
| max_llm_calls | 300 | LLM 调用上限 |
| max_cost_cents | 1000 | 费用上限 |

---

## 2. 任务调度（调度层）

**代码文件**: `core/task_scheduler.py` -> `execute_task()`

TaskScheduler 的 Worker 在后台循环运行，不断检查是否有新的待执行任务：

1. **领取任务**：`SELECT ... WHERE status='pending' FOR UPDATE SKIP LOCKED`
   - 使用 PostgreSQL 行锁 + SKIP LOCKED，保证多个 Worker 不会领取同一个任务
2. **绑定租约**：`UPDATE tasks SET status='preparing', lease_owner=..., lease_expires_at=...`
   - 租约机制防止任务被重复执行，lease 过期后其他 Worker 可以接管
3. **执行任务**：调用 `graph_task_executor(task, runtime_limits, ...)` 进入 LangGraph 编排
4. **推进状态**：按 `progress_callback` 上报的阶段自动推进 `tasks.status`

任务状态机（方案文档要求的状态流转）：

```
pending -> preparing -> recon_running -> audit_running -> report_running -> completed
              |            |             |              |
            failed       failed        failed         failed
              |            |             |              |
            stuck        stuck         stuck          stuck
```

**stuck 自动退避（7x24 自愈）**：
当任务因为超时、预算耗尽等原因变为 stuck/failed 时，系统不会直接放弃，
而是在 `max_retries`（默认 2 次）内自动重排队（设置 `next_retry_at`），
等到退避时间过后重新放入 pending 队列。这保证了长时间运行的审计系统可以自愈。

---

## 3. LangGraph 图执行（编排层）

**代码文件**: `orchestration/graph.py` -> `build_audit_graph()` + `orchestration/executor.py` -> `graph_task_executor()`

`graph_task_executor` 是 TaskScheduler 和 LangGraph 图之间的桥梁，它做以下事情：

1. **创建 MainAgent 实例**：持有 LLM 客户端、工具集、取消/进度回调
2. **注册运行时上下文**：`attach_runtime(task_id, ...)` 把 LLM/tools/回调等不可序列化的对象
   存入按任务 ID 索引的注册表（这些对象不能进 LangGraph 的 checkpoint）
3. **初始化断点恢复**：`open_checkpointer_or_none()` 创建 PostgreSQL checkpointer（`thread_id=task_id`）
4. **检查断点**：如果 checkpointer 中有该任务的未完成状态，自动 `resume_audit`（断点续跑）；
   否则 `run_audit(initial_state)`（全新运行）
5. **执行完毕**：读取最终 state，返回 `GraphAuditResult` 给 TaskScheduler

图拓扑（对齐方案文档第一节/第五节）：

```
START -> intent -> prepare -> gitnexus_index -> [条件分支]
                                     |
                    +----------------+----------------+
                    v                v                v
              索引成功          索引失败+全项目    索引失败+指定接口
              跳过资产测绘      asset_mapping      asset_mapping(受限)
                    |                |                |
                    +--------+-------+                |
                             v                        v
                         arch_audit <-----------------+
                             |
                             v
                      reflection_auth (一阶段复审)
                             |
                             v
                          audit (漏洞审计)
                             |
                             v
                      reflection_vuln (二阶段终审)
                             |
                             v
                          report (报告生成)
                             |
                             v
                            END
```

**断点恢复机制**：每个节点完成后自动写 checkpoint 到 PostgreSQL。
如果进程崩溃或重启，系统从最近的 checkpoint 恢复，跳过已完成的节点，不会重跑。
重量级的中间数据（接口列表、安全画像、漏洞列表）以数据库为真相源，恢复时从 DB 重新加载。

---

## 4. 各节点详解

### 4.1 node_intent -- 意图解析

**代码文件**: `orchestration/nodes.py` -> `node_intent()` -> `MainAgent._intent_from_task()`

这个节点从数据库的 `tasks` 行构建结构化的 `AuditIntent` 对象，
提取仓库地址、审计模式、业务属性、预算参数等信息。

构建出的 `AuditIntent`（本例）：

```python
AuditIntent(
    repo_source="git",
    repo_path="https://github.com/example/spring-shop.git",
    audit_mode="full_project",
    project_type="toc",
    is_public=True,
    gateway_auth="unknown",  # 用户输入的唯一鉴权字段
    # has_auth 是派生属性: gateway_auth == 'authenticated' -> True, 否则 False
    phases=["gitnexus_index","asset_mapping","arch_audit",
            "reflection_auth","audit","reflection_vuln","report"],
    max_llm_calls=300,
    ...
)
```

`phases` 列表驱动后续的条件边 -- 决定图执行哪些节点。
默认包含全部 7 个阶段，用户也可以通过配置只跑部分阶段。

**State 更新**: `phases`, `need_report=True`, `enable_reflection=True`

---

### 4.2 node_prepare -- 代码准备

**代码文件**: `orchestration/nodes.py` -> `node_prepare()` -> `MainAgent.prepare_repo()`

这个节点负责把代码仓库准备好，供后续 Agent 使用：

1. **获取代码**：如果是 Git URL，执行 `git clone` 到本地临时目录；如果是本地路径，校验路径安全性（防目录穿越攻击）
2. **扫描文件树**：确认是 Java 项目，获取项目结构概览
3. **构建工具集**：`build_tools(repo_path)` 创建 4 个工具供 Agent 使用：
   - `route_map`：扫描 Spring `@*Mapping` 注解，发现全部 HTTP 接口
   - `read_file`：读文件内容（带行号、范围、路径安全校验）
   - `search_code`：跨文件正则/关键词搜索
   - `list_files`：列目录内容
4. **包装执行器**：`make_tool_executor(tools)` 把工具字典包装成可调用对象

**产出**: `RepoInfo(repo_path="/tmp/clone-xxx", repo_name="spring-shop")`

**DB 写入**: `tasks.status` 更新为 `preparing`

---

### 4.3 node_gitnexus_index -- GitNexus 索引

**代码文件**: `orchestration/nodes.py` -> `node_gitnexus_index()` -> `MainAgent.dispatch_gitnexus_index()`

这个节点调用 GitNexus 对代码仓库构建索引（调用关系图），然后根据索引结果走不同的分支：

1. 执行 `gitnexus analyze` 构建代码索引（解析 Java 源码的调用关系）
2. **索引成功** -> 从索引导出接口数据（HTTP 方法、路径、Controller、源码位置），写入 `endpoints` 表
3. **索引失败** -> 返回失败结果，由图的条件边进入资产测绘兜底分支

**条件分支**（方案文档第五节的三个分支）：

| 索引结果 | 审计模式 | 下一步 | 说明 |
|---------|---------|--------|------|
| 成功 | 任意 | 跳过 asset_mapping，直接 arch_audit | 复用索引接口数据 |
| 失败 | full_project | asset_mapping（全量兜底） | route_map 扫描全部接口 |
| 失败 | interface | asset_mapping（受限模式） | 仅扫描指定接口相关模块 |

**假设本例索引成功** -> 12 个接口导出入库。

`endpoints` 表写入（每条接口一行）：

| 字段 | 示例值 | 说明 |
|------|--------|------|
| id | 1, 2, 3, ... | 自增主键 |
| task_id | task_1783090000_a1b2c3d4 | 关联的任务 ID |
| http_method | GET | HTTP 方法 |
| path | /api/products | 接口路径 |
| controller | ProductController | Controller 类名 |
| function_name | listProducts | 方法名 |
| file_path | src/main/java/.../ProductController.java | 源码文件 |
| start_line | 45 | 起始行号 |
| auth_status | unknown | 鉴权状态（架构审计后更新） |
| auth_methods | [] | 鉴权方式（架构审计后更新） |

**State 更新**: `index_status="success"`, `require_asset_fallback=False`, `endpoints_count=12`

---

### 4.4 node_asset_mapping -- 资产测绘兜底（本例跳过）

索引成功时此节点不执行。仅在索引失败时触发，作为兜底方案：

- **全项目模式**：使用 `route_map` 工具扫描所有 `@GetMapping`/`@PostMapping` 等注解，
  提取项目全量接口，写入 `endpoints` 表补齐
- **受限模式**（指定接口 + 索引失败）：仅扫描用户指定接口相关的源码模块，
  尽力补齐这些接口的源码入口、参数、调用关系。
  此时架构审计的全局覆盖性结论会标记为"不可判定（索引缺失）"，不会臆测全局。

---

### 4.5 node_arch_audit -- 架构审计

**代码文件**: `orchestration/nodes.py` -> `node_arch_audit()` -> `MainAgent.dispatch_arch_audit()` -> `ReconAgent.run_arch_audit()`

架构审计 Agent 是四大固定角色之一，负责全局鉴权和过滤器的审计。
它执行方案文档第八节的 7 个步骤：

1. 识别项目全部顶层鉴权方式（如 Spring Security / Shiro / JWT / 自定义 Filter）
2. 判断鉴权逻辑是否存在
3. 判断每个接口是否鉴权
4. 判断每个接口使用哪种鉴权方式
5. 扫描顶层全局输入/输出拦截逻辑（如 XSS Filter、SQL 注入过滤器）
6. 判断全局防护是否存在
7. 判断全局防护的作用范围和有效性

**产出数据 -- 三个目的地**：

**（1）`security_profile` 表**（项目级安全画像，1 行）：

| 字段 | 示例值 | 说明 |
|------|--------|------|
| auth_framework | Spring Security | 鉴权框架 |
| auth_mechanism | JWT + Session | 鉴权机制 |
| tech_stack | ["spring-boot", "mybatis", "redis"] | 技术栈 |
| has_global_input_filter | true | 是否有全局输入过滤 |
| has_global_output_filter | false | 是否有全局输出过滤 |
| input_filter_conclusion | {"component": "XssFilter", ...} | 输入过滤详情 |
| summary | Spring Security + JWT 鉴权，全局 XSS 过滤器覆盖 | 概要总结 |

**（2）`endpoints` 表更新**（每个接口的鉴权字段）：

| 接口 | auth_status | auth_type | auth_methods |
|------|-------------|-----------|-------------|
| GET /api/products | auth | Spring Security | ["jwt"] |
| POST /api/login | unauth | none | [] |
| GET /api/admin/users | auth | Spring Security | ["jwt", "role_admin"] |

**（3）`blackboard_facts` 表写入**（全局过滤结论，带作用域）：

方案文档第八节要求：顶层鉴权结论只落库，不写黑板；
全局输入/输出过滤结论写入黑板（带作用域 + 证据完整度等级），供后续终审降级门控使用。

| 字段 | 示例值 | 说明 |
|------|--------|------|
| kind | global_input_filter | 事实类型 |
| name | XssFilter | 过滤器名称 |
| written_by | arch_audit | 写入者 |
| conclusion | 全局 XSS 过滤，覆盖全部接口 | 结论 |
| scope_endpoint_ids | [1, 2, 3, ..., 12] | 作用域：覆盖哪些接口 |
| scope_vuln_types | ["xss"] | 作用域：覆盖哪些漏洞类型 |
| evidence_grade | partial | 证据完整度等级 |

**DB 写入**: `tasks.status` 更新为 `recon_running`

---

### 4.6 node_reflection_auth -- 一阶段复审（架构后复审）

**代码文件**: `orchestration/nodes.py` -> `node_reflection_auth()` -> `MainAgent.dispatch_reflection_auth()` -> `orchestration/review.py` -> `persist_arch_reviews()`

**触发时机**：架构审计完成后、漏洞审计启动前。

复审 Agent 独立重读源码，对架构审计的结论做二次验证（方案文档第九节）。
这个阶段不判断漏洞风险，只校验鉴权和过滤结论是否可信：

1. 校验鉴权方式识别是否准确
2. 判断鉴权是否真实有效（Filter 是否真的注册生效、URL pattern 是否覆盖、白名单是否误放行）
3. 校验接口鉴权结论是否准确
4. 校验输入/输出过滤是否准确

鉴权是否有效的核心检查项：
- 鉴权组件是否注册生效
- Filter / Interceptor / AOP 是否真的执行
- URL pattern 是否覆盖目标接口
- 白名单是否误放行
- JWT 是否校验签名、过期时间
- 网关鉴权是否存在后端直连绕过

**产出数据**：

**`endpoints` 表更新**（复审字段，方案文档第九节）：

| 字段 | 示例值 | 说明 |
|------|--------|------|
| auth_review_status | confirmed | 复审结论：confirmed/disagree/deferred |
| auth_effective | true | 鉴权是否真实有效 |
| auth_bypass_risk | false | 是否存在绕过风险 |
| auth_review_reason | SecurityConfig 覆盖 /api/**，白名单仅 /api/login | 复审理由 |
| auth_review_evidence | [{"file": "SecurityConfig.java", "line": 28}] | 复审证据 |
| auth_review_evidence_grade | complete | 证据完整度 |
| has_quality_issue | false | 是否有质量问题（证据不足时为 true） |

**`security_profile` 表更新**（过滤复审字段）：

| 字段 | 示例值 |
|------|--------|
| filter_review_status | confirmed |
| filter_effective | true |
| filter_scope | {"has_global_input_filter": true, ...} |

**`review_log` 表写入**（append-only，每次复审追加一行）：

方案文档第七节要求：所有复审结论的过程和依据写入 append-only 的 `review_log` 表，
主表只保留最终态。DB 触发器禁止对 `review_log` 做 UPDATE/DELETE，保证可追溯。

| 字段 | 示例值 | 说明 |
|------|--------|------|
| stage | arch_review | 复审阶段 |
| target_type | auth | 复审对象类型 |
| target_id | 3 | 接口 ID |
| field_changed | auth_review_status | 改动的字段 |
| original_value | auth | 原始值 |
| revised_value | confirmed | 修正后的值 |
| verdict | agree | 裁决 |
| reason | SecurityConfig 覆盖确认 | 理由 |
| evidence_grade | complete | 证据完整度 |

---

### 4.7 node_audit -- 漏洞审计

**代码文件**: `orchestration/nodes.py` -> `node_audit()` -> `MainAgent.dispatch_audit()` -> `AuditAgent.run_all()`

漏洞审计 Agent 是四大固定角色之一。它对外是一个图节点，内部派生受控并发的 sub-agent。
采用两级结构：

**阶段 A：粗规划**

1. 从 DB 读取全部接口 + 安全画像 + `vuln_catalog.json`（19 种漏洞类型）
2. LLM 根据技术栈/接口特征/任务属性裁剪审计类型
   - 例如：Java 项目跳过 PHP 专有漏洞；ToB 重视鉴权/越权，ToC 重视 XSS/信息泄露
3. 产出 `audit_plan`：

```json
{
  "selected_types": ["sqli", "idor", "xss", "auth_bypass", "ssrf", "info_leak"],
  "skipped_types": [
    {"type": "xxe", "reason": "无 XML 解析"},
    {"type": "ldap_injection", "reason": "无 LDAP 组件"}
  ],
  "priority": {"sqli": "critical", "idor": "high"}
}
```

如果用户指定了检测类型，只检测用户指定的；未指定则检测系统当前启用的全部类型。
实验性类型（业务逻辑/竞态）的结果会单独标注。

**阶段 A 补充：防护发现**

4. `run_protection_discovery()` -- LLM 识别项目通用的过滤工具类和防护函数
5. 将防护线索写入 `blackboard_facts`（kind=sanitizer，written_by=vuln_audit，evidence_grade=weak）
   - 这些线索只作为提示，不直接用于降级（降级需要终审重新验证调用链）

**阶段 B：逐接口审计（受控并发 sub-agent）**

6. 每个接口 -> GitNexus 预提取（Controller -> Service -> DAO 完整调用链源码）
7. 组装 JSON 数据包，包含：接口信息 + 源码位置 + 参数信息 + 鉴权结论 + 全局过滤标记 +
   业务属性 + 黑板防护线索（仅作提示） + 用户指定漏洞检测类型
8. 每个 endpoint_auditor sub-agent 做深度审计（ReAct 循环：思考 -> 调工具 -> 观察 -> 结论）
9. 并发受 `Semaphore(max_endpoint_concurrency_per_task)` 限制，防止数百接口同时打爆 LLM
10. 单接口失败不阻塞其他接口（部分成功），失败的接口在报告中标注原因
11. 原始扫描结果写入 `vulnerabilities` 表

**`vulnerabilities` 表写入**（每条漏洞，方案文档第十一节）：

| 字段 | 示例值 | 说明 |
|------|--------|------|
| id | uuid | 漏洞唯一 ID |
| endpoint_id | 3 | 关联的接口 ID |
| vuln_type | sqli | 漏洞类型 |
| maturity | stable | 检测成熟度（stable/experimental） |
| severity | high | 原始风险等级 |
| evidence | [{"file":"ProductDao.java","line":78,...}] | 证据（调用链、代码位置） |
| status | open | 原始状态（终审后更新） |

假设本例审计发现 5 条漏洞：2 个 SQL 注入 + 1 个 IDOR + 1 个 XSS + 1 个信息泄露。

**DB 写入**: `tasks.status` 更新为 `audit_running`

---

### 4.8 node_reflection_vuln -- 二阶段终审（漏洞后终审）

**代码文件**: `orchestration/nodes.py` -> `node_reflection_vuln()` -> `MainAgent.dispatch_reflection_vuln()` -> `orchestration/review.py` -> `persist_vuln_reviews()`

**触发时机**：漏洞审计结果入库后。

终审 Agent 是复审角色的第二阶段，对每条漏洞做最终风险裁决（方案文档第十二节）。

终审对象：
1. **所有有漏洞结果的接口**（逐条接口、逐条漏洞判断）
2. **无漏洞但鉴权风险的接口**（无鉴权/鉴权无效/鉴权可绕过/公网可访问 -> 访问控制风险终审）
   - 这是为了避免遗漏"无鉴权但本轮未扫出注入类漏洞"的接口，因为无鉴权本身就是高危

终审判断内容：
1. 接口是否能匹配到鉴权结论
2. 当前漏洞是否触发黑板事实
3. 黑板防护事实是否适用于当前接口/参数/漏洞类型（作用域校验）
4. 是否存在完整调用链证据
5. 是否泄漏严重敏感信息
6. 结合鉴权/防护/业务属性计算最终风险
7. 标记漏洞最终状态：**有效(confirmed) / 误报(false_positive) / 待确认(deferred)**

**黑板门控（反漏报核心机制）**：

方案文档第四节/第十二节的核心设计：黑板防护事实只是线索，绝不能单独作为降级的充分条件。
降级/判误报必须同时满足以下全部条件（缺一不可）：

- 当前接口确实经过该防护
- 当前参数被该防护处理
- 防护类型匹配漏洞类型
- 有完整调用链证据（EvidenceGrade = COMPLETE）
- 不存在绕过路径
- 黑板事实作用域覆盖当前接口/参数/漏洞类型

任一条件不满足 -> 不降级，标 `deferred`（待确认）。
安全审计中漏报比误报危险，所以证据不足时宁可标"待确认"，不做降级。

证据完整度等级（EvidenceGrade，方案文档第四节）：

| 等级 | 含义 | 决策绑定 |
|------|------|---------|
| COMPLETE | 完整调用链 + 明确 source + 明确 sink + 无绕过 | 判有效/降级/误报的必要条件 |
| PARTIAL | 部分证据，调用链断裂或 source/sink 不明确 | 标待确认 |
| WEAK | 仅规则命中，无调用链证据 | 标待确认 |
| CONFLICT | 证据相互矛盾 | 标待确认 |

**产出数据**：

**`vulnerabilities` 表更新**（终审最终态，方案文档第十二节）：

| 字段 | 有效(confirmed) | 待确认(deferred) | 误报(false_positive) |
|------|-----|-----|-----|
| status | confirmed | deferred | false_positive |
| original_severity | high | high | medium |
| final_severity | high | (null) | (null) |
| evidence_grade | complete | partial | complete |
| risk_adjustment_reason | (空) | 复审建议降级但未过门控 | 门控通过，防护完整覆盖 |
| risk_adjustment_evidence | [] | [{...}] | [{...}] |
| quality_issue_flag | false | true | false |
| quality_issue_reason | (空) | 证据不足 | (空) |
| sensitive_data_impact | false | false | false |
| reflection_verdict | agree | disagree_keep | disagree_modify |

**`endpoints` 表更新**（接口最终态，方案文档第十二节）
由 `_persist_endpoint_final_state()` 从漏洞表聚合回写：

| 字段 | 有漏洞接口示例 | 无漏洞但有鉴权风险示例 | 说明 |
|------|-----|-----|------|
| max_final_risk_level | high | (null) | 最高最终风险等级 |
| has_confirmed_vulnerability | true | false | 是否有确认的漏洞 |
| has_sensitive_data_leak | false | false | 是否有敏感信息泄漏 |
| has_access_control_risk | false | true | 是否有访问控制风险 |
| has_quality_issue | false | false | 是否有质量问题 |
| final_review_status | completed | completed | 终审状态 |
| final_review_summary | confirmed vulns (max=high) | access-control risk | 终审摘要 |

**`review_log` 表写入**（每条漏洞复审追加一行，append-only）：

| 字段 | 示例值 |
|------|--------|
| stage | final_review |
| target_type | vulnerability |
| target_id | uuid (漏洞 ID) |
| field_changed | status |
| original_value | open |
| revised_value | confirmed |
| verdict | confirmed_agree |
| reason | 复审同意原结论 |
| evidence_grade | complete |

---

### 4.9 node_report -- 报告生成

**代码文件**: `orchestration/nodes.py` -> `node_report()` -> `MainAgent.dispatch_report()` -> `ReportAgent.generate_from_db()`

报告生成是最后一个节点，产出最终审计报告：

1. **漏洞总结**：先执行 `dispatch_summary()` -- LLM 生成漏洞总结 + 链式攻击分析，
   存入 `tasks.audit_plan` JSONB 字段
2. **读取数据**：`ReportAgent.generate_from_db(task_id)` 从数据库读取全部审计产出：
   - `tasks` 行（含漏洞总结和链式攻击分析）
   - `endpoints` 行（含终审最终态字段）
   - `vulnerabilities` 行（含终审最终态字段）
   - `security_profile` 行（安全画像）
3. **组装上下文**：`build_report_context()` 把数据组装成 `ReportContext`，
   `_build_summary()` 计算方案文档第十五节要求的全部聚合统计
4. **渲染报告**：`render_template()` 用 Jinja2 模板渲染
5. **持久化**：写入 `reports` 表

**`_build_summary()` 产出的聚合统计**（方案文档第十五节要求的全部字段）：

```python
{
    "total_endpoints": 12,                    # 接口总数
    "audited_endpoints": 12,                  # 已审计接口数
    "total_vulnerabilities": 5,               # 漏洞总数
    "confirmed_count": 3,                     # 有效漏洞数
    "false_positive_count": 1,                # 误报数
    "deferred_count": 1,                      # 待确认数
    "by_severity": {"high": 2, "medium": 2, "low": 1},  # 高危/中危/低危数量
    "by_vuln_type": {"sqli": 2, "idor": 1, "xss": 1, "info_leak": 1},
    "unauth_endpoints": 1,                    # 无鉴权接口数量
    "ineffective_auth_endpoints": 0,          # 鉴权无效接口数量
    "bypass_endpoints": 0,                    # 鉴权可绕过接口数量
    "access_control_risk_endpoints": 1,       # 访问控制风险接口数量
    "sensitive_leak_endpoints": 1,            # 存在敏感信息泄漏接口数量
    "quality_issue_endpoints": 1,             # 存在质量问题接口数量
    "experimental_count": 0,                  # 实验性检测类型结果数
}
```

**`reports` 表写入**：

| 字段 | 示例值 |
|------|--------|
| task_id | task_1783090000_a1b2c3d4 |
| template_id | 1 |
| format | markdown |
| content | # 代码安全审计报告 ... |

**DB 写入**: `tasks.status` 更新为 `report_running` -> 最终变为 `completed`

---

## 5. 最终输出

### 5.1 数据库中的完整数据

全流程结束后，以下表有数据（方案文档第十五节：最终结论以这些表的回写结果为准）：

| 表 | 行数 | 内容 |
|----|------|------|
| tasks | 1 | 任务主表，status=completed，含漏洞总结 |
| endpoints | 12 | 接口资产 + 鉴权结论 + 复审结论 + 终审最终态 |
| security_profile | 1 | 项目安全画像（鉴权框架/过滤/复审结论） |
| vulnerabilities | 5 | 漏洞原始结果 + 终审最终态 |
| blackboard_facts | 2+ | 全局过滤事实 + 防护线索（带作用域） |
| review_log | 17+ | 每次复审一行（arch_review + final_review），append-only |
| reports | 1 | 最终审计报告 |
| agent_runs | 1+ | Agent 运行记录 |
| agent_events | N | SSE 事件流（思考过程/工具调用/发现等） |
| llm_calls | N | 每次 LLM 调用记录（tokens/耗时/模型） |

### 5.2 最终报告内容

报告包含以下部分（方案文档第十五节要求的全部内容）：

```
# 代码安全审计报告

仓库: https://github.com/example/spring-shop.git
审计模式: full_project
项目类型: toc
生成时间: 2026-07-04T10:00:00Z

一、安全画像
  鉴权框架: Spring Security
  鉴权机制: JWT + Session
  全局输入过滤: 有
  全局输出过滤: 无

二、审计统计
  接口总数: 12
  已审计接口数: 12
  漏洞总数: 5
  有效漏洞: 3
  误报: 1
  待确认: 1

  鉴权与访问控制:
    无鉴权接口: 1
    鉴权无效接口: 0
    鉴权可绕过接口: 0
    访问控制风险接口: 1

  其他指标:
    存在敏感信息泄漏接口: 1
    存在质量问题接口: 1
    实验性检测类型结果: 0

三、漏洞详情
  (逐接口列出漏洞 + 证据 + 调用链 + 复审结论)
```

### 5.3 可消费的最终结论

方案文档第十六节核心原则：**最终可消费结论只以接口主表和漏洞结果表的回写结果为准**。

查询不同维度的结论：

| 查什么 | 查哪张表 | 看哪些字段 |
|--------|---------|-----------|
| 接口最终风险 | endpoints | max_final_risk_level / has_confirmed_vulnerability / has_access_control_risk |
| 漏洞终态 | vulnerabilities | status(confirmed/false_positive/deferred) / final_severity / evidence_grade |
| 改判过程 | review_log | append-only，可追溯每次复审的原始值/修正值/原因/证据 |
| 防护线索 | blackboard_facts | 带作用域，仅作提示，不单独作为降级依据 |
| 完整报告 | reports | 渲染好的报告内容 |

---

## 6. 断点恢复机制

方案文档第一节/第六节要求：长任务通过 LangGraph checkpoint 支持中断恢复。

进程崩溃或重启后的恢复流程：

1. **检测超时任务**：TaskScheduler 扫描 `lease_expires_at < NOW()` 的运行态任务，标记为 stuck
2. **自动退避重试**：stuck 任务在 `max_retries` 次内自动重排队（设置 `next_retry_at`）
3. **断点续跑**：重试时 `graph_task_executor` 检测到 checkpoint 存在且未完成，调用 `resume_audit`
4. **跳过已完成节点**：LangGraph 从最近 checkpoint 恢复，跳过 `completed_phases` 中的节点
5. **重建中间状态**：重量级数据（endpoints/security_profile/findings）从 DB 重新加载（`_hydrate_endpoints`）
6. **重建运行时**：不可序列化对象（LLM/tools/回调）由 `attach_runtime` 重新注册

---

## 7. 并发与预算护栏

方案文档第六节要求：中大型项目数百接口 x 十余种漏洞类型会产生数千次 LLM 调用，必须有限流、预算、超时、重试与断点恢复。

| 护栏 | 机制 | 代码文件 | 说明 |
|------|------|---------|------|
| 接口并发上限 | Semaphore(max_endpoint_concurrency_per_task) | orchestration/concurrency.py | 限制同时审计的接口数 |
| 任务级 LLM 调用上限 | RuntimeLimits.max_llm_calls | core/runtime_limits.py | 超限抛 BudgetExceededError |
| 任务级费用上限 | RuntimeLimits.max_cost_cents | core/runtime_limits.py | 超限抛 BudgetExceededError |
| 单接口超时 | asyncio.wait_for(timeout) | orchestration/concurrency.py | 超时判失败进入重试 |
| 子任务重试 | 指数退避 _run_with_retry | orchestration/concurrency.py | 失败后退避重试，达上限标记 failed |
| 预算接近阈值 | TaskBudget.near_limit | orchestration/concurrency.py | 用量>=90%时降级为仅高危类型 |
| 部分成功 | 单接口失败不阻塞其他 | orchestration/concurrency.py | 失败接口在报告中标注原因 |
| 进程级并发 | ConcurrencyGates | core/runtime_limits.py | MAX_CONCURRENT_TASKS / GLOBAL_LLM_CONCURRENCY |

---

## 8. 四大固定角色 Agent 与图节点的对应关系

方案文档第一节定义了四大固定角色 Agent，它们对应图中的固定节点：

| 固定角色 Agent | 图节点 | 职责 |
|---------------|--------|------|
| 资产测绘 Agent | node_asset_mapping | 索引失败时兜底扫描源码，提取接口 |
| 架构审计 Agent | node_arch_audit | 全局鉴权 + 全局过滤审计，落库 + 安全画像 + 黑板 |
| 漏洞审计 Agent | node_audit | 逐接口漏洞扫描（内部派生受控并发 sub-agent） |
| 复审 Agent | node_reflection_auth + node_reflection_vuln | 分两阶段：架构后复审 + 漏洞后终审 |

> "单接口一个 sub-agent"是漏洞审计节点**内部**动态派生的受控并发子任务，不属于图节点层级。
> 四大 Agent 是图中的固定角色节点，两者层级不同。
