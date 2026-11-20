# 简历项目面试问答总结 — 多 Agent 白盒代码安全审计系统

> 基于 `audit-system` 代码库整理。若将此项目写入简历，面试官大概率会从**项目动机 → 架构设计 → 核心技术细节 → 难点与取舍 → 效果与反思**这条线追问。

---

## 一、简历上建议怎么写（30 秒版）

**项目名称**：多 Agent 白盒代码安全审计系统（Aisast / audit-system）

**一句话**：基于 LLM 的多智能体流水线，对 Java Web 项目进行静态代码审计，自动发现 SQL 注入、越权、鉴权缺失等漏洞并生成可推修报告。

**技术关键词**：Python · FastAPI · LangGraph · PostgreSQL · ReAct Agent · SSE · GitNexus · 多 Provider LLM

**你的职责（按实际填写）**：
- 设计/实现多 Agent 审计流水线（资产测绘 → 架构审计 → 漏洞审计 → 复审 → 报告）
- 实现 EndpointAuditor 单接口深度审计 Sub-Agent（ReAct + 源码预提取）
- 搭建 TaskScheduler（租约/心跳/stuck 检测）与 SSE 实时事件流
- 统一 LLM 客户端（OpenAI/Anthropic 双协议、重试熔断、Token 预算）
- 编写 600+ 单元/集成测试，覆盖编排、Agent 契约、持久化

---

## 二、项目架构速览（面试前必须能画出来）

```
用户 Web UI (FastAPI + SSE)
        ↓ 创建 pending 任务
TaskScheduler Worker (FOR UPDATE SKIP LOCKED 领任务)
        ↓ 租约 + 心跳 + RuntimeLimits 预算门闩
LangGraph 状态机 (PostgreSQL Checkpointer 断点恢复)
        ↓
Orchestrator 阶段调度 (不调 LLM，只做数据拼装/并发/入库)
        ↓
固定角色 Agent (ReAct 循环)
  · AssetMappingAgent   — 接口发现
  · ArchAuditAgent      — 鉴权/过滤架构审计
  · ReflectionAgent     — 独立复审，抑制幻觉
  · EndpointAuditor     — 每接口一个 Sub-Agent，深度漏洞审计
  · ReportAgent         — Jinja2 报告渲染
        ↓
PostgreSQL (tasks/endpoints/vulnerabilities/agent_events/...)
```

**流水线顺序**：

```
intent → prepare → gitnexus_index → asset_mapping → arch_audit
  → reflection_auth → audit(并发 EndpointAuditor) → reflection_vuln → report
```

**三个核心设计原则**（文档反复强调，面试加分）：

1. **Agent 与模型解耦**：流程、证据格式、状态管理由 Agent 层控制；模型只负责代码理解与推理。
2. **DB 是真相源**：任务状态、事件序列、审计产出以 PostgreSQL 为准；SSE 队列只是低延迟加速。
3. **硬预算门闩**：LLM 调用数、工具调用数、成本、墙钟时间由 RuntimeLimits 强制约束，模型无法绕过。

---

## 三、高频面试问题分类汇总

### A. 项目背景与动机（必问）

| 问题 | 考察点 | 建议回答要点 |
|------|--------|--------------|
| 为什么做这个项目？解决什么痛点？ | 业务理解 | 人工白盒审计耗时长、覆盖不全、报告质量依赖个人经验；LLM 可加速代码理解，但直接让模型「扫一遍代码」幻觉高、不可推修 |
| 和 DAST/SAST 工具（SonarQube、Semgrep）有什么区别？ | 定位清晰 | 本系统是 **LLM 驱动的语义审计**，擅长理解业务逻辑、鉴权链路、跨层调用；不是规则引擎，强调 **证据链 + 可推修报告** |
| 为什么选 Java Web 首期？ | 范围控制 | Spring `@*Mapping` 可脚本化发现接口；GitNexus 对 Java 调用链索引成熟；WebGoat 等靶场可验证 |
| 项目的三个核心指标是什么？ | 是否读过方案 | ① 漏洞发现覆盖率（漏报率）② 复审消除幻觉（误报率）③ 报告可直接推修 |

---

### B. 多 Agent 架构设计（核心，几乎必问）

| 问题 | 考察点 | 建议回答要点 |
|------|--------|--------------|
| 为什么用多 Agent 而不是单个 Agent 端到端？ | 架构能力 | 职责分离：测绘/架构/漏洞/复审/报告各阶段上下文不同；单 Agent 上下文爆炸、难以并发；Reflection 需**独立读源码**避免确认偏误 |
| 几个 Agent？各自职责？ | 系统设计 | 6 大固定角色 + 漏洞审计内部动态 Sub-Agent（EndpointAuditor，每 HTTP 接口一个） |
| Agent 之间怎么通信？ | 数据流 | **构造函数注入 + 返回值 + TaskHandoff**，数据在 Orchestrator 内存流转；没有用 MessageBus/LangChain |
| 为什么不用 LangChain / CrewAI / AutoGen？ | 技术选型 | 需要精确控制 ReAct 终止条件、预算门闩、DB 持久化；框架抽象过重，手写更可控；LangGraph 只用于**状态机编排 + checkpoint** |
| LangGraph 和 Orchestrator 怎么分工？ | 分层理解 | LangGraph 管控制流（阶段顺序、条件分支、断点恢复）；Orchestrator.dispatch_* 管实际工作（子 Agent 调度、DB 写入、进度事件） |
| 子 Agent 失败会不会拖垮整个任务？ | 容错设计 | **不会**。phase_errors 记录后继续下一阶段；per_endpoint 预算超限只标记该接口 failed；任务级预算超限才 stuck |
| 什么是 TaskHandoff？ | 阶段交接 | 结构化 handoff 对象，携带上游摘要（summary/key_findings），供下游 Agent 知情参考；Reflection 仍须独立读源码验证 |

---

### C. ReAct 循环与 Agent 引擎（深挖技术）

| 问题 | 考察点 | 建议回答要点 |
|------|--------|--------------|
| ReAct 是什么？你们怎么实现的？ | 核心引擎 | Thought → Action → Action Input → Observation 循环；`BaseAgent.run()` 是系统核心 |
| 为什么不用 LLM Function Calling？ | 关键设计决策 | 避免 `tool_call_id` 多线程问题；采用**纯文本 ReAct**，工具描述注入 system prompt，Observation 作为 user 消息回传 |
| 有哪些终止条件？ | 健壮性 | 6 类：max_iterations / Final Answer / 用户取消 / 连续空响应 / 连续格式错误 / 不可恢复错误 |
| 怎么防止 Agent 死循环？ | 工程经验 | 同一工具+同一参数连续 3 次告警；工具失败 3 次建议跳过；子 Agent 重复调度 ≥2 次告警 |
| 上下文太长怎么办？ | Token 管理 | ContextManager 超 90% token_budget 触发 LLM 压缩摘要；保留最近 N 轮完整对话；压缩失败降级裁剪 50% |
| 4 个取消检查点在哪？ | 可取消长任务 | 迭代开始 / LLM 调用前 / 流式输出后 / 工具执行后 |

---

### D. 漏洞审计阶段（EndpointAuditor，重点）

| 问题 | 考察点 | 建议回答要点 |
|------|--------|--------------|
| 漏洞审计怎么做的？ | 核心流程 | **调度层不调 LLM**；为每个接口拼 business JSON + 预提取源码 → 创建 EndpointAuditor → LLM#1 选漏洞类型 → LLM#2 ReAct 深审 |
| 为什么每接口一个 Sub-Agent？ | 并发与上下文 | 接口间上下文隔离；可信号量并发（默认 4）；避免单上下文塞入全部接口代码 |
| 双源码通道是什么？ | 证据设计 | 通道1：GitNexus 预提取 handler + callee 完整源码进初始 prompt；通道2：ReAct 中 read_file/search_code 补读更深调用链 |
| GitNexus 是什么？没有索引怎么办？ | 降级策略 | 代码索引与调用关系工具；无 `.gitnexus` 时 local_preextract：read_file 读 handler + 正则扫 callee + search_code 补片段 |
| 怎么防止 LLM 编造文件路径/行号？ | 幻觉抑制 | prompt 约束 + 证据必须引用真实源码；Reflection 独立验证；evidence 需 file_path/start_line/source_snippet |
| vuln_catalog 是什么？ | 知识管理 | `data/vuln_catalog.json`，漏洞类型的唯一来源；EndpointAuditor 选的 selected_types 必须在 catalog 中 |
| Skill 系统怎么用？ | 可选增强 | `data/skills/**/SKILL.md`，按 vuln_type/language 匹配；**默认关闭**，配置页热加载 |

---

### E. 复审 Agent 与幻觉治理（差异化亮点）

| 问题 | 考察点 | 建议回答要点 |
|------|--------|--------------|
| LLM 审计最大的问题是幻觉，你们怎么解决？ | 核心难点 | 三道关：① 证据格式约束（EvidenceGrade、dedupe_and_cap）② ReflectionAgent 独立读源码二次验证 ③ 报告 Agent 基于复审后可信漏洞输出 |
| Reflection 和 Audit 有什么区别？ | 角色边界 | Reflection **不接收预提取源码**，自己调工具读；只产出异议反馈，不覆盖原结论；原 Agent 保留最终决定权 |
| 复审结论有哪些类型？ | 领域建模 | agree / disagree_false_positive / disagree_severity / disagree_missed / insufficient_evidence |
| 鉴权审计和漏洞审计的复审一样吗？ | 分阶段 | reflection_auth 审 auth_status/filter；reflection_vuln 审每条 finding |

---

### F. 任务调度与分布式语义（后端工程）

| 问题 | 考察点 | 建议回答要点 |
|------|--------|--------------|
| 任务怎么从创建到执行？ | 异步架构 | Web 只 INSERT pending 行；TaskScheduler Worker 轮询 `FOR UPDATE SKIP LOCKED` 领取 |
| 租约机制怎么设计？ | 分布式基础 | lease_owner + lease_expires_at + heartbeat；超时标记 stuck；recover_stale_tasks 启动时恢复 |
| 多 Worker 会不会重复执行？ | 并发安全 | PostgreSQL 行锁 SKIP LOCKED；同一任务只有一个 worker 持有租约 |
| RuntimeLimits 有哪些预算？ | 成本控制 | hard_deadline / max_llm_calls / max_tool_calls / max_cost / max_endpoints |
| 任务状态机有哪些状态？ | 状态管理 | pending → preparing → recon_running → audit_running → report_running → completed；另有 failed/stuck/cancelled |
| LangGraph checkpoint 存在哪？ | 断点恢复 | PostgreSQL（langgraph-checkpoint-postgres）；thread_id = task_id；长任务可中断续跑 |

---

### G. 实时事件与 Web 层

| 问题 | 考察点 | 建议回答要点 |
|------|--------|--------------|
| SSE 怎么实现的？ | 实时通信 | EventManager：DB 持久化 + asyncio.Queue 实时推送；sequence 原子递增 |
| 为什么 DB 和 Queue 双写？ | 一致性 | DB 是真相源（历史回放、断线续传）；Queue 只降延迟；thinking_token/heartbeat 不入 DB |
| SSE 什么时候断开？ | 生命周期 | 收到 task_complete / task_error / task_cancel / task_stuck 终结事件 |
| Web-only 模式是什么？ | 降级 | 无 PostgreSQL 时只启动 UI 和配置管理，不跑审计任务 |

---

### H. LLM 层（工程化能力）

| 问题 | 考察点 | 建议回答要点 |
|------|--------|--------------|
| 怎么支持多个 LLM Provider？ | 抽象设计 | LLMClient 统一 chat()；OpenAI 兼容 + Anthropic 原生双协议；Message dataclass 内部流转 |
| 国产模型兼容做了什么？ | 踩坑经验 | XML tool_calls 降级解析（`<function_calls>` / `<invoke>`）；DeepSeek reasoning_content 跳过 temperature |
| 重试和熔断怎么做的？ | 稳定性 | with_retry 指数退避 + CircuitBreaker 按 key 独立熔断（llm:openai、tool:code_io） |
| LLM 配置怎么管理？ | 运维 | 三层优先级：WebUI runtime > .env > 代码默认值 |
| 怎么监控 LLM 用量？ | 可观测 | LLMMonitor 记录 model/provider/tokens/elapsed；写入 llm_usage.jsonl |

---

### I. 数据层与持久化

| 问题 | 考察点 | 建议回答要点 |
|------|--------|--------------|
| 用了哪些表？ | 数据建模 | tasks / endpoints / vulnerabilities / agent_runs / agent_events / agent_checkpoints / security_profile / report_templates / llm_configs 等 |
| 为什么用 PostgreSQL ENUM？ | 数据完整性 | 状态字段 DB 层 ENUM + Python str(Enum) + Pydantic 三重校验，防止 LLM 产出非法值入库 |
| vulnerabilities 怎么去重？ | 业务规则 | UNIQUE(task_id, endpoint_id, vuln_type)；evidence dedupe_and_cap 封顶 30 条 |
| 异步 ORM 怎么用的？ | Python 异步 | SQLAlchemy 2.0 + asyncpg + AsyncSession |

---

### J. 测试与质量（体现工程素养）

| 问题 | 考察点 | 建议回答要点 |
|------|--------|--------------|
| 怎么测 Agent？ | 测试策略 | 工厂模式注入 mock LLM/mock Agent；test_agent_contract 验证 IO 契约；不依赖真实 API |
| 有多少测试？ | 量化 | 约 **663** 个 pytest 用例，覆盖 orchestration、endpoint_auditor、scheduler、pipeline_wiring 等 |
| 怎么测 LangGraph 编排？ | 集成测试 | test_orchestration / test_pipeline_wiring 验证图节点接线与阶段顺序 |
| EventManager 怎么测？ | 依赖注入 | db_ops 接口抽象，测试注入内存实现，不依赖真实 Postgres |

---

### K. 系统设计开放题（Senior 岗常见）

| 问题 | 考察点 | 回答思路 |
|------|--------|----------|
| 如果接口有 1000 个，怎么优化？ | 扩展性 | 提高 EndpointAuditor 并发（信号量）；接口优先级队列；增量审计（跳过 success 端点）；GitNexus 预提取批量化 |
| 怎么降低 LLM 成本？ | 成本优化 | 预提取减少 read_file 轮次；规划阶段用便宜模型；上下文压缩；RuntimeLimits 硬封顶 |
| 怎么支持 Python/Go 项目？ | 扩展性 | route_map 换语言解析器；vuln_catalog 加 language 字段；Skill 按 language 匹配 |
| 如果 LLM 完全不可用？ | 降级 | 任务 stuck/failed；web-only 模式；已有 endpoints 可人工复审 |
| 怎么保证审计结果可审计（合规）？ | 可追溯 | agent_events 全链路留痕；evidence 含源码片段与行号；Reflection 异议单独记录 |
| 和 RAG 知识库方案比呢？ | 架构对比 | 本项目是 **Code-as-Context**（直接读源码）而非文档 RAG；Skill 是可选增强而非主路径 |

---

### L. 难点、踩坑与反思（Behavioral + 深度）

| 问题 | 考察点 | 建议准备的真实故事 |
|------|--------|-------------------|
| 项目中最大的技术难点？ | 问题解决 | 例：LLM 幻觉导致假阳性 → 引入 Reflection 独立读源码 + 证据分级；或 ReAct 格式不稳定 → 改纯文本 ReAct 弃 function calling |
| 做过什么性能优化？ | 工程深度 | GitNexus 预提取减少工具调用；有界并发；上下文压缩；SSE 高频事件不入 DB |
| 如果重做，会改什么？ | 反思能力 | 文档已知问题：Recon 阶段1 应用脚本直跑而非 LLM 发现端点；预提取 callee 链深度；持久化早期未完全接通 |
| 怎么评估系统效果？ | 指标意识 | WebGoat 靶场测试；漏报/误报率；报告推修可用性；LLM token 成本 per finding |
| Agent 输出不稳定怎么办？ | 鲁棒性 | 6 类终止 + 强制总结兜底；parse 失败重试；catalog 校验拦截非法 vuln_type；Pydantic 入库校验 |

---

## 四、必须能讲清楚的 5 个「杀手级」技术点

面试中如果时间紧，优先把下面 5 点讲透：

### 1. EndpointAuditor 双阶段 + 双通道

```
调度层（无 LLM）拼数据包
  → EndpointAuditor._run_endpoint_planning()  [LLM 选 vuln types]
  → EndpointAuditor.run() ReAct 深审         [LLM + read_file/search_code]
```

预提取是「被动通道」，ReAct 工具是「主动通道」—— 调用链没闭合时必须补读，禁止编造。

### 2. 纯文本 ReAct vs Function Calling

```python
# 不传 tools 给 LLM API
llm.chat(messages, tools=None)
# 工具描述写入 system prompt
# LLM 输出 Action: read_file / Action Input: {...}
# Observation 作为 user 消息回传
```

原因：避免 tool_call_id 线程问题；更好兼容国产模型 XML 输出。

### 3. LangGraph 只管控制流

- **LangGraph**：阶段顺序、条件分支（索引失败兜底、interface 模式）、PostgreSQL checkpoint
- **Orchestrator**：子 Agent 创建、DB upsert、progress_hook → SSE
- **重量级状态**（endpoints/findings）在 Orchestrator 实例上，不在 Graph State 里

### 4. Reflection 反幻觉三板斧

1. 独立读源码（不用上游预提取）
2. 只产异议，不覆盖原结论
3. evidence 必须可核验（file + line + snippet + grade）

### 5. 任务级硬预算

RuntimeLimits 在 Scheduler 和 Agent 检查点强制检查 —— 这是**系统级门闩**，LLM 无法通过 prompt injection 绕过。

---

## 五、可能被追问的代码位置（快速索引）

| 模块 | 路径 | 一句话 |
|------|------|--------|
| 启动入口 | `start.py` | Worker + FastAPI lifespan |
| LangGraph 图 | `orchestration/graph.py` | 拓扑 + 条件边 + checkpointer |
| 图节点 | `orchestration/nodes.py` | 接线 Orchestrator.dispatch_* |
| 漏洞审计编排 | `orchestration/stages/audit.py` | 并发 worker + 预提取 + 入库 |
| EndpointAuditor | `agents/endpoint_auditor.py` | 单接口 Sub-Agent |
| ReAct 引擎 | `core/agent_base.py` | 6 类终止 + 死循环检测 |
| LLM 客户端 | `core/llm.py` | 双协议 + 重试熔断 |
| 任务调度 | `core/task_scheduler.py` | 租约 + SKIP LOCKED |
| 事件流 | `core/event_manager.py` | DB 真相源 + SSE |
| 复审 Agent | `agents/reflection_agent.py` | 独立验证 + 异议 |
| 工具层 | `core/tools/` | route_map/read_file/search_code |
| Web API | `web/app.py` | CRUD + SSE |
| 测试 | `tests/` | 663 用例 |

---

## 六、简历关键词 → 面试官映射

| 简历写法 | 面试官可能追问 |
|----------|----------------|
| 「LangGraph 编排多 Agent 流水线」 | 为什么 LangGraph？和 MainAgent 硬编码比优劣？checkpoint 怎么存？ |
| 「ReAct Agent 框架自研」 | 为什么不用 LangChain Agent？终止条件？死循环检测？ |
| 「SSE 实时推送审计过程」 | 双写一致性？断线续传？ |
| 「PostgreSQL 异步 ORM + ENUM 约束」 | 为什么 ENUM？异步 session 管理？ |
| 「GitNexus 调用链预提取」 | 没有索引怎么降级？预提取深度？ |
| 「Reflection 抑制 LLM 幻觉」 | 和 RAG/CoT 比？独立读源码怎么实现？ |
| 「RuntimeLimits 成本预算控制」 | 具体哪些指标？超限怎么处理？ |
| 「663 单元测试」 | 怎么 mock LLM？怎么测编排？ |

---

## 七、面试前 Checklist

- [ ] 能在白板上画出完整流水线（6 阶段 + EndpointAuditor 并发）
- [ ] 能解释 ReAct 循环的 6 类终止条件
- [ ] 能说明为什么不用 Function Calling
- [ ] 能讲 EndpointAuditor 的「调度层无 LLM + Sub-Agent 有 LLM」分层
- [ ] 能解释 TaskScheduler 租约 + SKIP LOCKED
- [ ] 能说明 Reflection 如何抑制幻觉
- [ ] 能列举 3 个技术难点和解决方案
- [ ] 能诚实说明项目局限（如首期仅 Java、依赖 LLM 质量、长任务成本）
- [ ] 准备 1 个 WebGoat 或真实项目的审计案例（发现了什么、误报怎么处理）

---

## 八、诚实边界（被问到「效果怎么样」时）

建议如实表述，避免过度包装：

| 维度 | 现状 |
|------|------|
| 支持语言 | 首期 Java（Spring 接口发现） |
| 漏洞类型 | vuln_catalog 覆盖基础类型，持续扩充 |
| 依赖 | 需要 LLM API + PostgreSQL + 可选 GitNexus 索引 |
| 准确性 | LLM 驱动，Reflection 降误报，但无法保证零漏报 |
| 成本 | 每接口 2 段 LLM（规划 + ReAct），大项目需预算门闩 |
| 测试 | 663 自动化测试，含 WebGoat 输入场景 |

---

*文档生成依据：`README.md`、`docs/ARCHITECTURE.md`、`docs/vuln-audit-flow-detail.md`、`orchestration/`、`agents/`、`core/` 源码及测试集。*
