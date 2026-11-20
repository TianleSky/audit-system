# Codex 工作指南 — 白盒代码审计系统

> 本文档供 Codex（AI 编码代理）在服务器上接手本项目时阅读。目标：10 分钟内能定位代码、运行测试、安全地修改。配套的人类部署手册见 `DEPLOY.md`，需求规约见 `re.md`（3260 行，权威来源）。

---

## 0. 一句话定位

多 Agent 白盒代码安全审计系统：FastAPI + PostgreSQL + SSE，编排 Recon/Audit/Reflection/Report 智能体对代码仓库做自动化安全审计。Python 3.10+，全异步，374 个测试覆盖 14 个模块。**已全部实现完毕，不要推倒重来。**

---

## 1. 环境准备

项目根目录：`audit-system/`（以下命令都在此目录执行）。

### 1.1 依赖

依赖已装在 `_site/`（离线目录，已 gitignore）。`start.py` 和 `db/init_db.py` 会自动把 `_site` 加入 `sys.path`。若 `_site` 缺失，装到系统 Python：

```bash
python -m pip install fastapi "uvicorn[standard]" asyncpg "sqlalchemy[asyncio]" pydantic pydantic-settings openai anthropic jinja2 httpx rich pyyaml python-dotenv gitpython
```

测试还需：`pytest pytest-asyncio`（已在 _site）。

### 1.2 PYTHONPATH（手动跑脚本/测试时）

```bash
# Linux/macOS
export PYTHONPATH="$PWD:$PWD/_site"

# Windows PowerShell
$env:PYTHONPATH = "$PWD;$PWD\_site"
```

`start.py` 内部已做 `setup_path()`，跑 start.py 不需要手动设。

### 1.3 配置

```bash
cp .env.example .env
# 至少填 LLM_1_API_KEY；AGENT_DATABASE_URL 默认 postgresql://postgres:postgres@localhost:5432/audit
```

### 1.4 数据库

```bash
# 建库
psql -U postgres -d audit -f db/init.sql          # 幂等，可重复跑
# 或 Python 方式
python db/init_db.py                                # --drop 可重置
```

---

## 2. 运行与验证命令（背下来）

```bash
# 跑全部测试（374 个，离线，用 mock，不依赖 DB/LLM）
$env:PYTHONPATH = "$PWD;$PWD\_site"   # Windows
python -m pytest tests/ -p no:cacheprovider -q

# 起服务（完整模式，worker + web）
python start.py                       # 默认 0.0.0.0:7788
python start.py --web-only            # DB 不可用时降级（只起 web）
python start.py --port 8000           # 换端口

# 健康检查
curl http://localhost:7788/api/health # {"status":"ok"}

# 建库验证
psql -U postgres -d audit -c "\dt"                                  # 核心表(不含 sink_points)
psql -U postgres -d audit -c "SELECT count(*) FROM report_templates;" # 3
```

测试期望：`tests/` 约 470 passed(移除 sink 用例、skill 用例改为按开关启用后)。若数量变了，更新本文档和 DEPLOY.md。

---

## 3. 模块地图

```
agents/   main_agent(编排7阶段) recon_agent(发现/鉴权/过滤) audit_agent
          endpoint_auditor(双源+有界并发) reflection_agent(独立重读) report_agent
core/     config llm(+llm_config+llm_monitor) errors+retry+circuit_breaker
          context+agent_base(ReAct) tool_executor+skill_loader(可选,默认关)
          repo_manager report_renderer intent runtime_limits task_scheduler event_manager
db/       enums(14) schemas models session schema_init init.sql init_db
data/     vuln_catalog.json(内存,不入库) seeds/skills/(SQLi-JDBC/IDOR-REST)
tools/    mcp_servers/(skill_mcp, code_io_mcp)
web/      app.py(15路由) static/(SPA: index.html app.css app.js)
tests/    14 文件,与模块一一对应
```

模块编号对照（re.md）：M1 config / M2 llm+容错 / M3 db / M4 repo / M5 context+agent_base / M6 tools / M7 recon / M8 audit+endpoint / M8.5 reflection / M9 report / M10 intent+main / M10.5 runtime_limits+scheduler / M11 event_manager+web / M12 前端。

---

## 4. 必须遵守的设计约束（来自 re.md，违反即 bug）

这些是不可协商的硬约束，改动前先确认不破坏：

1. **不用 WebSocket，只用 SSE**（§6.7）。事件流走 `/api/tasks/{id}/stream`。
2. **数据库是事件真相源**。`agent_events` 表用于回放，`asyncio.Queue` 只为低延迟推送。`thinking_token` / `heartbeat` 不持久化。
3. **evidence_hash = sha256(task_id+endpoint_id+vuln_type+file_path+line+sink_key+code_snippet_normalized)**，用于去重。
4. **熔断器必须被实际调用**，不是只定义。LLM 调用链路里要触发。
5. **子 Agent 失败不终止主 Agent**。单个 endpoint_auditor 失败只影响该端点。
6. **技能默认关闭**:全局 + 逐个 skill 开关(`data/runtime_settings.json`,配置页切换,热生效);关闭时审计不注入任何 Skill。启用后才预注入 + 按需 `skill_load`。
7. **反思 Agent 独立重读源码**，原 Agent 保留最终裁决权（agree/disagree_modify/disagree_keep）。
8. **LLM 配置 3 层**：`data/llm_configs.json` > `.env` 的 `LLM_{i}_*` > 代码默认。占位符密钥（如 `sk-your-key`）要检测并跳过。配置迁移用文件锁。
9. **任务抢占用 `FOR UPDATE SKIP LOCKED`**，worker 有 lease/heartbeat/stuck 检测。
10. **RuntimeLimits**：hard_deadline / max_llm_calls / max_tool_calls / max_cost / max_endpoints。单端点工具超限是 `per_endpoint=True`（只失败该端点，不终止任务）。
11. **任务级 max_iterations/timeout 必须传到 Agent 实例**，不能用全局默认。
12. **ReAct 循环有 6 种终止条件 + 死循环检测**（§6.4）。

---

## 5. 代码约定与坑

### 5.1 文件写入与 BOM（Windows / PowerShell）

PowerShell 的 `Set-Content -Encoding UTF8` 会加 BOM，导致 Python 解析首行注释失败。写 `.py`/`.md`/`.json` 时：

- 优先用 `apply_patch` 编辑文件，不用 `Set-Content`。
- 必须用 PowerShell 写大文件时，用 `[System.IO.File]::WriteAllText($path, $content, [System.Text.UTF8Encoding]::new($false))` 写无 BOM UTF-8。
- here-string 用单引号 `@'...'@`（双引号 `@"..."@` 会对反引号/管道做插值，破坏代码）。
- 写完检查前 3 字节是否 `EF BB BF`，是则重写。

### 5.2 中文编码

源文件含中文注释/字符串，一律 UTF-8 无 BOM。读文件用 `encoding='utf-8'`。PowerShell 控制台默认 GBK，`Get-Content` 加 `-Encoding UTF8`。

### 5.3 异步

全异步代码库。`pytest-asyncio` 的 `asyncio_mode = "auto"`（见 pyproject.toml），测试函数直接 `async def`，无需 `@pytest.mark.asyncio`。`asyncio_default_fixture_loop_scope = "function"`。

### 5.4 测试约定

- 测试用 mock，不连真实 DB/LLM。DB 测试用内存 SQLite 或 mock engine，LLM 测试 mock `LLMClient`。
- 跑测试必须设 PYTHONPATH（见 §1.2），否则 `import core` 失败。
- 加 `-p no:cacheprovider` 避免 `.pytest_cache` 残留。

### 5.5 不要碰的

- `_site/` `_wheels/` `.venv/` —— 依赖目录，不是源码。
- `db/init.sql` 是 `schema_init.py` 生成的（文件头注明"自动生成,勿手改"）。改表结构改 `db/models.py` + `db/schema_init.py`，然后重新生成 init.sql。
- `data/vuln_catalog.json` 是内存加载的漏洞目录，不入库，启动时读。

---

## 6. 修改流程（安全改动 Checklist）

1. **先读**：改哪个模块先读对应 `tests/test_*.py`，测试就是行为规约。
2. **先跑测试**：改动前 `python -m pytest tests/ -q` 确认基线绿。
3. **小步改**：一次只动一个模块 + 对应测试。
4. **跑测试**：改完立即跑该模块测试，再跑全量。
5. **验证约束**：对照 §4 检查是否破坏硬约束。
6. **更新文档**：若改了接口/表结构/命令，同步更新 `DEPLOY.md` 和本文件。

### 常见任务入口

| 要做的事 | 看哪里 |
|---------|--------|
| 加新漏洞类型 | `data/vuln_catalog.json`（检测类型即独立扫描规则,不再有 sink 层）|
| 加/开关技能 | `data/skills/**/SKILL.md` + 配置页逐个开关(默认关)|
| 加报告模板 | `core/report_renderer.py` 的 SEED_TEMPLATES + 重跑 init_db |
| 加 API 路由 | `web/app.py`（router 装饰器）+ `tests/test_web.py` |
| 加 MCP 工具 | `tools/mcp_servers/` + `core/tool_executor.py` 注册 |
| 调 Agent 行为 | `core/agent_base.py`（ReAct 循环）+ `core/context.py` |
| 调并发/预算 | `core/runtime_limits.py` + `core/task_scheduler.py` |
| 调 LLM 容错 | `core/llm.py` + `core/retry.py` + `core/circuit_breaker.py` |

---

## 7. 配置字段速查（AgentConfig，AGENT_ 前缀，.env 读取）

```
env                环境 production/development/testing
max_iterations     任务级迭代上限 50
main_max_iter/recon_max_iter/audit_max_iter/endpoint_max_iter/reflection_max_iter/report_max_iter
                   各角色迭代 30/20/15/25/10/10
*_timeout          各角色超时(秒) main1800/recon600/audit300/endpoint600/reflection180/report300
task_hard_deadline_seconds  硬截止 7200
llm_max_retries 3 / tool_max_retries 2
circuit_failure_threshold 5 / circuit_recovery_timeout 30
max_concurrent_tasks 1 / max_endpoint_concurrency_per_task 3
global_llm_concurrency 4 / global_mcp_concurrency 6
max_endpoints_per_task 300 / max_llm_calls 300 / max_tool_calls 3000
max_tool_calls_per_endpoint 80 / max_cost_cents 1000
max_findings_per_endpoint 20 / max_findings_per_task 500
enable_reflection True
worker_lease_seconds 60 / worker_heartbeat_interval 15
```

LLM 配置不走 AgentConfig，走 `LLM_{i}_PROVIDER/BASE_URL/API_KEY/MODEL` 环境变量，由 `core/llm_config.py` 管理。

---

## 8. 验证清单（改完跑一遍）

- [ ] `python -m pytest tests/ -q` → 374 passed
- [ ] `python start.py --web-only` 起得来
- [ ] `curl http://localhost:7788/api/health` → 200
- [ ] `curl http://localhost:7788/api/config` → 200
- [ ] `curl http://localhost:7788/api/skills/list` → 200
- [ ] （有 DB 时）`python start.py` 完整模式，`/api/tasks` 不返回 500
- [ ] 改动涉及的模块测试单独再跑一次确认

---

## 9. 快速诊断

| 症状 | 检查 |
|------|------|
| `import core` 失败 | PYTHONPATH 没设（§1.2），或 _site 缺依赖 |
| 测试全挂 | 同上，PYTHONPATH |
| `/api/tasks` 500 | PostgreSQL 没起 / 没建库，跑 `db/init.sql` |
| LLM 调用 401 | .env 的 API_KEY 是占位符，被跳过了 |
| SSE 无事件 | 用了 --web-only，worker 没起 |
| 中文乱码 | 控制台编码，用 UTF-8 读文件 |
| BOM 报错 | 文件被 PowerShell 加了 BOM，重写为无 BOM UTF-8 |

---

## 10. 相关文档

- `re.md` — 需求规约，3260 行，权威。设计疑问查这里。
- `DEPLOY.md` — 人类部署手册，服务器搭建步骤。
- `db/init.sql` — 建库 SQL（自动生成，勿手改）。
- `pyproject.toml` — 依赖、ruff、pytest 配置。

原则：**不确定就查 re.md 对应章节，不要凭猜测改设计。**