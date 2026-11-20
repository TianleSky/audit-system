# 白盒代码审计系统 — 部署与运行手册

> 多 Agent 白盒代码安全审计系统。基于 FastAPI + PostgreSQL + SSE，编排 Recon / Audit / Reflection / Report 多智能体对目标代码仓库执行自动化安全审计。

---

## 1. 环境要求

| 组件 | 版本 | 说明 |
|------|------|------|
| Python | >= 3.10（推荐 3.12） | 系统 Python 即可，无需 conda |
| PostgreSQL | >= 14 | 存储任务/事件/漏洞/报告；JSONB + ENUM |
| git | 任意 | 仓库克隆（git 类型任务） |
| GitNexus | 可选 | 代码索引引擎，留空则自动探测命令行 |

操作系统：Linux / macOS / Windows 均可。生产建议 Linux。

---

## 2. 目录结构

```
audit-system/
├── agents/              # 智能体实现
│   ├── main_agent.py          主编排 Agent（7 阶段流程）
│   ├── recon_agent.py         侦察 Agent（发现→鉴权→过滤）
│   ├── audit_agent.py         审计 Agent
│   ├── endpoint_auditor.py    端点审计 Agent（双源通道 + 有界并发）
│   ├── reflection_agent.py    反思 Agent（独立重读源码，3 步反思）
│   └── report_agent.py        报告 Agent
├── core/                # 核心框架
│   ├── config.py              AgentConfig(BaseSettings) + 环境预设
│   ├── llm.py / llm_config.py / llm_monitor.py   LLM 客户端 + 3 层配置 + 监控
│   ├── errors.py / retry.py / circuit_breaker.py  4 级错误 + 重试 + 熔断
│   ├── context.py / agent_base.py   ReAct 循环 + 6 终止条件 + 死循环检测
│   ├── tool_executor.py / skill_loader.py   工具执行 + 可选技能注入(默认关闭)
│   ├── repo_manager.py        Git 克隆 + 本地路径校验 + 文件树
│   ├── report_renderer.py     Jinja2 报告渲染 + 3 套种子模板
│   ├── intent.py              AuditIntent
│   ├── runtime_limits.py      预算熔断（硬截止/LLM/工具/成本/端点上限）
│   ├── task_scheduler.py      任务调度（FOR UPDATE SKIP LOCKED + lease/heartbeat/stuck）
│   └── event_manager.py       事件管理（DB 为真相源 + asyncio.Queue 低延迟）
├── db/                  # 数据层
│   ├── enums.py / schemas.py / models.py   14 ENUM + 10 ORM 表
│   ├── session.py             异步 SQLAlchemy session
│   ├── schema_init.py         DDL + dedupe_and_cap_evidence 函数
│   ├── init.sql               独立建库 SQL（含种子数据）
│   └── init_db.py             Python 建库脚本
├── data/                # 数据文件
│   ├── vuln_catalog.json      10 类漏洞目录（内存加载，不入库）
│   └── seeds/skills/          种子技能（SQLi-JDBC / IDOR-REST）
├── tools/mcp_servers/   # MCP 工具服务
│   ├── skill_mcp.py           技能加载工具
│   └── code_io_mcp.py         代码读写工具
├── web/                 # Web 层
│   ├── app.py                 FastAPI 应用 + 15 个路由
│   └── static/                前端 SPA（index.html / app.css / app.js）
├── tests/               # 374 个测试（14 文件）
├── .env.example         # 环境变量模板
├── pyproject.toml
├── start.py             # 一键启动（§11.6）
└── DEPLOY.md            # 本文档
```

---

## 3. 安装步骤

### 3.1 解压项目

```bash
# Linux/macOS
tar xzf audit-system.tar.gz
cd audit-system

# Windows PowerShell
Expand-Archive audit-system.zip -DestinationPath .
cd audit-system
```

### 3.2 安装 Python 依赖

直接安装到系统 Python（推荐服务器场景）：

```bash
python -m pip install \
  fastapi "uvicorn[standard]" asyncpg "sqlalchemy[asyncio]" \
  pydantic pydantic-settings openai anthropic jinja2 httpx \
  rich pyyaml python-dotenv gitpython
```

或安装到本地 _site 目录（无 root / 隔离环境）：

```bash
python -m pip install --target _site \
  fastapi "uvicorn[standard]" asyncpg "sqlalchemy[asyncio]" \
  pydantic pydantic-settings openai anthropic jinja2 httpx \
  rich pyyaml python-dotenv gitpython
```

使用 _site 时，`start.py` 会自动把 `_site` 加入 `sys.path`，无需手动设置 PYTHONPATH。

网络慢（中国大陆）建议加镜像：

```bash
python -m pip install -i https://mirrors.aliyun.com/pypi/simple/ fastapi "uvicorn[standard]" ...
```

### 3.3 验证依赖

```bash
python -c "import fastapi, uvicorn, sqlalchemy, asyncpg, jinja2; print('OK')"
```

---

## 4. 数据库初始化

### 4.1 创建数据库

```bash
sudo -u postgres psql
# Windows: psql -U postgres
```

```sql
CREATE DATABASE audit ENCODING 'UTF8';
\q
```

### 4.2 执行建库脚本（二选一）

方式 A：psql 执行 SQL（推荐生产）

```bash
psql -U postgres -d audit -f db/init.sql
```

该脚本幂等，可重复执行，会创建：
- 14 个 ENUM 类型
- 核心表（tasks / endpoints / security_profile / vulnerabilities / reports / agent_runs / llm_calls / agent_events / report_templates 等；`sink_points` 已移除）
- 相关索引
- dedupe_and_cap_evidence plpgsql 函数（漏洞去重 + 证据封顶）
- 3 套种子报告模板（default / executive / sarif）

方式 B：Python 执行（需已装依赖）

```bash
python db/init_db.py
# 或指定连接串
python db/init_db.py --db "postgresql://postgres:postgres@localhost:5432/audit"
# 完全重置（危险！会 DROP 所有表与 ENUM 再重建）
python db/init_db.py --drop
```

### 4.3 验证建库

```bash
psql -U postgres -d audit -c "\dt"
# 应看到核心表（不含 sink_points）
psql -U postgres -d audit -c "SELECT count(*) FROM report_templates;" # 3
```

---

## 5. 配置文件

### 5.1 创建 .env

```bash
cp .env.example .env
```

编辑 `.env`：

```ini
# 运行环境
AGENT_ENV=production

# 数据库连接
AGENT_DATABASE_URL=postgresql://postgres:postgres@localhost:5432/audit

# GitNexus（留空自动探测命令行 / npx gitnexus）
AGENT_GITNEXUS_CMD=

# LLM 配置（.env 为冷启动种子，启动后由 data/llm_configs.json 覆盖，最终 WebUI 管理）
LLM_1_PROVIDER=openai
LLM_1_BASE_URL=https://api.deepseek.com/v1
LLM_1_API_KEY=sk-your-key
LLM_1_MODEL=deepseek-chat

# 可选第二路 LLM
# LLM_2_PROVIDER=anthropic
# LLM_2_BASE_URL=https://api.anthropic.com
# LLM_2_API_KEY=sk-ant-your-key
# LLM_2_MODEL=claude-sonnet-4-20250514
```

### 5.2 LLM 配置三层优先级

1. `data/llm_configs.json`（运行时，WebUI 管理，最高优先级）
2. `.env` 中的 `LLM_{i}_*`（冷启动种子，首次启动迁移到 json）
3. 代码默认值（兜底）

provider 取值：`openai`（含 DeepSeek 等 OpenAI 兼容接口）/ `anthropic`。

DeepSeek 用法：`provider=openai`，`base_url=https://api.deepseek.com/v1`。

> 密钥中的占位符（如 `sk-your-key`）会被检测并跳过该路 LLM，不会误用。

---

## 6. 启动服务

### 6.1 完整启动（worker + web）

```bash
python start.py
```

启动流程：
1. 检查 Python 版本
2. 设置 sys.path（加入 _site）
3. 检查 FastAPI/uvicorn
4. 在 uvicorn lifespan 中检查 PostgreSQL → 可达则恢复 stale 任务并启动 worker → 启动 FastAPI
5. 监听 0.0.0.0:7788

### 6.2 常用参数

```bash
python start.py --port 8000        # 自定义端口（默认 7788）
python start.py --web-only         # 仅 web，不启动 worker（DB 不可用时的降级模式）
python start.py --log-level DEBUG  # 日志级别
```

### 6.3 后台运行（生产）

```bash
nohup python start.py > /var/log/audit-system.log 2>&1 &
# 或用 systemd / supervisor 管理
```

### 6.4 验证启动

```bash
curl http://localhost:7788/api/health
# {"status":"ok"}
```

浏览器打开 `http://服务器IP:7788/` 即可使用前端界面。

---

## 7. API 接口

所有接口前缀 `/api`。

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/health` | 健康检查 |
| GET | `/config` | 当前运行配置 |
| POST | `/tasks` | 创建审计任务 |
| GET | `/tasks` | 任务列表 |
| GET | `/tasks/{task_id}` | 任务详情 |
| POST | `/tasks/{task_id}/cancel` | 取消任务 |
| GET | `/tasks/{task_id}/endpoints` | 任务端点列表 |
| GET | `/tasks/{task_id}/findings` | 漏洞发现列表 |
| GET | `/tasks/{task_id}/report` | 审计报告 |
| GET | `/tasks/{task_id}/events` | 事件历史（DB 回放） |
| GET | `/tasks/{task_id}/stream` | SSE 实时事件流 |
| GET | `/skills/list` | 技能列表 |
| POST | `/skills/reload` | 重载技能 |
| GET | `/templates` | 报告模板列表 |
| POST | `/catalog/reload` | 重载漏洞目录（内存） |

### 创建任务示例

```bash
curl -X POST http://localhost:7788/api/tasks \
  -H "Content-Type: application/json" \
  -d '{"repo_path":"https://github.com/some/repo.git","audit_mode":"full_project","max_iterations":50,"timeout_seconds":1800}'
```

### SSE 实时流

```bash
curl -N http://localhost:7788/api/tasks/{task_id}/stream
```

> 系统只用 SSE，不使用 WebSocket（§6.7）。事件真相源是数据库 agent_events 表，asyncio.Queue 仅用于低延迟推送。thinking_token / heartbeat 不持久化。

---

## 8. 前端使用

浏览器访问 `http://服务器IP:7788/`，前端为单页应用（SPA）：
- 任务列表与创建
- 任务详情：端点 / 漏洞发现 / 报告
- SSE 实时事件流（EventSource 自动连接）
- 漏洞目录管理、报告模板查看

静态资源由 FastAPI 直接托管（/static/*）。

---

## 9. 架构概览

```
              +-------------------------------------------+
              |              MainAgent（主编排）          |
              |   解析意图 -> 7 阶段流程编排              |
              +------+----------+----------+--------------+
                     |          |          |
            +--------v--+ +-----v----+ +--v----------+
            |ReconAgent | |AuditAgent| |ReportAgent  |
            |发现/鉴权/ | |端点审计  | |Jinja2 渲染  |
            |过滤       | |有界并发  | |3 套模板     |
            +-----------+ +----+-----+ +-------------+
                               |
                      +--------v---------+
                      |EndpointAuditor xN|
                      |双源通道(直接+索引)|
                      +--------+---------+
                               |
                      +--------v---------+
                      |ReflectionAgent   |
                      |独立重读->3步反思  |
                      +------------------+
```

核心机制：
- **ReAct 循环**：6 种终止条件 + 死循环检测（§6.4）
- **工具执行**：ToolExecutor（read_file/search_code/list_files/route_map）+ 可选技能注入（默认关闭，配置页逐个启用后才注入/按需 skill_load）
- **LLM 容错**：4 级错误分类 + 重试 + 熔断器（实际调用，非摆设）+ 3 层配置
- **预算熔断**：硬截止时间 / max_llm_calls / max_tool_calls / max_cost / max_endpoints；单端点工具超限仅该端点失败（per_endpoint）
- **任务调度**：FOR UPDATE SKIP LOCKED 抢占 + worker lease/heartbeat + stuck 检测
- **事件系统**：DB 为真相源（可回放），asyncio.Queue 仅低延迟
- **子 Agent 失败不终止主 Agent**
- **反思独立重读源码**，原 Agent 保留最终裁决权

---

## 10. 测试

```bash
python -m pip install pytest pytest-asyncio
python -m pytest tests/ -q
```

预期 374 个测试全部通过（14 个测试文件，覆盖全部模块）。

> 测试使用 mock，不依赖真实 PostgreSQL / LLM API，可离线运行。

---

## 11. 故障排查

### 启动报 FastAPI/uvicorn 未安装

```bash
python -m pip install fastapi "uvicorn[standard]"
```

### /api/tasks 返回 500

PostgreSQL 未启动或未建库。检查：

```bash
psql -U postgres -d audit -c "SELECT 1"
```

确认数据库存在并已执行 db/init.sql。临时降级可用 `python start.py --web-only`。

### LLM 调用 401/403

检查 .env 中 LLM_1_API_KEY 是否为真实密钥（非 sk-your-key 占位符）。启动日志会提示跳过占位符配置。

### SSE 无事件

确认 worker 已启动（完整模式）。--web-only 模式不会执行任务，只提供界面和配置管理。任务执行后事件先入库，再推送到 SSE 队列。

### 端口被占用

```bash
python start.py --port 8000
```

### Git 克隆失败

确认服务器可访问目标仓库（公网或内网 Git 服务器）。本地仓库任务用 repo_path 指向服务器上的目录路径即可。

---

## 12. 打包清单（发到服务器前确认）

必需文件：
- agents/ core/ db/ data/ tools/ web/ tests/
- tools/gitnexus_audit/（GitNexus 接口导出与源码预提取，已内置）
- start.py pyproject.toml .env.example DEPLOY.md

可选：
- _site/（已离线装好的依赖，省去服务器 pip 安装）
- .env（已配好密钥；注意安全，生产建议服务器上单独配置）

排除（.gitignore 已含）：
- __pycache__/ *.pyc .pytest_cache/
- data/logs/（运行时日志）
- _wheels/（下载缓存）

打包命令：

```bash
# Linux/macOS
tar czf audit-system.tar.gz \
  --exclude='__pycache__' --exclude='.pytest_cache' \
  --exclude='_wheels' --exclude='data/logs' \
  audit-system/

# Windows PowerShell
Compress-Archive -Path audit-system\* -DestinationPath audit-system.zip -CompressionLevel Optimal
```

---

## 13. 快速启动（速查）

```bash
# 1. 解压
cd audit-system

# 2. 装依赖
python -m pip install \
  fastapi "uvicorn[standard]" asyncpg "sqlalchemy[asyncio]" \
  pydantic pydantic-settings openai anthropic jinja2 httpx \
  rich pyyaml python-dotenv gitpython

# 3. 配置
cp .env.example .env
# 编辑 .env 填入 LLM_1_API_KEY 和数据库连接

# 4. 建库
psql -U postgres -d audit -f db/init.sql

# 5. 启动
python start.py

# 6. 验证
curl http://localhost:7788/api/health
# 浏览器打开 http://服务器IP:7788/
```

---

## 14. 7×24 稳定运行（LangGraph 编排 + 自愈 + 可观测）

系统编排层已迁移到 LangGraph 状态机（`orchestration/`），并围绕"能自愈、能被监控、能优雅重启"补齐了运维能力。

### 14.1 断点续跑（崩溃恢复)

- 图以 `thread_id=task_id` 为键，PostgreSQL checkpointer 在**每个节点后**持久化状态。
- 进程崩溃/重启后，worker 恢复 stale 任务并重排队；`graph_task_executor` 会自动检测该任务是否存在**未完成的 checkpoint**，有则从断点节点续跑（`resume`），否则全新运行。
- 依赖(Linux 生产必装,使 checkpointer 生效)：

```bash
python -m pip install "langgraph-checkpoint-postgres>=2.0" "psycopg[binary,pool]>=3.2"
```

- **Windows 注意**：git 子进程需要 ProactorEventLoop，与 psycopg 要求的 SelectorEventLoop 冲突，checkpointer 会**自动降级为无断点续跑**（任务仍能跑完，只是重启不续跑）。生产请用 Linux。可用 `AGENT_CHECKPOINT=0` 显式关闭。

### 14.2 进程守护 + 优雅关闭（SIGTERM）

- uvicorn 收到 SIGTERM/SIGINT 触发 FastAPI lifespan 关闭钩子：**停止领新任务 → 有界等待在途任务收尾（`AGENT_WORKER_SHUTDOWN_GRACE_SECONDS`，默认 30s，其间各节点继续存 checkpoint）→ 超时则取消（靠租约恢复）→ 释放 DB 连接池**。
- 用 systemd 做进程守护(崩溃自动拉起):

```ini
# /etc/systemd/system/audit-system.service
[Unit]
Description=Java Web Audit System
After=network.target postgresql.service

[Service]
Type=simple
WorkingDirectory=/opt/audit-system
ExecStart=/usr/bin/python3 start.py --port 7788
Restart=always
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=45          # 略大于 shutdown grace,给在途任务收尾时间
Environment=AGENT_ENV=production

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now audit-system
sudo systemctl status audit-system
journalctl -u audit-system -f
```

Docker 场景用 `--restart unless-stopped` 并确保容器 stop 时发 SIGTERM(默认)。

### 14.3 自愈

- **任务自动重试**:`stuck`/`failed` 任务按指数退避自动重排队,到 `AGENT_TASK_MAX_RETRIES` 上限为止。
- **LLM 容错**:超时/限流/连接错误退避重试 + 熔断器;账户级额度耗尽(火山 `SetLimitExceeded` 等)判为不可恢复,直接终止不空转。
- **预算硬熔断**:LLM 调用数/成本/墙钟超限 → 任务级 `stuck`(可重试),不会无上限烧额度。

### 14.4 可观测 + 告警

| 端点 | 用途 |
|------|------|
| `GET /api/healthz` | 存活探针:进程 + DB 可达 + 任务态(有 stuck 降级 degraded) |
| `GET /api/metrics` | 运行指标:进程 uptime、LLM 调用/错误率/token、熔断器状态、任务吞吐/重试积压、漏洞分布 |

- 探针建议:liveness 用 `/api/health`,readiness/深检用 `/api/healthz`,监控轮询 `/api/metrics`。
- **告警**:配 `AGENT_ALERT_WEBHOOK` 后,任务卡死/预算熔断/执行异常会 POST JSON 到机器人(企业微信/飞书/Slack),带去重节流。
- **日志轮转**:`data/logs/audit-server.log`,大小轮转(`AGENT_LOG_MAX_BYTES`/`AGENT_LOG_BACKUPS`),不会无限增长。

### 14.5 复审留痕(不可篡改)

两阶段复审的每次改判/维持都写 `review_log`(append-only,DB 触发器禁 UPDATE/DELETE)。误报/降级必须过黑板门控(证据须达 COMPLETE),否则保留为待确认——反漏报。

### 14.6 新增环境变量速查

```ini
# LLM 出站代理(国内模型 + 本机科学上网代理时必看)
AGENT_LLM_NO_PROXY=1                 # 强制直连,忽略系统 HTTP(S)_PROXY(国内模型)
# AGENT_LLM_PROXY=http://127.0.0.1:7890   # 显式代理(海外模型)

# 计价(任务成本预算记账,美分/百万 token)
AGENT_LLM_PRICE_INPUT_CENTS_PER_MTOK=14
AGENT_LLM_PRICE_OUTPUT_CENTS_PER_MTOK=28

# DB 连接池(7×24 关键)
AGENT_DB_POOL_SIZE=5
AGENT_DB_MAX_OVERFLOW=10
AGENT_DB_POOL_RECYCLE=1800           # 回收空闲久的死连接
AGENT_DB_POOL_TIMEOUT=30

# 任务自动重试
AGENT_TASK_MAX_RETRIES=2
AGENT_TASK_RETRY_BASE_DELAY=60
AGENT_TASK_RETRY_ON_FAILED=1

# worker 优雅关闭宽限
AGENT_WORKER_SHUTDOWN_GRACE_SECONDS=30

# 告警(可选)
# AGENT_ALERT_WEBHOOK=https://open.feishu.cn/open-apis/bot/v2/hook/xxxx
# AGENT_ALERT_DEDUP_SECONDS=300

# 断点续跑开关(默认开;Windows 会自动降级)
# AGENT_CHECKPOINT=0
```

---

*系统对应需求文档 re.md 全部模块实现完毕;编排层已迁移 LangGraph,补齐 7×24 稳定性(断点续跑/自愈/可观测/优雅关闭)。*