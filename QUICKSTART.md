# 一键启动指南

## 快速启动

### Windows

双击 `quickstart.bat`，或在命令行运行：

```cmd
quickstart.bat
```

### Linux / macOS

```bash
chmod +x quickstart.sh
./quickstart.sh
```

脚本会自动完成以下步骤：

1. 检查 Python 3.11+
2. 创建虚拟环境 (.venv)
3. 安装依赖包
4. 从 .env.example 生成 .env 配置文件
5. 启动服务器

启动后打开浏览器访问 `http://localhost:8090`

---

## 运行模式

| 模式 | 命令 | 需要 PostgreSQL | 功能 |
|------|------|----------------|------|
| Web-only | `python start.py --web-only --port 8090` | 否 | 浏览 UI、配置管理、漏洞目录管理 |
| 完整模式 | `python start.py --port 8090` | 是 | 上述全部 + 创建审计任务、Agent 调度、实时审计 |

Web-only 模式适合第一次体验、浏览界面、管理漏洞目录。要跑实际审计任务需要完整模式。

---

## 环境要求

- **Python**: 3.11 或以上
- **PostgreSQL**: 14+ (仅完整模式需要)
- **LLM API Key**: DeepSeek / OpenAI / Anthropic 任选一个

---

## 配置 .env 文件

第一次启动后，编辑 `.env` 文件：

### 1. LLM API 配置

```ini
# DeepSeek (推荐，性价比高)
LLM_1_PROVIDER=openai
LLM_1_BASE_URL=https://api.deepseek.com/v1
LLM_1_API_KEY=sk-your-deepseek-key
LLM_1_MODEL=deepseek-chat

# 或者 OpenAI
# LLM_1_PROVIDER=openai
# LLM_1_BASE_URL=https://api.openai.com/v1
# LLM_1_API_KEY=sk-your-openai-key
# LLM_1_MODEL=gpt-4o
```

### 2. 数据库配置 (完整模式)

```ini
AGENT_DATABASE_URL=postgresql://postgres:postgres@localhost:5432/audit
```

如果 PostgreSQL 未安装，可以用 Docker 快速启动：

```bash
docker run -d --name audit-db \
  -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=audit \
  -p 5432:5432 \
  postgres:16
```

### 3. 网络代理 (可选)

```ini
# 国内环境下如果需要代理访问 LLM API
AGENT_LLM_NO_PROXY=1
# AGENT_LLM_PROXY=http://127.0.0.1:7890
```

---

## 手动启动 (不使用一键脚本)

```bash
# 1. 创建虚拟环境
python -m venv .venv

# Windows
.venv\Scripts\activate
# Linux/Mac
source .venv/bin/activate

# 2. 安装依赖
pip install -e ".[dev]"

# 3. 配置环境变量
cp .env.example .env
# 编辑 .env 填入 API Key

# 4. 启动
python start.py --web-only --port 8090
```

---

## 在别的电脑上运行

1. 复制整个项目目录到目标电脑
2. 删除 `.venv` 目录 (如果存在)
3. 删除 `__pycache__` 目录
4. 运行 `quickstart.bat` (Windows) 或 `./quickstart.sh` (Linux/Mac)
5. 编辑 `.env` 配置你的 API Key

---

## 常见问题

### Q: 启动后页面显示 Loading...

检查控制台是否有报错。最常见的原因是缺包，运行 `pip install -e .` 重新安装。

### Q: 提示 PostgreSQL 连接失败

先用 `--web-only` 模式启动，或者确认 PostgreSQL 已安装并正在运行。数据库会在首次启动时自动创建表结构。

### Q: 如何修改端口

```bash
python start.py --web-only --port 3000
```

### Q: LLM API 调用报错

检查 .env 中的 API Key 是否正确，网络是否需要代理。可在 Web UI 的配置页 LLM 模型 tab 中测试连接。

---

## 项目结构

```
audit-system/
├── quickstart.bat        # Windows 一键启动
├── quickstart.sh         # Linux/Mac 一键启动
├── QUICKSTART.md         # 本文档
├── start.py              # 启动入口
├── .env.example           # 配置模板
├── pyproject.toml         # Python 依赖
├── web/                   # Web UI + API
│   ├── app.py             # FastAPI 路由
│   └── static/            # 前稍静态文件
├── agents/               # Agent 实现
├── core/                 # 核心调度/配置
├── db/                   # 数据库 schema/迁移
├── orchestration/        # LangGraph 编排
├── data/                 # 漏洞目录/技能/模板
└── tests/                # 测试
```