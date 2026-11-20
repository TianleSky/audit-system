# EndpointAuditor 与 GitNexus 源码复用改造实施方案

本文是架构/实施设计版。逐文件代码块、精确函数修改和测试代码请以

\[代码级改造方案\]\(\./endpoint\-auditor\-gitnexus\-source\-reuse\-code\-change\-plan\.md\) 为准。

文档状态：可实施设计（Implementation\-ready Design）

适用项目：\`audit\-system\`

目标模块：单接口漏洞审计 \`EndpointAuditor\`

编写日期：2026\-07\-20

本文档不包含代码补丁；执行 Agent 应按本文档分阶段修改、测试和灰度。

---

## 1\. 结论与落地程度

本方案可以直接用于指导代码改造，但“直接落地”应理解为：文件、函数、数据结构、状态机、兼容策略、测试和回滚路径均已明确，执行 Agent 不需要重新设计架构；它仍然必须按阶段编写代码、运行测试并进行灰度，不能把整套方案作为一次未经验证的大补丁直接上线。

方案最终实现两种源码工作模式：

1\. \`gitnexus\`：GitNexus 已成功返回并验证当前接口的 handler 源码。Agent 优先使用已注入的 handler/callee 源码；证据足够时不读取源码；有明确证据缺口时允许定向读取未覆盖内容。

2\. \`agent\_read\`：GitNexus 不可用、未匹配、匹配歧义、返回空源码或源码校验失败。Agent 恢复正常的 \`read\_file/search\_code/list\_files\` 行为，不受源码复用保护限制。

本方案不会把“GitNexus 成功”解释成“永久禁止 Agent 读取源码”。核心原则是：

已覆盖内容优先复用；存在明确缺口时定向补读；GitNexus 没有可用源码时正常读取；任何覆盖判断不确定时放行工具。

---

## 2\. 改造目标

### 2\.1 必须达到的效果

\- GitNexus 能提取并验证接口 handler 时，源码直接成为正式审计证据。

\- GitNexus 源码足以闭合 source\-to\-sink 证据链时，Agent 可以不调用任何源码读取工具就输出结论。

\- GitNexus 只覆盖部分调用链时，Agent 可以读取缺失的实现、配置、XML、DTO、父类、拦截器等内容。

\- Agent 请求读取 GitNexus manifest 已完整覆盖的同一文件、同一行范围时，系统可以返回复用提示而不再次输出源码。

\- GitNexus 没有源码或失败时，Agent 正常自主读取源码。

\- GitNexus 失败但规划阶段尚无源码时，在漏洞类型规划前先读取 handler；handler 仍无法获取时采用 fail\-open 规划，避免因空源码漏掉漏洞类型。

\- 规划阶段与正式扫描阶段不在同一消息历史里重复携带完整源码。

\- 不改变漏洞判断、finding 结构、持久化、Reflection 和 Report 的业务逻辑。

### 2\.2 本次明确不做的事情

\- 不禁用 \`read\_file/search\_code/list\_files\`。

\- 不修改全局 \`ReadFileTool\`、\`SearchCodeTool\` 或工具注册表。

\- 不修改 findings 的字段、解析和入库结构。

\- 不做数据库 migration。

\- 不修改接口唯一键 \`\(task\_id, http\_method, path\)\`。

\- 不修改 ArchAudit、Reflection、Report 的源码读取策略。

\- 不直接降低 \`endpoint\_max\_iter\`。

\- 不设置强制性的“最多补读 N 次”硬限制。

\- 不把 GitNexus graph edge 单独当作漏洞证据；edge 只用于导航，最终判断仍以真实源码为准。

---

## 3\. 当前执行链与问题位置

### 3\.1 当前执行链

```mermaid
flowchart TD
    A["orchestration/stages/audit.py_audit_single_endpoint()"] --> B["Orchestrator_gitnexus_preextractor()"]
    B --> C["gitnexus_or_local_preextract()"]
    C --> D{"是否存在 .gitnexus 索引"}
    D -->|是| E["gitnexus_preextract()"]
    D -->|否| F["local_preextract()"]
    E --> G["build_business_data_json()"]
    F --> G
    G --> H["build_endpoint_context_from_gitnexus()"]
    H --> I["EndpointAuditor 漏洞类型规划"]
    I --> J["EndpointAuditor ReAct 审计"]
    J --> K["read_file / search_code / list_files"]
    J --> L["findings 入库"]
```

主要文件：

|职责|文件|函数/类|
|---|---|---|
|单接口审计入口|\`orchestration/stages/audit\.py\`|\`\_audit\_single\_endpoint\(\)\`|
|Orchestrator 源码准备入口|\`orchestration/orchestrator\.py\`|\`\_gitnexus\_preextractor\(\)\`|
|GitNexus/local 选择|\`orchestration/support/preextract\.py\`|\`gitnexus\_or\_local\_preextract\(\)\`|
|GitNexus 单接口提取|\`core/gitnexus\_preextractor\.py\`|\`gitnexus\_preextract\(\)\`|
|GitNexus API 匹配和调用图|\`tools/gitnexus\_audit/export\_endpoint\.py\`|\`export\_endpoint\(\)\`、\`\_traverse\_call\_graph\(\)\`|
|Java 接口提取|\`tools/gitnexus\_audit/extract\_api\.py\`|\`extract\_apis\(\)\`|
|上下文组装|\`agents/audit\_context\.py\`|\`build\_endpoint\_context\_from\_gitnexus\(\)\`|
|单接口审计 Agent|\`agents/endpoint\_auditor\.py\`|\`EndpointContext\`、\`EndpointAuditor\`|
|通用 ReAct 工具执行|\`core/agent\_base\.py\`|\`\_execute\_tool\(\)\`、\`complete\_once\(\)\`|
|消息上下文|\`core/context\.py\`|\`ContextManager\`|

### 3\.2 根因一：提示词强迫重复读取

当前正式审计 prompt 和 system prompt 要求 proof 中的 \`call\_chain/file\_path/line\` 必须来自 \`read\_file/search\_code\`。这等于告诉模型：即使 GitNexus 已提供真实源码和行号，也不能直接作为最终证据。

因此，仅仅把 GitNexus 源码放进 prompt 不足以减少读取；必须明确声明 GitNexus 预提取源码与工具读取源码具有同等证据效力。

### 3\.3 根因二：GitNexus 失败状态丢失

\`gitnexus\_preextract\(\)\` 的大量失败分支返回 \`\{\}\`，Agent 无法判断：

\- 索引不存在；

\- 工具不可用；

\- 没找到接口；

\- 找到多个接口；

\- handler 为空；

\- 索引陈旧；

\- 提取执行异常。

必须建立统一的源码交付状态契约。

### 3\.4 根因三：有索引不等于有源码

现有 \`gitnexus\_or\_local\_preextract\(\)\` 只要发现 \`\.gitnexus\` 就直接返回 GitNexus 结果。GitNexus 返回空结果时不会执行 local fallback，也不会明确进入 Agent 正常读取模式。

### 3\.5 根因四：没有使用精确 endpoint 身份消歧

当前 \`export\_endpoint\(\)\` 主要使用 \`route/function/method\`。endpoint 已经知道 \`controller/file\_path/start\_line/end\_line\`，却没有传给 GitNexus。

真实日志中的 \`updateExpire\` 出现两个候选：

\- \`CrmKnowledgeBaseQuestionApiImpl\.updateExpire\`

\- \`CrmKnowledgeBaseQuestionV2ApiImpl\.updateExpire\`

精确 \`file\_path \+ function\` 可以区分二者，当前实现却返回 \`Ambiguous API match\`。

### 3\.6 根因五：调用图覆盖状态未传给 Agent

调用图为最大深度 8 的 BFS。节点查询失败、动态分派、达到深度上限等情况都会造成部分覆盖，但 \`slim\_for\_audit\(\)\` 丢弃了 edges、depth、未解析节点等结构信息。Agent 无法判断需要补读的具体位置。

### 3\.7 根因六：规划和扫描重复注入源码

\`EndpointAuditor\.\_run\_endpoint\_planning\(\)\` 使用 \`complete\_once\(\)\`，而 \`complete\_once\(\)\` 会把 planning user/assistant 消息保存在主 \`ContextManager\`。正式 scan prompt 又注入同一批源码。因此 scan 首轮可能同时携带 planning 和 scan 两份源码。

### 3\.8 根因七：无 GitNexus 源码时，规划发生在读取之前

当前是“先规划漏洞类型，再进入可调用工具的 ReAct”。GitNexus 失败后，如果 planning prompt 没有源码，模型可能因为看不到 sink 而少选漏洞类型。等正式扫描可以读源码时，相关漏洞类型已经被排除。

所以 GitNexus 失败路径必须在 planning 之前读取 handler，读取仍失败时必须 fail\-open。

---

## 4\. 目标状态机

```mermaid
flowchart TD
    A["准备单接口源码"] --> B{"GitNexus 是否返回经过验证的 handler"}
    B -->|是| C["source_mode = gitnexus"]
    B -->|否| D["source_mode = agent_read"]
    C --> E["注入 handler + callees + manifest + coverage"]
    E --> F["Agent 先分析已有源码"]
    F --> G{"证据是否闭合"}
    G -->|是| H["直接形成结论"]
    G -->|否| I["定向读取未覆盖内容"]
    I --> H
    D --> J["规划前读取 handler"]
    J --> K{"handler 是否读取成功"}
    K -->|是| L["基于 handler 正常规划"]
    K -->|否| M["fail-open：保留全部任务漏洞类型"]
    L --> N["正常 ReAct 读取源码"]
    M --> N
    N --> H
```

决策表：

|输入状态|\`source\_mode\`|后续行为|
|---|---|---|
|GitNexus 返回并验证 handler|\`gitnexus\`|优先复用，按缺口补读|
|handler 有、callee 为空|\`gitnexus\`|先审计 handler，需要时读 callee|
|graph 达到最大深度|\`gitnexus\`|已覆盖源码继续复用，只补截断链|
|部分节点解析失败|\`gitnexus\`|已成功 block 继续复用，只补 unresolved 节点|
|GitNexus 索引不存在|\`agent\_read\`|正常读源码|
|API 未匹配|\`agent\_read\`|正常读源码|
|API 匹配歧义|\`agent\_read\`|正常读源码|
|handler 为空或校验失败|\`agent\_read\`|正常读源码|
|read\_file 范围完全被 manifest 覆盖|\`gitnexus\`|enforce 时返回复用提示|
|read\_file 只部分重叠|\`gitnexus\`|放行|
|read\_file 未指定完整范围|\`gitnexus\`|放行|
|路径无法可靠规范化|任意|放行|
|search\_code/list\_files|任意|第一版不硬拦|

---

## 5\. 数据契约

### 5\.1 Source mode

建议在新模块中定义字符串常量，不增加数据库 enum：

```python
SOURCE_MODE_GITNEXUS = "gitnexus"
SOURCE_MODE_AGENT_READ = "agent_read"
```

唯一判定原则：

```python
source_mode = (
    SOURCE_MODE_GITNEXUS
    if validated_handler_source.strip()
    else SOURCE_MODE_AGENT_READ
)
```

以下条件均不能单独作为 \`gitnexus\` 成功依据：

\- \`\.gitnexus\` 存在；

\- \`export\_endpoint\(\)\` 没抛异常；

\- callee 非空；

\- content block 非空但 handler 无法确认。

### 5\.2 Preextract status

```python
PREEXTRACT_NOT_ATTEMPTED = "not_attempted"
PREEXTRACT_SUCCESS = "success"
PREEXTRACT_UNAVAILABLE = "unavailable"
PREEXTRACT_NOT_FOUND = "not_found"
PREEXTRACT_AMBIGUOUS = "ambiguous"
PREEXTRACT_EMPTY = "empty"
PREEXTRACT_STALE = "stale"
PREEXTRACT_ERROR = "error"
```

### 5\.3 统一返回结构

成功和失败均返回同一结构，避免 \`\{\}\` 丢失状态：

```json
{
  "source_delivery_version": 1,
  "source_mode": "agent_read",
  "preextract_status": "ambiguous",
  "preextract_error_code": "ambiguous_api_match",
  "preextract_error_message": "2 candidates matched",
  "handler_source": "",
  "handler_file": "",
  "handler_start_line": null,
  "handler_end_line": null,
  "callee_sources": [],
  "direct_callees": [],
  "inputs": [],
  "outputs": null,
  "source_manifest": [],
  "gitnexus_edges": [],
  "coverage": {
    "status": "unknown",
    "max_depth": 8,
    "reached_depth": 0,
    "visited_count": 0,
    "resolved_count": 0,
    "unresolved_count": 0,
    "truncated_count": 0
  }
}
```

### 5\.4 Source manifest

每个实际注入 Agent 上下文的源码块产生一个 manifest block：

```json
{
  "source_id": "gn:f7bdb40d31c1d7ee",
  "name": "updateExpire",
  "kind": "handler",
  "file_path": "src/main/java/.../QuestionV2ApiImpl.java",
  "start_line": 971,
  "end_line": 999,
  "depth": 0,
  "content_sha256": "完整64位sha256",
  "char_count": 1823,
  "line_count": 29,
  "range_verified": true
}
```

约束：

\- \`kind\` 为 \`handler\` 或 \`callee\`。

\- manifest 不重复存放源码正文。

\- \`source\_id\` 基于规范化路径、范围和内容 hash 生成。

\- \`range\_verified=true\` 需要 path、start/end 和行数全部可信。

\- 只有 \`range\_verified=true\` 的 block 可以用于阻止重复读取。

\- manifest 生成失败不能阻断审计；应保留源码并关闭 guard。

### 5\.5 EndpointContext 新字段

在 \`agents/endpoint\_auditor\.py::EndpointContext\` 向后兼容地新增：

```python
source_mode: str = "agent_read"
source_origin: str = "none"
preextract_status: str = "not_attempted"
preextract_error_code: str = ""
preextract_error_message: str = ""
source_manifest: list[dict] = field(default_factory=list)
gitnexus_edges: list[dict] = field(default_factory=list)
source_coverage: dict = field(default_factory=dict)
```

\`source\_origin\` 建议值：

\- \`gitnexus\`

\- \`agent\_bootstrap\`

\- \`none\`

GitNexus 失败后，即使 EndpointAuditor 自己读到了 handler，\`source\_mode\` 仍保持 \`agent\_read\`，避免错误启用 GitNexus guard。

---

## 6\. 逐文件实施说明

### 6\.1 新增 \`core/source\_delivery\.py\`

职责：只包含源码交付数据结构和纯函数，不执行工具、不调用 LLM、不访问数据库。

建议函数：

```python
normalize_repo_relative_path(repo_root, value) -> str | None
build_source_manifest(blocks, repo_root) -> list[dict]
build_empty_source_result(status, code="", message="") -> dict
validate_handler_block(block, endpoint, repo_root) -> bool
```

路径规范化规则：

1\. \`\\\\\` 转 \`/\`。

2\. 去掉多余 \`\./\`。

3\. repo 内绝对路径转换为 repo\-relative。

4\. 相对路径使用 \`normpath\`。

5\. \`\.\.\` 越出 repo root 时返回 \`None\`。

6\. 不允许只使用 basename 比较。

7\. POSIX 默认大小写敏感；Windows 比较时使用 \`normcase\`。

8\. 任何无法确认的路径返回 \`None\`，调用方放行工具。

### 6\.2 新增 \`tools/gitnexus\_audit/errors\.py\`

定义带稳定 code 的 typed error：

```python
class EndpointExportError(ValueError):
    code: str
    details: dict

class EndpointNotFoundError(EndpointExportError):
    ...

class EndpointAmbiguousError(EndpointExportError):
    ...
```

继承 \`ValueError\`，保证现有 \`except ValueError\` 调用者仍然兼容。

### 6\.3 修改 \`tools/gitnexus\_audit/export\_endpoint\.py\`

#### 6\.3\.1 扩展签名

```python
def export_endpoint(
    repo_path,
    *,
    lang="java",
    route="",
    function="",
    method="",
    controller="",
    file_path="",
    csv_route_path="",
    vin_param="",
    max_depth=8,
):
```

新参数必须有默认值，旧 CLI 和脚本不传时保持原行为。

#### 6\.3\.2 精确消歧顺序

修改 \`\_disambiguate\_apis\(\)\`，按以下优先顺序缩小候选：

1\. normalized exact \`file\_path\`；

2\. exact \`controller\`；

3\. function；

4\. HTTP method；

5\. route；

6\. 原 CSV version hint；

7\. 原 request\-body hint。

安全规则：

\- 精确条件有匹配时才缩小候选。

\- 精确 file\_path 没有匹配时不能静默取第一个。

\- 最终仍有多个候选时抛 \`EndpointAmbiguousError\`。

\- 不允许对候选排序后随便选择第一项。

\- 没传 controller/file\_path 的旧调用保持当前过滤路径。

#### 6\.3\.3 显式识别 handler

不要依赖 \`content\[0\]\` 隐含表示 handler。输出 block 增加：

```json
{"kind":"handler","uid":"...","depth":0}
```

handler 必须满足：

\- symbol name 等于 endpoint function；

\- normalized symbol file 等于选中 API file；

\- 源码中存在对应方法签名；

\- start/end 有效。

无法识别 handler 时，不得把任意 callee 当 handler。

#### 6\.3\.4 输出 coverage

将 \`\_traverse\_call\_graph\(\)\` 的返回值扩展为：

```python
symbols, edges, coverage
```

coverage 至少包含：

```json
{
  "status": "partial",
  "max_depth": 8,
  "reached_depth": 8,
  "visited_count": 27,
  "resolved_count": 25,
  "unresolved_count": 2,
  "truncated_count": 1,
  "unresolved": [],
  "truncated": []
}
```

需要记录：

\- context 命令异常；

\- \`status \!= found\`；

\- callee 没有 filePath；

\- 达到最大深度但仍有 outgoing calls；

\- 可识别的动态分派缺口。

诊断明细最多保存 50 条，避免元数据膨胀。

#### 6\.3\.5 修改 \`slim\_for\_audit\(\)\`

保留原 \`api/inputs/outputs/content\`，新增：

```json
{"edges": [], "coverage": {}}
```

这是向后兼容的字段新增。

### 6\.4 修改 \`core/gitnexus\_preextractor\.py\`

#### 6\.4\.1 传递 endpoint 精确身份

从 endpoint 读取并传给 \`export\_endpoint\(\)\`：

```python
controller = endpoint.get("controller", "")
file_path = endpoint.get("file_path", "")
```

#### 6\.4\.2 使用统一失败结果

|情况|status|error\_code|
|---|---|---|
|repo\_path 为空|\`unavailable\`|\`repo\_path\_missing\`|
|索引不存在|\`unavailable\`|\`gitnexus\_index\_missing\`|
|工具不可导入|\`unavailable\`|\`gitnexus\_tools\_unavailable\`|
|API 未找到|\`not\_found\`|\`api\_not\_found\`|
|多候选|\`ambiguous\`|\`ambiguous\_api\_match\`|
|content 为空|\`empty\`|\`source\_content\_empty\`|
|handler 未识别|\`empty\`|\`handler\_not\_identified\`|
|方法/范围错位|\`stale\`|\`handler\_source\_misaligned\`|
|未知异常|\`error\`|\`gitnexus\_export\_error\`|
|handler 验证成功|\`success\`|空字符串|

失败保持非阻断，不向编排层抛异常。

#### 6\.4\.3 保存 callee end\_line

每个 callee 增加：

```python
"end_line": block.get("end_line")
```

没有 \`end\_line\` 就不能安全阻止范围读取。

#### 6\.4\.4 构建 manifest

成功后对 handler 和全部 callee 构建 manifest。去重键：

```text
normalized_file_path + start_line + end_line + content_sha256
```

#### 6\.4\.5 最小源码新鲜度校验

P0 至少检查：

\- handler 文件存在；

\- 返回 file 与 endpoint file 一致；

\- handler 片段含预期 function；

\- start/end 合法；

\- 片段行数可与范围对应。

若 \`\.gitnexus/meta\.json\` 和 Git HEAD 均可获得，可以记录 freshness；无法判断时标 \`unknown\`，不要阻断，以 handler 内容校验为准。

### 6\.5 修改 \`orchestration/support/preextract\.py\`

新增：

```python
async def prepare_endpoint_source(
    endpoint: dict,
    repo_path: str,
) -> dict[str, Any]:
```

新函数只尝试 GitNexus并返回统一状态，不做 eager local preextract。

> （注：部分内容可能由 AI 生成）
