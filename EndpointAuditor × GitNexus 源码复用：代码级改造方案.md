# EndpointAuditor × GitNexus 源码复用：代码级改造方案

文档类型：代码修改说明（不是概念设计）

适用代码快照：2026\-07\-20 当前工作区

目标：执行 Agent 可以按本文逐文件修改，无需重新设计

说明：本文提供应修改的函数、字段、代码块、测试和上线顺序；本文自身不修改生产代码。

---

## 0\. 最终结论

当前问题不能只改提示词。真实需要修改的生产路径只有这一条：

```text
orchestration/executor.py
  → orchestration/graph.py
  → orchestration/nodes.py::node_audit
  → orchestration/orchestrator.py::dispatch_audit
  → orchestration/stages/audit.py::dispatch_audit_stage
  → run_vulnerability_audit
  → _run_per_endpoint
  → _audit_single_endpoint
  → orchestration/orchestrator.py::_gitnexus_preextractor
  → core/gitnexus_preextractor.py::gitnexus_preextract
  → tools/gitnexus_audit/export_endpoint.py::export_endpoint
  → agents/audit_context.py
  → agents/endpoint_auditor.py::EndpointAuditor.run
```

本次代码修改应集中在上述链路，不修改未接线的批量预提取路径，也不修改全局源码工具。

最终运行语义：

```python
if GitNexus 返回了经过身份和行范围校验的 handler:
    source_mode = "gitnexus"
    Agent 先使用预提取源码
    if 证据存在具体缺口:
        Agent 正常补读未覆盖内容
    else:
        不调用源码工具
else:
    source_mode = "agent_read"
    跳过无源码的 LLM 漏洞类型裁剪，保留全部合法漏洞类型
    Agent 在正式 ReAct 中正常使用 read_file/search_code/list_files
```

---

## 1\. 已验证的真实代码与 GitNexus 能力

### 1\.1 当前项目真实入口

当前 \`Orchestrator\.run\_full\_audit\(\)\` 调用 \`graph\_task\_executor\(\)\`，由 LangGraph 调度 \`node\_audit\(\)\`。旧的 imperative \`\_run\_phases\` 已经删除。

因此以下代码是生产有效代码：

|文件|代码|状态|
|---|---|---|
|\`orchestration/executor\.py\`|\`graph\_task\_executor\(\)\`|有效|
|\`orchestration/graph\.py\`|\`build\_audit\_graph\(\)\`|有效|
|\`orchestration/nodes\.py\`|\`node\_audit\(\)\`|有效|
|\`orchestration/stages/audit\.py\`|\`dispatch\_audit\_stage\(\)\`、\`\_audit\_single\_endpoint\(\)\`|有效|
|\`orchestration/orchestrator\.py\`|\`\_gitnexus\_preextractor\(\)\`|有效|
|\`core/gitnexus\_preextractor\.py\`|\`gitnexus\_preextract\(\)\`|有效|
|\`tools/gitnexus\_audit/export\_endpoint\.py\`|\`export\_endpoint\(\)\`|有效|
|\`agents/endpoint\_auditor\.py\`|planning \+ scan|有效|

### 1\.2 当前未接线或只用于兼容的代码

通过全项目调用搜索确认：

|代码|当前调用情况|本次处理|
|---|---|---|
|\`Orchestrator\.\_preextract\_all\_endpoints\(\)\`|只有定义，没有调用|不修改，不纳入核心方案|
|\`batch\_preextract\_endpoints\(\)\`|只被上述未调用函数引用|不修改|
|\`core\.gitnexus\_preextractor\.batch\_preextract\(\)\`|只被 batch wrapper 引用|不修改|
|\`Orchestrator\.\_local\_preextractor\(\)\`|只有定义，没有调用|不修改|
|\`Orchestrator\.\_preextracted\_sources\`|当前始终为空；ArchAudit 接口保留但生产图没有填充|不修改|
|\`local\_preextract\(\)\`|被旧 \`gitnexus\_or\_local\_preextract\(\)\` 调用|保留，用于 feature flag 回滚|
|\`scripts/dump\_endpoint\_prompts\.py\`|非生产脚本，且调用签名已过期|本次同步修复|

不要为了“清理废弃代码”在本次提交中删除这些函数。删除行为与源码复用无关，会放大回归范围。可在后续独立提交清理。

### 1\.3 本机 GitNexus 实测结果

本机环境：

```text
gitnexus executable:
/Users/lu1916895080_129516/.npm-global/bin/gitnexus

version:
1.6.9
```

\`saos\-knowledge\-api\` 索引：

```text
Indexed commit: 018064b
Current commit: 018064b
Status: up-to-date
files: 945
symbols: 11116
processes: 300
```

GitNexus 1\.6\.9 的 \`context\` 支持：

```text
gitnexus context [name]
  --repo <name>
  --uid <uid>
  --file <path>
  --limit <n>
  --content
```

实际调用：

```bash
gitnexus context \
  --repo saos-knowledge-api \
  --file saos-knowledge-api/src/main/java/com/chehejia/saos/api/biz/question/CrmKnowledgeBaseQuestionV2ApiImpl.java \
  --content \
  updateExpire
```

返回内容包括：

```json
{
  "status": "found",
  "epistemic": "exact",
  "symbol": {
    "uid": "Method:...CrmKnowledgeBaseQuestionV2ApiImpl.updateExpire#1",
    "name": "updateExpire",
    "kind": "Method",
    "filePath": "...CrmKnowledgeBaseQuestionV2ApiImpl.java",
    "startLine": 965,
    "endLine": 999,
    "content": "完整方法源码"
  },
  "outgoing": {
    "calls": [
      {"name": "updateExpire", "filePath": "...V2Service.java"},
      {"name": "updateExpire", "filePath": "...V2ServiceImpl.java"},
      {"name": "delayNoticeByEmplId", "filePath": "...KnowledgeNoticeProcess.java"}
    ],
    "method_implements": []
  },
  "processes": []
}
```

对另一个同名 handler 指定另一个 file 后，也能精确返回：

```text
CrmKnowledgeBaseQuestionApiImpl.updateExpire
CrmKnowledgeBaseQuestionV2ApiImpl.updateExpire
```

结论：本地 GitNexus 已经具备用 \`function \+ file\_path\` 零歧义获取源码及 outgoing calls 的能力。当前项目失败不是 GitNexus 不支持，而是项目的 \`export\_endpoint\(\)\` 没把 endpoint 已知的 \`file\_path/controller/start\_line\` 用起来。

### 1\.4 GitNexus 实测中必须考虑的细节

1\. \`context \-\-content\` 的 graph 行号存在已知 \`\-1\` 偏移；当前 \`\_traverse\_call\_graph\(\)\` 已通过从磁盘 \`start\+1/end\+1\` 重读修正，保留这一逻辑。

2\. \`outgoing\.calls\` 可能包含当前方法自身；遍历时要过滤 self\-loop。

3\. interface 和 implementation 可能同时出现在 calls 中；保留二者，BFS 去重即可。

4\. \`query\` 在该索引上提示 FTS 缺失，不应把 query/语义搜索放进生产预提取关键路径。

5\. \`impact\` 能做下游遍历，但输出不是完整源码；预提取继续使用精确 \`context \-\-content\`。

6\. \`route\_map\` 对当前 Java 项目的局部 route 并不稳定；接口身份应优先使用 \`file\_path \+ function \+ start\_line\`。

7\. GitNexus graph 并不保证动态分派、AOP、Mapper XML 等全部闭合，所以成功模式仍要允许补读。

8\. GitNexus 1\.6\.9 的 \`context\` 返回 \`epistemic\`：\`exact\` 表示当前物化图上的精确视图，\`lower\-bound\` 表示接口/DI/动态分派边界可能使真实调用更多。预提取必须保留这个信号。

9\. \`context\` 的 incoming/outgoing 查询各自最多返回 30 条；coverage 不能把“没有更多返回”解释为数学意义上的全部调用已枚举。

10\. 当前 \`\_context\(\)\` 通过 CLI 调用时没有传 \`kind=Method\`，但 file\_path \+ name 已经能精确命中实测 handler；后续如果出现同文件重载，应优先使用 context 返回的 uid 再查询。

---

## 2\. 修改文件总表

### 2\.1 必改文件

|文件|修改内容|
|---|---|
|\`core/source\_delivery\.py\`|新增路径规范化、空结果、manifest 构造纯函数|
|\`tools/gitnexus\_audit/templates\.py\`|Controller method 查询返回 GitNexus symbol id|
|\`tools/gitnexus\_audit/extract\_api\.py\`|支持 controller/file\_path/start\_line 精确筛选|
|\`tools/gitnexus\_audit/export\_endpoint\.py\`|传递精确身份、typed error、coverage、handler 标记|
|\`core/gitnexus\_preextractor\.py\`|统一成功/失败返回，校验 handler，构造 manifest|
|\`orchestration/orchestrator\.py\`|feature flag 下走新的结构化 GitNexus 路径|
|\`agents/audit\_context\.py\`|将 source delivery 状态传给 EndpointContext|
|\`agents/source\_reuse\.py\`|新增 EndpointAuditor 专用 read\_file 覆盖判断|
|\`agents/endpoint\_auditor\.py\`|新字段、prompt、无源码 fail\-open、history reset、guard|
|\`core/config\.py\`|新增开关|
|\`\.env\.example\`|新增配置说明|
|\`scripts/dump\_endpoint\_prompts\.py\`|修复过期函数签名和策略漂移|

### 2\.2 新增测试文件

|文件|覆盖内容|
|---|---|
|\`tests/test\_source\_delivery\.py\`|路径和 manifest|
|\`tests/test\_gitnexus\_preextractor\.py\`|GitNexus 状态与结果契约|
|\`tests/test\_gitnexus\_export\_endpoint\.py\`|精确消歧和 coverage|
|\`tests/test\_source\_reuse\.py\`|重复读取 guard|

### 2\.3 扩展既有测试

\- \`tests/test\_audit\.py\`

\- \`tests/test\_endpoint\_auditor\.py\`

\- \`tests/test\_orchestration\_support\.py\`

---

## 3\. 新增 \`core/source\_delivery\.py\`

创建完整文件：

```python
"""Endpoint source-delivery helpers.

This module is deliberately pure: no LLM, database or tool execution.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Iterable


SOURCE_MODE_GITNEXUS = "gitnexus"
SOURCE_MODE_AGENT_READ = "agent_read"

PREEXTRACT_NOT_ATTEMPTED = "not_attempted"
PREEXTRACT_SUCCESS = "success"
PREEXTRACT_UNAVAILABLE = "unavailable"
PREEXTRACT_NOT_FOUND = "not_found"
PREEXTRACT_AMBIGUOUS = "ambiguous"
PREEXTRACT_EMPTY = "empty"
PREEXTRACT_STALE = "stale"
PREEXTRACT_ERROR = "error"


def normalize_repo_relative_path(
    repo_root: str | Path,
    value: str | Path | None,
) -> str | None:
    """Return a safe POSIX repo-relative path, or None when uncertain."""
    raw = str(value or "").strip().replace("\\", "/")
    if not raw:
        return None

    root = Path(repo_root).expanduser().resolve(strict=False)
    candidate = Path(raw).expanduser()
    if candidate.is_absolute():
        resolved = candidate.resolve(strict=False)
    else:
        resolved = (root / candidate).resolve(strict=False)

    try:
        relative = resolved.relative_to(root)
    except ValueError:
        return None

    normalized = relative.as_posix()
    if not normalized or normalized == "." or normalized.startswith("../"):
        return None
    return normalized


def empty_source_delivery(
    status: str,
    error_code: str = "",
    error_message: str = "",
) -> dict[str, Any]:
    """Stable result for every GitNexus failure path."""
    return {
        "source_delivery_version": 1,
        "source_mode": SOURCE_MODE_AGENT_READ,
        "source_origin": "none",
        "preextract_status": status,
        "preextract_error_code": error_code,
        "preextract_error_message": error_message[:1000],
        "handler_source": "",
        "handler_source_id": "",
        "handler_file": "",
        "handler_start_line": None,
        "handler_end_line": None,
        "callee_sources": [],
        "direct_callees": [],
        "inputs": [],
        "outputs": None,
        "source_manifest": [],
        "gitnexus_edges": [],
        "coverage": {
            "status": "unknown",
            "epistemic": "unknown",
            "boundaries": [],
            "max_depth": 8,
            "reached_depth": 0,
            "visited_count": 0,
            "resolved_count": 0,
            "unresolved_count": 0,
            "truncated_count": 0,
        },
    }


def _positive_int(value: Any) -> int | None:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


def build_source_manifest(
    blocks: Iterable[dict[str, Any]],
    repo_root: str | Path,
) -> list[dict[str, Any]]:
    """Build non-content metadata for source blocks injected into the LLM."""
    manifest: list[dict[str, Any]] = []
    seen: set[tuple[str, int | None, int | None, str]] = set()

    for block in blocks:
        content = str(block.get("content") or block.get("source") or "")
        if not content.strip():
            continue

        path = normalize_repo_relative_path(
            repo_root,
            block.get("file") or block.get("file_path"),
        )
        start = _positive_int(block.get("start_line"))
        end = _positive_int(block.get("end_line"))
        content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        line_count = len(content.splitlines())
        range_verified = bool(
            path
            and start
            and end
            and start <= end
            and line_count == end - start + 1
        )

        dedupe_key = (path or "", start, end, content_hash)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        identity = f"{path or ''}:{start or ''}:{end or ''}:{content_hash}"
        source_id = "gn:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]
        manifest.append({
            "source_id": source_id,
            "name": str(block.get("name") or ""),
            "kind": str(block.get("kind") or "callee"),
            "file_path": path or "",
            "start_line": start,
            "end_line": end,
            "depth": int(block.get("depth") or 0),
            "content_sha256": content_hash,
            "char_count": len(content),
            "line_count": line_count,
            "range_verified": range_verified,
        })

    return manifest


def source_id_for(
    manifest: list[dict[str, Any]],
    *,
    kind: str,
    file_path: str,
    start_line: int | None,
    end_line: int | None,
) -> str:
    for item in manifest:
        if (
            item.get("kind") == kind
            and item.get("file_path") == file_path
            and item.get("start_line") == start_line
            and item.get("end_line") == end_line
        ):
            return str(item.get("source_id") or "")
    return ""
```

注意：\`normalize\_repo\_relative\_path\(\)\` 只在能证明路径位于 repo root 内时返回值。guard 必须把 \`None\` 解释为“无法判断，放行”，不能解释为“拒绝读取”。

---

## 4\. 修改 GitNexus endpoint 精确定位

### 4\.1 修改 \`tools/gitnexus\_audit/templates\.py\`

\`GET\_CONTROLLER\_METHODS\` 的 \`RETURN\` 中增加：

```cypher
m.id AS uid,
```

即：

```cypher
RETURN
  m.id AS uid,
  c.name AS controller,
  m.name AS function,
  m.startLine AS start_line,
  m.endLine AS end_line,
  m.filePath AS file_path,
  m.parameterCount AS param_count
```

GitNexus 1\.6\.9 的 symbol 唯一字段是 \`id\`，不是 \`uid\`；\`context\` 返回时才把它映射成 \`symbol\.uid\`。本机 Cypher 已验证 \`m\.uid\` 会报 property 不存在，所以查询模板必须使用 \`m\.id AS uid\`。

这个 uid 用于后续 \`gitnexus context \-\-uid \.\.\. \-\-content\`，可以消除同文件方法重载歧义。

### 4\.2 修改 \`tools/gitnexus\_audit/extract\_api\.py\`

#### 4\.2\.1 新增路径比较 helper

在 \`\_path\_matches\(\)\` 附近增加：

```python
def _normalize_source_path(repo_path: Path, value: str) -> str:
    raw = str(value or "").strip().replace("\\", "/")
    if not raw:
        return ""
    candidate = Path(raw)
    if candidate.is_absolute():
        try:
            return candidate.resolve(strict=False).relative_to(
                repo_path.resolve(strict=False)
            ).as_posix()
        except ValueError:
            return candidate.resolve(strict=False).as_posix()
    return candidate.as_posix().lstrip("./")


def _same_source_file(repo_path: Path, left: str, right: str) -> bool:
    return bool(left and right) and (
        _normalize_source_path(repo_path, left)
        == _normalize_source_path(repo_path, right)
    )
```

#### 4\.2\.2 让 Controller row 查询先在图上精确过滤

修改 \`\_fetch\_controller\_method\_rows\(\)\` 签名：

```python
def _fetch_controller_method_rows(
    repo_path: Path,
    *,
    function: str = "",
    controller: str = "",
    file_path: str = "",
    page_size: int = 120,
) -> list[dict[str, Any]]:
```

在解析 \`ORDER BY\` 前构造精确 WHERE 条件：

```python
filters: list[str] = []
    if function.strip():
        filters.append(f"m.name = '{_cypher_literal(function.strip())}'")
    if controller.strip():
        filters.append(f"c.name = '{_cypher_literal(controller.strip())}'")
    normalized_file = _normalize_source_path(repo_path, file_path)
    if normalized_file:
        filters.append(f"m.filePath = '{_cypher_literal(normalized_file)}'")

    base = GET_CONTROLLER_METHODS.strip()
    if filters:
        marker = "\nRETURN"
        if marker not in base:
            raise RuntimeError("GET_CONTROLLER_METHODS missing RETURN marker")
        query_head, query_return = base.split(marker, 1)
        base = (
            query_head
            + "\n    AND "
            + "\n    AND ".join(filters)
            + marker
            + query_return
        )
```

注意：模板已有多行 \`WHERE \(\.\.\.\)\`，不能简单把字符串插到 \`RETURN\` 前形成 \`\.\.\.\) AND \.\.\.\` 的不确定语法；上面的做法是在完整 WHERE 表达式之后追加 \`AND\` 条件。

保留后面的 pagination。每个 endpoint 不再先拉取全部 Controller method 再在 Python 中筛选；精确 function/controller/file\_path 会直接进入 Cypher WHERE。

\`extract\_apis\(\)\` 中将：

```python
rows = _fetch_controller_method_rows(repo_path)
```

改为：

```python
rows = _fetch_controller_method_rows(
    repo_path,
    function=function,
    controller=controller,
    file_path=file_path,
)
```

#### 4\.2\.3 修改 \`extract\_apis\(\)\` 签名

从：

```python
def extract_apis(
    repo_path: str | Path,
    include_data_flow: bool = True,
    *,
    function: str = "",
    route: str = "",
    method: str = "",
) -> list[dict[str, Any]]:
```

改为：

```python
def extract_apis(
    repo_path: str | Path,
    include_data_flow: bool = True,
    *,
    function: str = "",
    route: str = "",
    method: str = "",
    controller: str = "",
    file_path: str = "",
    start_line: int | None = None,
) -> list[dict[str, Any]]:
```

#### 4\.2\.4 在函数顶部增加 filter

```python
function_filter = function.strip()
    route_filter = route.strip()
    method_filter = method.strip().upper()
    controller_filter = controller.strip()
    file_filter = file_path.strip()
    try:
        start_filter = int(start_line) if start_line not in (None, "") else None
    except (TypeError, ValueError):
        start_filter = None

    # 精确 endpoint 身份存在时，route 只作为提示，不再作为硬过滤。
    # 原因：当前项目部分 endpoint path 只保存方法级 path，部分保存 full path。
    has_exact_identity = bool(file_filter or controller_filter or start_filter)
```

#### 4\.2\.5 在遍历 row 时最先应用精确身份

将 loop 开头改为：

```python
for row in rows:
        row_controller = str(row["controller"])
        function_name = str(row["function"])
        row_file = str(row["file_path"])
        row_start = int(row["start_line"]) + 1

        if function_filter and function_name != function_filter:
            continue
        if controller_filter and row_controller != controller_filter:
            continue
        if file_filter and not _same_source_file(repo_path, row_file, file_filter):
            continue
        if start_filter is not None and abs(row_start - start_filter) > 1:
            continue

        controller = row_controller
        file_path = row_file
        start_line = int(row["start_line"])
        end_line = int(row["end_line"])
```

允许一行误差是兼容 GitNexus 1\.6\.9 的 graph 行号偏移。\`file\_path \+ function\` 是主身份，start\_line 是重载/重复方法的附加锚点。

在构造 \`api\` dict 时增加：

```python
"uid": row.get("uid", ""),
```

#### 4\.2\.6 修改 route filter

从：

```python
if route_filter and not _path_matches(route_filter, full_path or ""):
    continue
```

改为：

```python
if (
    route_filter
    and not has_exact_identity
    and not _path_matches(route_filter, full_path or "")
):
    continue
```

不要删除旧 route 匹配。没有精确 endpoint 身份的 CLI 调用仍使用原行为。

---

## 5\. 修改 \`tools/gitnexus\_audit/export\_endpoint\.py\`

### 5\.0 \`\_context\(\)\` 优先使用 symbol uid

将当前：

```python
def _context(name: str, file_path: str, repo_path: Path) -> dict[str, Any]:
    return run_gitnexus(
        ["context", name, "-f", file_path, "--content"],
        repo_path=repo_path,
    )
```

替换为：

```python
def _context(
    name: str,
    file_path: str,
    repo_path: Path,
    *,
    uid: str = "",
) -> dict[str, Any]:
    args = ["context"]
    if uid:
        args.extend(["--uid", uid])
    else:
        args.append(name)
        if file_path:
            args.extend(["--file", file_path])
    args.append("--content")
    return run_gitnexus(args, repo_path=repo_path)
```

这里使用 GitNexus 1\.6\.9 CLI 已验证支持的 \`\-\-uid/\-\-file/\-\-content\`。

### 5\.1 在文件顶部增加 typed error

```python
class EndpointExportError(ValueError):
    code = "endpoint_export_error"


class EndpointNotFoundError(EndpointExportError):
    code = "api_not_found"


class EndpointAmbiguousError(EndpointExportError):
    code = "ambiguous_api_match"

    def __init__(self, message: str, candidates: list[dict[str, Any]]):
        super().__init__(message)
        self.candidates = candidates
```

继承 \`ValueError\`，确保现有 CLI 中的旧异常捕获仍兼容。

### 5\.2 扩展 \`export\_endpoint\(\)\` 签名

```python
def export_endpoint(
    repo_path: str | Path,
    *,
    lang: str = "java",
    route: str = "",
    function: str = "",
    method: str = "",
    controller: str = "",
    file_path: str = "",
    start_line: int | None = None,
    csv_route_path: str = "",
    vin_param: str = "",
    max_depth: int = 8,
) -> dict[str, Any]:
```

### 5\.3 Java 分支传递精确身份

替换 \`apis = extract\_fn\(\.\.\.\)\`：

```python
extract_kwargs: dict[str, Any] = {
        "include_data_flow": False,
        "function": function,
        "route": route,
        "method": method,
    }
    if lang == "java":
        extract_kwargs.update({
            "controller": controller,
            "file_path": file_path,
            "start_line": start_line,
        })

    apis = extract_fn(repo_path, **extract_kwargs)
```

不要把 Java 新参数直接传给 PHP extractor，避免破坏 PHP 签名。

### 5\.4 替换异常

```python
if not apis:
        raise EndpointNotFoundError(
            "No API found for "
            f"route={route!r} method={method!r} function={function!r} "
            f"controller={controller!r} file_path={file_path!r}"
        )

    if len(apis) > 1:
        message = (
            f"Ambiguous API match ({len(apis)} hits) for "
            f"route={route!r} method={method!r} function={function!r}: "
            + ", ".join(
                f"{a['http_method']} {a['path']} "
                f"({a['controller']}.{a['function']} @ {a['file_path']})"
                for a in apis
            )
        )
        raise EndpointAmbiguousError(message, apis)
```

### 5\.5 给 traversal 增加 coverage

将签名改成：

```python
def _traverse_call_graph(
    entry_name: str,
    entry_file: str,
    repo_path: Path,
    max_depth: int = 8,
    entry_uid: str = "",
) -> tuple[
    dict[str, dict[str, Any]],
    list[dict[str, str]],
    dict[str, Any],
]:
```

将原 queue/seen 初始化和出队代码改成：

```python
queue: list[tuple[str, str, int, str]] = [
        (entry_name, entry_file, 0, entry_uid)
    ]
    seen: set[tuple[str, str]] = set()

    while queue:
        name, file_path, depth, symbol_uid = queue.pop(0)
        key = (name, file_path)
```

函数开头增加：

```python
coverage: dict[str, Any] = {
        "status": "complete",
        "epistemic": "exact",
        "boundaries": [],
        "max_depth": max_depth,
        "reached_depth": 0,
        "visited_count": 0,
        "resolved_count": 0,
        "unresolved_count": 0,
        "truncated_count": 0,
        "unresolved": [],
        "truncated": [],
    }
```

在 \`seen\.add\(key\)\` 后：

```python
coverage["visited_count"] += 1
        coverage["reached_depth"] = max(
            coverage["reached_depth"], depth
        )
```

替换 context 异常处理：

```python
try:
            ctx = _context(name, file_path, repo_path, uid=symbol_uid)
        except RuntimeError as exc:
            coverage["unresolved_count"] += 1
            if len(coverage["unresolved"]) < 50:
                coverage["unresolved"].append({
                    "name": name,
                    "file_path": file_path,
                    "depth": depth,
                    "reason": f"context_error:{type(exc).__name__}",
                })
            continue

        if ctx.get("status") != "found":
            coverage["unresolved_count"] += 1
            if len(coverage["unresolved"]) < 50:
                coverage["unresolved"].append({
                    "name": name,
                    "file_path": file_path,
                    "depth": depth,
                    "reason": f"status:{ctx.get('status', 'unknown')}",
                })
            continue
```

在成功 context 后合并 GitNexus 自带 epistemic 信号：

```python
if ctx.get("epistemic") == "lower-bound":
            coverage["status"] = "partial"
            coverage["epistemic"] = "lower-bound"
            for boundary in ctx.get("boundaries") or []:
                if len(coverage["boundaries"]) < 50:
                    coverage["boundaries"].append(boundary)
```

不要把 \`epistemic=exact\` 描述为“整个程序调用链百分之百完整”；它只表示 GitNexus 当前物化图没有识别到接口/DI 下界风险。

成功找到 method symbol 后：

```python
coverage["resolved_count"] += 1
        ctx["_audit_depth"] = depth
```

在遍历 outgoing calls 时过滤 self\-loop，并记录 max\-depth 截断：

```python
outgoing = ctx.get("outgoing") or {}
        calls = outgoing.get("calls") or []

        if depth >= max_depth:
            for callee in calls:
                callee_name = callee.get("name")
                callee_file = callee.get("filePath")
                if not callee_name or not callee_file:
                    continue
                callee_key = (callee_name, callee_file)
                if callee_key == key or callee_key in seen:
                    continue
                coverage["truncated_count"] += 1
                if len(coverage["truncated"]) < 50:
                    coverage["truncated"].append({
                        "name": callee_name,
                        "file_path": callee_file,
                        "depth": depth + 1,
                    })
            continue

        for callee in calls:
            callee_name = callee.get("name")
            callee_file = callee.get("filePath")
            if not callee_name or not callee_file:
                continue
            callee_key = (callee_name, callee_file)
            if callee_key == key:
                continue
            queue.append((
                callee_name,
                callee_file,
                depth + 1,
                str(callee.get("uid") or ""),
            ))
```

函数返回前：

```python
if coverage["unresolved_count"] or coverage["truncated_count"]:
        coverage["status"] = "partial"

    return symbols, unique_edges, coverage
```

诊断数组最多保存 50 条，但 \`unresolved\_count\` 和 \`truncated\_count\` 必须独立累加实际数量，不能用被截断后的诊断数组长度代替。

相应修改调用：

```python
symbols, edges, coverage = _traverse_call_graph(
    entry_name,
    entry_file,
    repo_path,
    max_depth=max_depth,
    entry_uid=str(api_raw.get("uid") or ""),
)
```

并将 coverage 放入 full payload：

```python
"gitnexus": {
    ...,
    "symbols": symbols,
    "edges": edges,
    "coverage": coverage,
},
```

### 5\.6 修改 \`slim\_for\_audit\(\)\`，明确 handler 并稳定排序

完整替换函数主体：

```python
def slim_for_audit(full: dict[str, Any]) -> dict[str, Any]:
    """Return compact endpoint source IR with explicit handler identity."""
    api = full.get("api") or {}
    entry_name = str(api.get("function") or "")
    entry_file = str(api.get("file") or "").replace("\\", "/")

    contents: list[dict[str, Any]] = []
    for ctx in (full.get("gitnexus") or {}).get("symbols", {}).values():
        sym = ctx.get("symbol") or {}
        content = sym.get("content") or ""
        if not content:
            continue
        sym_file = str(sym.get("filePath") or "").replace("\\", "/")
        is_handler = (
            sym.get("name") == entry_name
            and sym_file == entry_file
        )
        contents.append({
            "name": sym.get("name"),
            "uid": sym.get("uid"),
            "kind": "handler" if is_handler else "callee",
            "depth": int(ctx.get("_audit_depth") or 0),
            "file": sym.get("filePath"),
            "start_line": sym.get("startLine"),
            "end_line": sym.get("endLine"),
            "content": content,
        })

    contents.sort(key=lambda item: (
        0 if item["kind"] == "handler" else 1,
        int(item.get("depth") or 0),
        str(item.get("file") or ""),
        int(item.get("start_line") or 0),
    ))

    return {
        "api": api,
        "inputs": compact_inputs(full.get("inputs") or []),
        "outputs": compact_outputs(full.get("outputs")),
        "content": contents,
        "edges": (full.get("gitnexus") or {}).get("edges") or [],
        "coverage": (full.get("gitnexus") or {}).get("coverage") or {},
    }
```

这一步消除“默认 content\[0\] 就是 handler”的隐式假设。

---

## 6\. 修改 \`core/gitnexus\_preextractor\.py\`

### 6\.1 增加 import

```python
import re

from core.source_delivery import (
    PREEXTRACT_AMBIGUOUS,
    PREEXTRACT_EMPTY,
    PREEXTRACT_ERROR,
    PREEXTRACT_NOT_FOUND,
    PREEXTRACT_STALE,
    PREEXTRACT_SUCCESS,
    PREEXTRACT_UNAVAILABLE,
    SOURCE_MODE_GITNEXUS,
    build_source_manifest,
    empty_source_delivery,
    normalize_repo_relative_path,
    source_id_for,
)
```

### 6\.2 新增 handler 校验 helper

```python
def _handler_is_valid(
    handler: dict[str, Any],
    endpoint: dict,
    repo_path: str,
) -> tuple[bool, str]:
    source = str(handler.get("content") or "")
    if not source.strip():
        return False, "handler_source_empty"

    function = str(
```

> （注：部分内容可能由 AI 生成）
