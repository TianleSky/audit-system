"""跨服务边界验证 — 调度层三轨决策器(跨服务边界验证深度改造 §3.2)。

设计原则:
- 调度层做确定性的材料组织,agent 只做语义判定
- 指纹判定在调度层,不信任 agent 自觉
- 任何失败路径都收敛到 boundary_status 四值之一,绝不向上抛异常阻断接口审计

三轨(按成本与可靠性排序):
  轨道A gitnexus_linked   ContractLink 定位下游符号 → read 实现源码 + Mapper XML
  轨道B source_available  服务名=目录名 → locate_feign_impl → read 实现 + XML
  轨道C decompiled        ~/.m2 定位 apimodel jar → CFR 反编译(缓存)→ 读契约 .java
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from core.config import AgentConfig, get_config
from core.feign_resolver import (
    contract_fields_from_jar,
    extract_feign_call_sites,
    guess_mapper_xmls,
    locate_feign_impl,
    resolve_availability,
    scan_feign_clients,
)
from core.source_context import EndpointSourceContext, SourceBlock

log = logging.getLogger("audit.cross_service")

_PROJECT_ROOT = Path(__file__).resolve().parent.parent

# 授权类漏洞(与 data/vuln_catalog.json 实际 id 对齐)
AUTHZ_VULN_TYPES = frozenset({
    "idor",
    "vertical_privilege_escalation",
    "auth_bypass",
})

# ── 指纹静态模式(只锚源码文本,禁止锚证据文本)──

# 服务端身份注入: setUserId/setAccountId 等身份 setter
_IDENTITY_SETTER_RE = re.compile(
    r"\.(set(UserId|AccountId|MemberId|CustomerId|MerchantId|OpenId|"
    r"LoginAccount|BuyerId|OwnerId|CreatorId))\s*\(",
    re.I,
)
# 服务端身份来源: 参数/赋值来自会话上下文而非请求参数
_SERVER_SOURCE_RE = re.compile(
    r"(login\w*|session|token|currentUser|current_user|principal|"
    r"SecurityContext|getLoginUser|getUser\(\)|authUser|auth\w*Info)",
    re.I,
)
# 用户可控对象 ID: 请求入参或 ID 字段
_CONTROLLABLE_ID_RE = re.compile(
    r"(@PathVariable|@RequestParam|@RequestBody|@ModelAttribute"
    r"|\b\w+Id\b|\bgetId\s*\(|request\.get|dto\.get|param\.get)",
)
_FEIGN_MARKER_RE = re.compile(r"(@FeignClient|FeignClient\b|\w+(Client|FeignClient)\s+\w+\s*;)")


def feign_boundary_fingerprint(
    ctx: EndpointSourceContext,
    selected_types: list[str] | None,
) -> bool:
    """纯静态指纹: 授权类 ∧ Feign 终止 ∧ 服务端身份入契约。

    三条件 AND,宁可不触发(漏增强不产生误报)。锚点仅限
    ctx.handler.content + blocks[].content(源码),禁止锚证据文本。
    """
    if ctx is None:
        return False

    # 条件1: 任务/接口选定类型含授权类
    if selected_types is not None:
        if not (set(selected_types) & AUTHZ_VULN_TYPES):
            return False

    sources: list[str] = []
    handler = getattr(ctx, "handler", None)
    if handler is not None and getattr(handler, "content", ""):
        sources.append(handler.content)
    for blk in getattr(ctx, "blocks", None) or []:
        content = getattr(blk, "content", "") or ""
        if content:
            sources.append(content)
    if not sources:
        return False

    joined = "\n".join(sources)

    # 条件2: 源码中出现 Feign 客户端调用
    has_feign = False
    for src in sources:
        if _FEIGN_MARKER_RE.search(src) or extract_feign_call_sites(src):
            has_feign = True
            break
    if not has_feign:
        return False

    # 条件3: DTO 构建处同时出现服务端身份注入 + 用户可控对象 ID
    has_identity = False
    for src in sources:
        for m in _IDENTITY_SETTER_RE.finditer(src):
            # 身份 setter 所在行 ± 上下文 3 行内出现服务端来源 → 注入成立
            line_no = src[:m.start()].count("\n")
            lines = src.split("\n")
            window = "\n".join(lines[max(0, line_no - 3):line_no + 4])
            if _SERVER_SOURCE_RE.search(window):
                has_identity = True
                break
        if has_identity:
            break
    if not has_identity:
        return False

    if not _CONTROLLABLE_ID_RE.search(joined):
        return False

    return True


# ── Bootstrap 结果 ──


@dataclass
class GroupSyncResult:
    """CrossServiceBootstrap 产出。全链路失败时为空的 links,不抛异常。"""

    links: dict = field(default_factory=dict)          # {consumer_symbolUid: link}
    feign_clients: list = field(default_factory=list)  # scan_feign_clients 结果
    analyzed: list = field(default_factory=list)       # 本次新索引的下游仓库
    errors: list = field(default_factory=list)         # 降级记录(不阻断)
    cli_available: bool = False


# ── 轨道C: apimodel jar 反编译 ──


async def _track_c_contract_source(jar_path: str, client_type: str) -> str:
    """反编译 apimodel jar 并提取 Feign 接口契约源码(注解+方法+DTO 字段)。

    复用 jar_decompiler 缓存机制: 整包缓存命中 → 直接读;否则整包反编译;
    整包失败 → 单类模式(--jarfilter)重试;仍失败返回空串。
    """
    from core.jar_decompiler import (
        decompile_class,
        decompile_jar,
        read_cached_class,
    )

    jar = Path(jar_path)
    artifact = jar.stem  # 如 mall-promotion-apimodel-1.0.0
    # 1) 缓存直读
    cached = await asyncio.to_thread(read_cached_class, artifact, client_type)
    if cached:
        return cached

    # 2) 整包反编译(内部有磁盘缓存与超时控制)
    result = await decompile_jar(jar, artifact)
    if not result.error:
        cached = await asyncio.to_thread(read_cached_class, artifact, client_type)
        if cached:
            return cached

    # 3) 单类模式兜底(大包超时时只反编译目标类)
    single = await decompile_class(jar, client_type)
    if single and not single.startswith("Error"):
        return single
    return ""


# ── Enricher ──


class CrossServiceEnricher:
    """每接口执行,指纹命中才工作(由 EndpointSourceProvider.prepare 调用)。"""

    def __init__(
        self,
        group_result: GroupSyncResult | None,
        repo_path: str,
        config: AgentConfig | None = None,
    ) -> None:
        self.config = config or get_config()
        self.repo_path = repo_path
        gr = group_result or GroupSyncResult()
        self.group_links: dict = gr.links or {}
        self.feign_clients: list = gr.feign_clients or []
        # client 接口名 → 服务名 映射(scan_feign_clients 的 client_class 即接口名)
        self._client_to_service: dict[str, str] = {}
        for fc in self.feign_clients:
            cls = str(fc.get("client_class") or "").strip()
            svc = str(fc.get("service_name") or "").strip()
            if cls and svc:
                self._client_to_service[cls] = svc
                self._client_to_service[cls.lower()] = svc

    # ── 公共入口 ──

    async def enrich(self, ctx: EndpointSourceContext) -> EndpointSourceContext:
        """指纹命中后组织下游材料。全部异常吞掉,最终 boundary_status ∈
        {linked_verified, unknown}。绝不抛异常。
        """
        try:
            return await self._enrich_impl(ctx)
        except Exception as exc:  # noqa: BLE001
            log.warning("CrossServiceEnricher 异常降级 unknown: %s", exc)
            ctx.boundary_status = "unknown"
            return ctx

    # ── 内部实现 ──

    async def _enrich_impl(self, ctx: EndpointSourceContext) -> EndpointSourceContext:
        cfg = self.config
        budget = int(cfg.cross_service_downstream_budget_chars)

        # 汇总源码文本,提取 Feign 调用点
        sources: list[str] = []
        if ctx.handler is not None and ctx.handler.content:
            sources.append(ctx.handler.content)
        for blk in ctx.blocks or []:
            if blk.content:
                sources.append(blk.content)

        call_sites: list[dict] = []
        seen_clients: set[str] = set()
        for src in sources:
            for site in extract_feign_call_sites(src):
                ctype = site.get("client_type") or ""
                if ctype and ctype not in seen_clients:
                    seen_clients.add(ctype)
                    call_sites.append(site)
        # 字段声明未出现在提取源码中时,退化为按已知 client 接口逐个尝试
        if not call_sites:
            for cls in list(self._client_to_service.keys()):
                if cls == cls.lower():
                    continue
                call_sites.append({"client_type": cls, "method": ""})

        if not call_sites:
            # 指纹命中但提取源码中找不到调用点 → 无法取证
            ctx.boundary_status = "unknown"
            ctx.truncated_reasons.append("cross_service:no_call_sites")
            return ctx

        used = 0
        verified = False
        extra_roots = cfg.cross_service_source_roots

        for site in call_sites:
            if used >= budget:
                ctx.truncated_reasons.append("cross_service:budget")
                break
            client_type = site.get("client_type") or ""
            method = site.get("method") or ""
            service_name = self._client_to_service.get(
                client_type,
                self._client_to_service.get(client_type.lower(), ""),
            )
            if not service_name:
                # 无服务名(常量解析失败等)→ 直接按目录名猜测不可行,记 unknown
                continue

            avail = await asyncio.to_thread(
                resolve_availability,
                self.repo_path, service_name,
                self.group_links, extra_roots,
            )
            mode = avail.get("mode", "unknown")

            blocks: list[SourceBlock] = []
            if mode == "gitnexus_linked":
                blocks = await self._track_a(avail, client_type, method)
            if not blocks and mode in ("gitnexus_linked", "source_available"):
                downstream = avail.get("downstream_repo") or ""
                if downstream:
                    blocks = await asyncio.to_thread(
                        self._track_b, downstream, client_type, method,
                    )
            if not blocks and mode == "decompiled" and avail.get("jar"):
                blocks = await self._track_c(avail["jar"], client_type)

            if not blocks:
                continue

            # 预算内追加
            for blk in blocks:
                if used + blk.char_count > budget:
                    ctx.truncated_reasons.append(f"cross_service:budget:{client_type}")
                    break
                ctx.blocks.append(blk)
                used += blk.char_count
                verified = True

        ctx.boundary_status = "linked_verified" if verified else "unknown"
        if verified:
            ctx.boundaries.append("cross_service_downstream")
        ctx.total_chars += used
        return ctx

    # ── 轨道A: GitNexus ContractLink ──

    async def _track_a(
        self, avail: dict, client_type: str, method: str,
    ) -> list[SourceBlock]:
        """按 links 表中 provider_file 读下游实现源码 + Mapper XML。"""
        link = avail.get("link") or {}
        provider_repo = str(link.get("provider_repo") or avail.get("downstream_repo") or "")
        provider_file = str(link.get("provider_file") or "")
        if not provider_repo:
            return []

        blocks: list[SourceBlock] = []
        target = Path(provider_repo) / provider_file if provider_file else None
        if target is not None and target.is_file():
            try:
                content = target.read_text(encoding="utf-8", errors="replace")
                lines = content.split("\n")
                # ContractLink 带行范围时截取,否则整文件(限 400 行)
                s = int(link.get("provider_start_line") or 1)
                e = int(link.get("provider_end_line") or min(len(lines), s + 399))
                body = "\n".join(lines[max(0, s - 1):e])
                blocks.append(SourceBlock(
                    symbol_uid=str(link.get("contract_id") or ""),
                    name=f"{client_type} 下游实现({Path(provider_repo).name})",
                    kind="callee",
                    depth=-1,
                    file_path=f"cross-service/{Path(provider_repo).name}/{provider_file}",
                    start_line=s,
                    end_line=e,
                    content=body,
                ))
            except OSError as exc:
                log.debug("轨道A 读实现失败: %s", exc)

        # Mapper XML(按实现类/接口名猜)
        blocks.extend(await asyncio.to_thread(
            self._read_mapper_blocks, provider_repo, client_type,
        ))
        return blocks

    # ── 轨道B: 同级源码目录 ──

    def _track_b(
        self, downstream_repo: str, client_type: str, method: str,
    ) -> list[SourceBlock]:
        impl = locate_feign_impl(
            downstream_repo,
            f"{client_type}.{method}" if method else client_type,
        )
        blocks: list[SourceBlock] = []
        if impl:
            blocks.append(SourceBlock(
                symbol_uid="",
                name=f"{impl.get('impl_class') or client_type} 下游实现({Path(downstream_repo).name})",
                kind="callee",
                depth=-1,
                file_path=f"cross-service/{Path(downstream_repo).name}/{impl['file_path']}",
                start_line=impl.get("start_line"),
                end_line=impl.get("end_line"),
                content=impl.get("content") or "",
            ))
            blocks.extend(self._read_mapper_blocks_sync(
                downstream_repo, impl.get("impl_class") or client_type,
            ))
        return blocks

    # ── 轨道C: apimodel jar 反编译 ──

    async def _track_c(self, jar_path: str, client_type: str) -> list[SourceBlock]:
        source = await _track_c_contract_source(jar_path, client_type)
        if not source:
            # 降级: javap 字段级验证(契约是否含身份字段)
            sig = await asyncio.to_thread(
                contract_fields_from_jar, jar_path, self._guess_fqn(client_type),
            )
            if sig:
                source = f"// javap contract signature for {client_type}\n{sig}"
        if not source:
            return []
        return [SourceBlock(
            symbol_uid="",
            name=f"{client_type} Feign 契约(apimodel 反编译)",
            kind="callee",
            depth=-1,
            file_path=f"cross-service/decompiled/{client_type}.java",
            content=source,
        )]

    @staticmethod
    def _guess_fqn(client_type: str) -> str:
        return client_type  # javap 需要 FQN;调用方无包信息时退化为类名

    # ── Mapper XML 读取 ──

    async def _read_mapper_blocks(
        self, downstream_repo: str, name_hint: str,
    ) -> list[SourceBlock]:
        return await asyncio.to_thread(
            self._read_mapper_blocks_sync, downstream_repo, name_hint,
        )

    def _read_mapper_blocks_sync(
        self, downstream_repo: str, name_hint: str,
    ) -> list[SourceBlock]:
        """guess_mapper_xmls → 读 XML 片段(kind=mapper, depth=-1)。"""
        xmls = guess_mapper_xmls(downstream_repo, name_hint)
        blocks: list[SourceBlock] = []
        repo_root = Path(downstream_repo)
        for rel in xmls[:2]:
            p = repo_root / rel
            if not p.is_file():
                continue
            try:
                content = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if len(content) > 12000:
                content = content[:12000] + "\n<!-- ... truncated ... -->"
            blocks.append(SourceBlock(
                symbol_uid="",
                name=f"Mapper XML({rel.rsplit('/', 1)[-1]})",
                kind="mapper",
                depth=-1,
                file_path=f"cross-service/{repo_root.name}/{rel}",
                content=content,
            ))
        return blocks


# ── Bootstrap(任务启动期一次性)──


class CrossServiceBootstrap:
    """任务启动期一次性执行(orchestrator.prepare_repo 之后)。

    全链路失败不抛异常——降级为无 group 模式(空 links),记录 errors。
    """

    def __init__(self, config: AgentConfig | None = None) -> None:
        self.config = config or get_config()

    def run(self, repo_path: str, task_id: str) -> GroupSyncResult:
        result = GroupSyncResult()
        try:
            self._run_impl(repo_path, task_id, result)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"bootstrap:{type(exc).__name__}: {exc}")
            log.warning("CrossServiceBootstrap 异常降级: %s", exc)
        self._persist_cache(task_id, result)
        return result

    # ── 内部实现(同步,经 asyncio.to_thread 调用)──

    def _run_impl(self, repo_path: str, task_id: str, result: GroupSyncResult) -> None:
        cfg = self.config

        # 1. 扫描 Feign 客户端
        clients = scan_feign_clients(repo_path)
        result.feign_clients = clients
        if not clients:
            result.errors.append("no_feign_clients")
            return

        services = sorted({c["service_name"] for c in clients if c.get("service_name")})

        # 2. 定位有源码的下游仓库
        downstream_repos: list[str] = []
        for svc in services:
            avail = resolve_availability(repo_path, svc, None, cfg.cross_service_source_roots)
            if avail["mode"] == "source_available" and avail.get("downstream_repo"):
                downstream_repos.append(avail["downstream_repo"])
        # 主仓库自身也纳入 group(消费端契约)
        repos = [repo_path] + downstream_repos

        # 3. GitNexus CLI 检查
        from core.gitnexus_indexer import has_gitnexus_index, resolve_gitnexus_cmd
        cmd = resolve_gitnexus_cmd(cfg)
        if not cmd or shutil.which(cmd.split()[0]) is None:
            result.errors.append("gitnexus_cli_unavailable")
            return
        result.cli_available = True

        # 4. 未索引仓库执行 analyze(并发受控)
        to_analyze = [r for r in repos if not has_gitnexus_index(Path(r))]
        if to_analyze:
            self._analyze_repos(to_analyze, cmd, result)

        # 5. group create/add/sync
        group_name = f"{cfg.cross_service_group_prefix}{task_id}"
        if not self._group_lifecycle(group_name, repos, cmd, result):
            return

        # 6. 解析 contracts.json → links
        result.links = self._parse_group_contracts(group_name, repos, result)

    def _analyze_repos(
        self, repos: list[str], cmd: str, result: GroupSyncResult,
    ) -> None:
        cfg = self.config
        timeout = max(60, int(getattr(cfg, "recon_timeout", 600) or 600))

        def _analyze_one(repo: str) -> tuple[str, bool, str]:
            try:
                proc = subprocess.run(
                    f'{cmd} analyze "{repo}"',
                    capture_output=True, shell=True,
                    cwd=repo, timeout=timeout,
                )
                if proc.returncode == 0:
                    return repo, True, ""
                err = (proc.stderr or proc.stdout or b"").decode(
                    "utf-8", errors="replace")[:300]
                return repo, False, err or f"exit {proc.returncode}"
            except subprocess.TimeoutExpired:
                return repo, False, f"analyze timeout({timeout}s)"
            except OSError as exc:
                return repo, False, str(exc)

        workers = max(1, int(cfg.cross_service_analyze_concurrency))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for repo, ok, err in pool.map(_analyze_one, repos):
                if ok:
                    result.analyzed.append(repo)
                    log.info("cross-service analyze 成功: %s", repo)
                else:
                    result.errors.append(f"analyze:{Path(repo).name}:{err}")
                    log.warning("cross-service analyze 失败 %s: %s", repo, err)

    def _group_lifecycle(
        self, group_name: str, repos: list[str], cmd: str, result: GroupSyncResult,
    ) -> bool:
        """group create(--force 幂等)→ add(groupPath 每仓库唯一)→ sync。"""

        def _run_cli(args: str, timeout: int = 600) -> tuple[bool, str]:
            try:
                proc = subprocess.run(
                    f"{cmd} {args}",
                    capture_output=True, shell=True, timeout=timeout,
                )
                out = (proc.stderr or proc.stdout or b"").decode(
                    "utf-8", errors="replace")[:300]
                return proc.returncode == 0, out
            except (subprocess.TimeoutExpired, OSError) as exc:
                return False, str(exc)

        ok, err = _run_cli(f'group create "{group_name}" --force', timeout=60)
        if not ok:
            result.errors.append(f"group_create:{err}")
            return False

        seen_paths: set[str] = set()
        for repo in repos:
            rp = str(Path(repo).resolve())
            if rp in seen_paths:
                continue
            seen_paths.add(rp)
            ok, err = _run_cli(f'group add "{group_name}" "{rp}"', timeout=120)
            if not ok:
                result.errors.append(f"group_add:{Path(repo).name}:{err}")

        ok, err = _run_cli(f'group sync "{group_name}"', timeout=900)
        if not ok:
            result.errors.append(f"group_sync:{err}")
            return False
        return True

    def _parse_group_contracts(
        self, group_name: str, repos: list[str], result: GroupSyncResult,
    ) -> dict:
        """解析 group sync 产出的 contracts.json → links 映射表。

        候选路径(按实证环境探测,全部 miss 时返回空表并记录降级)。
        """
        candidates: list[Path] = [
            Path.home() / ".gitnexus" / "groups" / group_name / "contracts.json",
            Path.home() / ".gitnexus" / group_name / "contracts.json",
            _PROJECT_ROOT / "data" / "cross_service" / group_name / "contracts.json",
        ]
        for repo in repos:
            candidates.append(Path(repo) / ".gitnexus" / "groups" / group_name / "contracts.json")

        contracts_path: Path | None = None
        for c in candidates:
            if c.is_file():
                contracts_path = c
                break
        if contracts_path is None:
            result.errors.append("contracts_json_not_found")
            return {}

        try:
            data = json.loads(contracts_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            result.errors.append(f"contracts_parse:{exc}")
            return {}

        links: dict = {}
        entries = data.get("links") if isinstance(data, dict) else data
        if not isinstance(entries, list):
            entries = []
        for link in entries:
            if not isinstance(link, dict):
                continue
            key = str(
                link.get("consumer_symbolUid")
                or link.get("consumer_symbol_uid")
                or link.get("consumer")
                or ""
            )
            if not key:
                continue
            links[key] = {
                "provider_repo": link.get("provider_repo") or link.get("providerRepo") or "",
                "provider_file": link.get("provider_file") or link.get("providerFile") or "",
                "provider_symbol": link.get("provider_symbol") or link.get("providerSymbol") or "",
                "provider_start_line": link.get("provider_start_line"),
                "provider_end_line": link.get("provider_end_line"),
                "contract_id": link.get("contract_id") or link.get("contractId") or "",
                "confidence": link.get("confidence"),
                "match": link.get("match") or link.get("match_type") or "",
            }
        log.info("cross-service contracts: %d links from %s", len(links), contracts_path)
        return links

    def _persist_cache(self, task_id: str, result: GroupSyncResult) -> None:
        """落缓存 data/cross_service/<task_id>/(links.json + feign_clients.json)。"""
        try:
            out_dir = _PROJECT_ROOT / "data" / "cross_service" / task_id
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "links.json").write_text(
                json.dumps(result.links, ensure_ascii=False, indent=1),
                encoding="utf-8",
            )
            (out_dir / "feign_clients.json").write_text(
                json.dumps(result.feign_clients, ensure_ascii=False, indent=1),
                encoding="utf-8",
            )
            if result.errors:
                (out_dir / "errors.txt").write_text(
                    "\n".join(result.errors), encoding="utf-8",
                )
        except OSError as exc:
            log.warning("cross-service 缓存落盘失败: %s", exc)
