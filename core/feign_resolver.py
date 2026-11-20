"""Feign 跨服务解析器 — 跨服务边界验证深度改造 §3.1。

为调度层提供确定性的 Feign 下游定位能力(不依赖 LLM):
- scan_feign_clients: 扫描主仓库 @FeignClient → 下游服务名
- resolve_availability: 四态判定 gitnexus_linked / source_available / decompiled / unknown
- locate_feign_impl: 在下游源码仓库定位 Feign 接口的实现方法
- contract_fields_from_jar: javap 提取契约接口方法签名与 DTO 字段
- guess_mapper_xmls: 按 DAO/Mapper 接口名在下游仓库搜 *Mapper.xml

所有函数为纯静态/只读操作,任何失败都返回空结果而非抛异常,
由调用方(CrossServiceEnricher)收敛到 boundary_status 四值之一。
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
from pathlib import Path

log = logging.getLogger("audit.feign_resolver")

_SKIP_DIRS = frozenset({
    ".git", ".svn", "node_modules", "build", "dist", "target",
    "out", ".gradle", ".idea", "__pycache__",
})

# @FeignClient(...) 捕获: value="x" / name = 'x' / 裸字面量首参 / 常量引用
_FEIGN_CLIENT_RE = re.compile(r"@FeignClient\s*\(([^)]*)\)", re.S)
_FEIGN_BARE_RE = re.compile(r"@FeignClient\b(?!\s*\()")
_KV_LITERAL_RE = re.compile(
    r"(?:value|name)\s*=\s*\"([^\"]+)\"",
)
_FIRST_LITERAL_RE = re.compile(r"^\s*\"([^\"]+)\"")
_CONST_REF_RE = re.compile(r"(?:value|name)\s*=\s*([\w.]+)")
# Feign 客户端字段/变量声明,如 CouponClient couponClient;
_FEIGN_FIELD_RE = re.compile(
    r"^\s*(?:private\s+|protected\s+|public\s+)?([A-Z]\w*(?:Client|FeignClient|Api))\s+(\w+)\s*;",
    re.M,
)


def _norm_service(name: str) -> str:
    """服务名归一化: 小写 + 去分隔符,用于大小写/连字符不敏感匹配。"""
    return re.sub(r"[-_.]", "", (name or "").strip().lower())


def _iter_java_files(root: Path, cap: int = 5000):
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fn in filenames:
            if fn.endswith(".java"):
                yield Path(dirpath) / fn
                count += 1
                if count >= cap:
                    return


def _read_text(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _resolve_constant(repo: Path, const_ref: str, scan_cache: dict) -> str:
    """解析常量引用(如 ServiceNames.COUPON 或 COUPON)为字面量。

    scan_cache: {文件路径: 内容},避免重复 IO。失败返回空串。
    """
    parts = const_ref.split(".")
    const_name = parts[-1]
    holder_class = parts[-2] if len(parts) >= 2 else ""
    pat = re.compile(
        r"(?:static\s+final|final\s+static)\s+String\s+"
        + re.escape(const_name)
        + r"\s*=\s*\"([^\"]+)\""
    )
    for path, content in scan_cache.items():
        if holder_class and holder_class not in path.name:
            # 带类限定(Outer.CONST)时优先匹配同名文件,但不强制
            pass
        m = pat.search(content)
        if m:
            return m.group(1)
    return ""


def scan_feign_clients(repo_path: str) -> list[dict]:
    """扫描仓库中全部 @FeignClient 声明,解析下游服务名。

    Returns:
        [{service_name, client_class, file_path, resolved}]
        resolved=False 表示服务名是未能解析的常量引用(回退字面值也失败)。
    """
    repo = Path(repo_path)
    if not repo.is_dir():
        return []

    scan_cache: dict[Path, str] = {}
    for p in _iter_java_files(repo):
        content = _read_text(p)
        if "@FeignClient" in content:
            scan_cache[p] = content

    results: list[dict] = []
    seen: set[tuple] = set()
    for path, content in scan_cache.items():
        # 类名(用于标注 client_class)
        cls_m = re.search(r"(?:class|interface)\s+(\w+)", content)
        client_class = cls_m.group(1) if cls_m else path.stem

        for m in _FEIGN_CLIENT_RE.finditer(content):
            args = m.group(1)
            service_name = ""
            resolved = False
            lit = _KV_LITERAL_RE.search(args) or _FIRST_LITERAL_RE.search(args)
            if lit:
                service_name = lit.group(1)
                resolved = True
            else:
                cref = _CONST_REF_RE.search(args)
                if cref:
                    service_name = _resolve_constant(repo, cref.group(1), scan_cache)
                    resolved = bool(service_name)
                    if not resolved:
                        # 回退字面值匹配: 用常量名做目录名猜测(标记 resolved=False)
                        service_name = cref.group(1).split(".")[-1]
            key = (service_name, str(path))
            if service_name and key not in seen:
                seen.add(key)
                results.append({
                    "service_name": service_name,
                    "client_class": client_class,
                    "file_path": path.relative_to(repo).as_posix(),
                    "resolved": resolved,
                })
    log.info("scan_feign_clients: %s -> %d feign clients", repo_path, len(results))
    return results


def extract_feign_call_sites(source: str) -> list[dict]:
    """从源码文本中提取 Feign 客户端调用点(供指纹与 enricher 使用)。

    Returns:
        [{client_type, client_var, method}] 如 CouponClient.couponApi.get(...)
        识别模式: 类型以 Client/FeignClient/Api 结尾的字段上的方法调用。
    """
    sites: list[dict] = []
    fields = {m.group(2): m.group(1) for m in _FEIGN_FIELD_RE.finditer(source)}
    if not fields:
        return sites
    call_re = re.compile(
        r"\b(" + "|".join(re.escape(v) for v in fields) + r")\.(\w+)\s*\("
    )
    seen: set[tuple] = set()
    for m in call_re.finditer(source):
        key = (fields[m.group(1)], m.group(2))
        if key not in seen:
            seen.add(key)
            sites.append({
                "client_type": fields[m.group(1)],
                "client_var": m.group(1),
                "method": m.group(2),
            })
    return sites


def search_roots_for(repo_path: str, extra_roots: str = "") -> list[Path]:
    """下游源码搜索根: 主仓库父目录 + 配置项声明的额外根。"""
    roots: list[Path] = []
    parent = Path(repo_path).resolve().parent
    if parent.is_dir():
        roots.append(parent)
    for part in (extra_roots or "").split(","):
        part = part.strip()
        if part:
            p = Path(part).expanduser().resolve()
            if p.is_dir() and p not in roots:
                roots.append(p)
    return roots


def resolve_availability(
    repo_path: str,
    service_name: str,
    group_links: dict | None = None,
    extra_roots: str = "",
) -> dict:
    """四态判定下游服务可用性。

    Args:
        repo_path: 主仓库路径
        service_name: @FeignClient 服务名
        group_links: GitNexus group sync 产出的链接表(可选)
        extra_roots: 额外下游源码搜索根(逗号分隔)

    Returns:
        {mode, service_name, downstream_repo?, jar?, link?}
        mode ∈ gitnexus_linked | source_available | decompiled | unknown
    """
    svc = (service_name or "").strip()
    if not svc:
        return {"mode": "unknown", "service_name": svc}
    norm = _norm_service(svc)

    # 1) group 链接表命中(契约级,最强)
    if group_links and isinstance(group_links, dict):
        for link in group_links.values():
            if not isinstance(link, dict):
                continue
            provider = str(link.get("provider_repo") or link.get("provider") or "")
            if provider and _norm_service(Path(provider).name) == norm:
                return {
                    "mode": "gitnexus_linked",
                    "service_name": svc,
                    "link": link,
                    "downstream_repo": provider,
                }

    # 2) 目录名映射(服务名大小写归一后匹配)
    for root in search_roots_for(repo_path, extra_roots):
        repo_resolved = Path(repo_path).resolve()
        try:
            for entry in root.iterdir():
                if not entry.is_dir() or entry.resolve() == repo_resolved:
                    continue
                if _norm_service(entry.name) == norm:
                    return {
                        "mode": "source_available",
                        "service_name": svc,
                        "downstream_repo": str(entry),
                    }
        except OSError:
            continue

    # 3) ~/.m2 按服务名定位 apimodel jar
    jar = _find_apimodel_jar(svc)
    if jar is not None:
        return {"mode": "decompiled", "service_name": svc, "jar": str(jar)}

    return {"mode": "unknown", "service_name": svc}


def _find_apimodel_jar(service_name: str) -> Path | None:
    """在 ~/.m2 / Gradle cache 中定位 {service}-apimodel*.jar。"""
    norm = _norm_service(service_name)
    candidates_dirs: list[Path] = []
    home = Path.home()
    m2 = home / ".m2" / "repository"
    if m2.is_dir():
        candidates_dirs.append(m2)
    gradle = home / ".gradle" / "caches" / "modules-2" / "files-2.1"
    if gradle.is_dir():
        candidates_dirs.append(gradle)

    best: list[Path] = []
    for base in candidates_dirs:
        try:
            for p in base.rglob("*.jar"):
                name = p.name.lower()
                if name.endswith("-sources.jar") or name.endswith("-javadoc.jar"):
                    continue
                stem = name[:-4]  # 去 .jar
                # 匹配 {service}-apimodel[-version].jar
                if "apimodel" not in stem:
                    continue
                prefix = stem.split("apimodel")[0].rstrip("-_")
                if _norm_service(prefix) == norm:
                    best.append(p)
        except OSError:
            continue
    if not best:
        return None
    best.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return best[0]


def locate_feign_impl(downstream_repo: str, interface_or_method: str) -> dict | None:
    """在下游源码仓库定位 Feign 接口的实现方法。

    策略:
      1. 接口名(如 CrowdFundingApi)→ 找实现类 implements 该接口的文件
      2. 在实现类中定位同名方法的方法体(括号配平截取)

    Returns:
        {file_path, start_line, end_line, content, impl_class} 或 None
    """
    repo = Path(downstream_repo)
    if not repo.is_dir() or not interface_or_method:
        return None

    # 拆出接口名(去掉方法部分)
    iface = interface_or_method.split(".")[0].split("(")[0].strip()
    method_name = ""
    if "." in interface_or_method:
        method_name = interface_or_method.split(".", 1)[1].split("(")[0].strip()

    # 1) 找接口定义文件(用于确认接口存在,可选)
    impl_file: Path | None = None
    impl_class = ""
    iface_pat = re.compile(r"\bimplements\b[^{]*\b" + re.escape(iface) + r"\b")
    for p in _iter_java_files(repo):
        content = _read_text(p)
        if iface_pat.search(content):
            impl_file = p
            cls_m = re.search(r"class\s+(\w+)", content)
            impl_class = cls_m.group(1) if cls_m else p.stem
            break

    # 2) 接口名去 Api/Client 后缀再找同名实现(常见约定 XxxApi -> XxxApiImpl)
    if impl_file is None:
        for suffix in ("Impl", "ServiceImpl", "Controller"):
            target = re.sub(r"(Api|Client|FeignClient)$", "", iface) + suffix
            for p in _iter_java_files(repo):
                if p.stem == target:
                    impl_file = p
                    impl_class = target
                    break
            if impl_file:
                break

    if impl_file is None:
        return None

    content = _read_text(impl_file)
    lines = content.split("\n")
    start_line = 1
    end_line = len(lines)

    # 3) 方法体定位(指定方法名时收窄)
    if method_name:
        m = re.search(
            r"^\s*(?:@[\w.()\"=,\s{}]+\s*)*"
            r"(?:public|protected)\s+[\w<>\[\],.?\s]+\s+"
            + re.escape(method_name) + r"\s*\(",
            content, re.M,
        )
        if m:
            start_line = content[:m.start()].count("\n") + 1
            # 括号配平截取方法体
            i = content.find("{", m.end())
            if i > 0:
                depth, j = 0, i
                while j < len(content):
                    if content[j] == "{":
                        depth += 1
                    elif content[j] == "}":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                end_line = content[:min(j + 1, len(content))].count("\n") + 1
            else:
                end_line = min(start_line + 40, len(lines))

    body = "\n".join(lines[start_line - 1:end_line])
    try:
        rel = impl_file.relative_to(repo).as_posix()
    except ValueError:
        rel = str(impl_file)
    return {
        "file_path": rel,
        "abs_path": str(impl_file),
        "start_line": start_line,
        "end_line": end_line,
        "content": body,
        "impl_class": impl_class,
    }


def contract_fields_from_jar(jar_path: str, fqn: str) -> str:
    """javap 提取契约接口方法签名(与 DTO 字段同级证据)。

    Args:
        jar_path: jar 文件路径
        fqn: 全限定类名,如 com.mall.promotion.api.CouponApi

    Returns:
        javap 输出文本;失败返回空串。
    """
    if not jar_path or not fqn:
        return ""
    javap = os.environ.get("JAVAP_CMD") or "javap"
    try:
        proc = subprocess.run(
            [javap, "-classpath", str(jar_path), "-p", fqn],
            capture_output=True, timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("javap failed for %s: %s", fqn, exc)
        return ""
    if proc.returncode != 0:
        return ""
    return (proc.stdout or b"").decode("utf-8", errors="replace")


def guess_mapper_xmls(downstream_repo: str, dao_or_service_name: str) -> list[str]:
    """按 DAO/Mapper/Service 名在下游仓库搜 *Mapper.xml。

    搜索范围: resources/mapper/** 及全仓 *.xml(带 <mapper namespace 匹配)。

    Returns:
        仓库相对路径列表(按相关度排序,≤5)。
    """
    repo = Path(downstream_repo)
    if not repo.is_dir() or not dao_or_service_name:
        return []

    # 去掉常见后缀取核心名,如 CouponMapper → Coupon
    core = re.sub(r"(Mapper|Dao|DAO|Service|ServiceImpl)$", "", dao_or_service_name.strip())
    if not core:
        return []

    hits: list[tuple[int, str]] = []
    count = 0
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fn in filenames:
            if not fn.endswith(".xml"):
                continue
            count += 1
            if count > 3000:
                break
            p = Path(dirpath) / fn
            score = 0
            if core.lower() in fn.lower():
                score += 2
            else:
                # 内容匹配 namespace
                text = _read_text(p)[:4000]
                if "mapper" in text and core.lower() in text.lower():
                    score += 1
            if score:
                try:
                    rel = p.relative_to(repo).as_posix()
                except ValueError:
                    rel = str(p)
                hits.append((score, rel))
    hits.sort(key=lambda t: (-t[0], t[1]))
    return [rel for _, rel in hits[:5]]
