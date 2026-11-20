"""JAR 反编译引擎 — 基于 CFR 反编译器。

提供三个核心能力:
  find_jar       — 在 Gradle cache / Maven local repo 中定位 JAR
  decompile_jar  — 反编译整个 JAR 到缓存目录(已缓存则跳过)
  decompile_class — 反编译指定类,返回 Java 源码字符串

命令:
  整包: java -jar cfr-0.152.jar {jar} --outputdir {out}
  单类: java -jar cfr-0.152.jar {jar} --jarfilter "{ClassName}"
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from core.config import get_config

logger = logging.getLogger("audit.jar_decompiler")

# 项目根目录(本文件位于 core/ 下)
_PROJECT_ROOT = Path(__file__).resolve().parent.parent

# JAR 搜索路径(Gradle cache + Maven local repo)
SEARCH_DIRS = [
    Path.home() / ".gradle" / "caches" / "modules-2" / "files-2.1",
    Path.home() / ".m2" / "repository",
]


@dataclass
class DecompileResult:
    """反编译结果。"""

    artifact: str
    jar_path: str
    output_dir: str
    file_count: int = 0
    files: list[str] = field(default_factory=list)
    cached: bool = False
    error: str = ""


def _cfr_jar_path() -> Path:
    """返回 CFR JAR 的绝对路径。"""
    cfg = get_config()
    p = Path(cfg.cfr_jar_path)
    if not p.is_absolute():
        p = _PROJECT_ROOT / p
    return p


def _decompile_cache_dir() -> Path:
    """返回反编译缓存根目录。"""
    return _PROJECT_ROOT / "data" / "decompiled"


def _java_executable() -> str:
    """返回 java 可执行文件路径。"""
    java_home = os.environ.get("JAVA_HOME", "")
    if java_home:
        candidate = Path(java_home) / "bin" / "java"
        if candidate.exists():
            return str(candidate)
        candidate_exe = candidate.with_suffix(".exe")
        if candidate_exe.exists():
            return str(candidate_exe)
    return shutil.which("java") or "java"


def _version_sort_key(path: Path, artifact: str) -> tuple:
    """从文件名提取版本号并转为语义化排序键。

    规则(对齐 semver):
      - 优先从 {artifact}-{version}.jar 文件名切出 version;
        否则用正则提取尾部版本号。
      - 前导纯数字段按整数比较(5.4.10 > 5.4.9)。
      - 首个含字母段起视为预发布标识(rc/beta/SNAPSHOT 等),
        正式版高于同号预发布: 5.4.4 > 5.4.4-rc1。
      - 无法解析版本号的排最低。

    返回 (数字段元组, 是否正式版, 预发布字符串),可直接降序排序。
    """
    stem = path.name[: -len(".jar")] if path.name.lower().endswith(".jar") else path.name
    prefix = f"{artifact}-"
    if stem.startswith(prefix):
        ver = stem[len(prefix):]
    else:
        m = re.search(r"(\d[\w.\-]*?)$", stem)
        ver = m.group(1) if m else ""
    if not ver:
        return ((), 0, "")
    nums: list[int] = []
    pre_parts: list[str] = []
    for seg in re.split(r"[._\-]", ver):
        if not seg:
            continue
        if seg.isdigit() and not pre_parts:
            nums.append(int(seg))
        else:
            pre_parts.append(seg.lower())
    return (tuple(nums), 0 if pre_parts else 1, "-".join(pre_parts))


# === 声明依赖版本解析(P6) ===

_SKIP_RESOLVE_DIRS = {"build", "node_modules", ".git", "vendor", "target", "decompiled", ".gradle"}

# Gradle: implementation/compile/api 'group:artifact:version'(兼容双引号/括号/platform)
_GRADLE_DEP_RE = re.compile(
    r"\b(?:implementation|api|compile|compileOnly|runtimeOnly|testImplementation|testCompile)\b"
    r"[\s(]+(?:platform\s*\(\s*)?['\"]([\w.\-]+):([\w.\-]+):([\w.${}\-]+)['\"]"
)
# Gradle 属性定义: name = 'value' / ext.name = 'value' / name 'value'(ext 块内常见两种)
_GRADLE_PROP_RE = re.compile(r"^\s*(?:ext\.)?([\w]+)\s*=\s*['\"]([^'\"]+)['\"]", re.M)


def _resolve_placeholder(value: str, props: dict) -> str:
    """解析 ${name} / $name 属性占位符;无法解析返回空串。"""
    m = re.fullmatch(r"\$\{?([\w.]+)\}?", value.strip())
    if m:
        return str(props.get(m.group(1)) or props.get(m.group(1).split(".")[-1]) or "")
    if "$" in value:
        return ""
    return value


def _iter_build_files(repo: Path, names: tuple[str, ...]):
    for name in names:
        for f in repo.rglob(name):
            if any(part in _SKIP_RESOLVE_DIRS for part in f.parts):
                continue
            if f.is_file():
                yield f


def resolve_declared_versions(repo_path: str | Path) -> dict:
    """解析项目声明的依赖版本(build.gradle / pom.xml)。

    返回 {artifact: version}。支持:
      - Gradle: implementation/api/compile 'g:a:v' 与 ${prop} 占位符
      - Maven: <dependency> 三件套与 <properties> 占位符
    同一 artifact 多处声明时首个生效(优先根目录文件)。解析失败静默跳过。
    """
    repo = Path(repo_path)
    declared: dict = {}
    if not repo.is_dir():
        return declared

    # 根目录文件优先:先按目录深度排序
    gradle_files = sorted(
        _iter_build_files(repo, ("build.gradle", "build.gradle.kts")),
        key=lambda p: len(p.parts),
    )
    for gf in gradle_files:
        try:
            text = gf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        props = {m.group(1): m.group(2) for m in _GRADLE_PROP_RE.finditer(text)}
        for m in _GRADLE_DEP_RE.finditer(text):
            _g, art, ver = m.group(1), m.group(2), m.group(3)
            ver = _resolve_placeholder(ver, props)
            if ver and art not in declared:
                declared[art] = ver

    pom_files = sorted(_iter_build_files(repo, ("pom.xml",)), key=lambda p: len(p.parts))
    for pf in pom_files:
        try:
            text = pf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        props: dict = {}
        pm = re.search(r"<properties>(.*?)</properties>", text, re.S)
        if pm:
            for kv in re.finditer(r"<([\w.\-]+)>([^<]*)</\1>", pm.group(1)):
                props[kv.group(1)] = kv.group(2).strip()
        for dep in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
            block = dep.group(1)
            aid = re.search(r"<artifactId>([^<]*)</artifactId>", block)
            ver = re.search(r"<version>([^<]*)</version>", block)
            if not aid or not ver:
                continue
            art = aid.group(1).strip()
            v = _resolve_placeholder(ver.group(1).strip(), props)
            if v and art and art not in declared:
                declared[art] = v
    return declared


def find_jar(
    artifact: str,
    group: str = "",
    version: str = "",
    declared_versions: dict | None = None,
) -> Path | None:
    """在 Gradle cache / Maven local repo 中定位 JAR。

    搜索策略:
      0. 未指定 version 时,先用声明版本(build.gradle/pom 解析)补全(P6)
      1. 精确匹配: {artifact}-{version}.jar(指定 version 时优先)
      2. 前缀匹配: {artifact}-*.jar(按语义化版本号取最高,而非 mtime)
      3. 模糊匹配: 文件名包含 artifact(不含 sources/javadoc)

    Args:
        artifact: 依赖名,如 aisp-iam-starter
        group: 可选 groupId,如 com.lixiang(用于缩小搜索范围)
        version: 可选版本号
        declared_versions: 可选,项目声明版本映射 {artifact: version};
            未传 version 时用于补全,避免选中缓存中与审计目标不一致的版本

    Returns:
        JAR 文件路径,未找到返回 None
    """
    artifact = artifact.strip()
    if not artifact:
        return None

    # 声明版本回填:未显式指定 version 且项目声明了该依赖版本 → 以声明版本为准
    from_declared = False
    if not version and declared_versions:
        dv = str(declared_versions.get(artifact) or "").strip()
        if dv:
            version = dv
            from_declared = True
            logger.info(
                "find_jar: artifact=%s version backfilled from declared dependency: %s",
                artifact, dv,
            )

    # 排除 sources/javadoc 后缀
    def _is_main_jar(p: Path) -> bool:
        name = p.name.lower()
        return not name.endswith("-sources.jar") and not name.endswith("-javadoc.jar")

    candidates: list[Path] = []
    exact_matches: list[Path] = []

    for search_dir in SEARCH_DIRS:
        if not search_dir.is_dir():
            continue

        # 如果指定了 group,先缩小到 group 子目录
        group_dirs = []
        if group:
            group_path = group.replace(".", os.sep)
            gd = search_dir / group_path
            if gd.is_dir():
                group_dirs.append(gd)
            # Gradle cache 结构: files-2.1/{group}/{artifact}/{version}/{hash}/{file}
            gd2 = search_dir / group.replace(".", "/")
            if gd2.is_dir() and gd2 not in group_dirs:
                group_dirs.append(gd2)
        else:
            group_dirs.append(search_dir)

        for gd in group_dirs:
            # 精确匹配
            if version:
                exact_name = f"{artifact}-{version}.jar"
                for p in gd.rglob(exact_name):
                    if _is_main_jar(p):
                        exact_matches.append(p)

            # 前缀匹配: {artifact}-*.jar
            for p in gd.rglob(f"{artifact}-*.jar"):
                if _is_main_jar(p) and p not in candidates:
                    candidates.append(p)

            # 模糊匹配: *{artifact}*.jar
            for p in gd.rglob(f"*{artifact}*.jar"):
                if _is_main_jar(p) and p not in candidates:
                    candidates.append(p)

    # 指定版本且精确命中 → 直接用声明版本(避免被缓存中更高/更低版本覆盖)
    if exact_matches:
        exact_matches.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        chosen = exact_matches[0]
        logger.info(
            "find_jar: artifact=%s requested_version=%s selected=%s (exact match%s)",
            artifact, version, chosen, ", from declared" if from_declared else "",
        )
        return chosen

    if not candidates:
        return None

    # 按语义化版本号降序选最高(mtime 仅作同版本平票时兜底)。
    # 修复:旧逻辑按 mtime 选择,会把最后下载的旧版本(如 5.4.0)
    # 误选为声明版本(如 5.4.4),导致反编译代码与审计目标不一致。
    candidates.sort(
        key=lambda p: (_version_sort_key(p, artifact), p.stat().st_mtime),
        reverse=True,
    )
    chosen = candidates[0]
    if version and f"{artifact}-{version}.jar" != chosen.name:
        # 声明/指定版本在缓存中不存在 → semver 兜底,标注差异提醒调用方
        logger.warning(
            "find_jar: artifact=%s declared_version=%s NOT in cache; "
            "fell back to highest semver %s (反编译源码可能与审计目标版本不一致)",
            artifact, version, chosen.name,
        )
    logger.info(
        "find_jar: artifact=%s requested_version=%s selected=%s "
        "(highest semver among %d candidates)",
        artifact, version or "<any>", chosen, len(candidates),
    )
    return chosen


async def decompile_jar(jar_path: Path, artifact_name: str) -> DecompileResult:
    """反编译整个 JAR → data/decompiled/{artifact}/,已缓存则跳过。

    Args:
        jar_path: JAR 文件路径
        artifact_name: 用于缓存目录命名,如 aisp-iam-starter-1.0.0

    Returns:
        DecompileResult 包含反编译文件列表
    """
    cfg = get_config()
    if not cfg.jar_decompile_enabled:
        return DecompileResult(
            artifact=artifact_name,
            jar_path=str(jar_path),
            output_dir="",
            error="JAR decompilation is disabled (jar_decompile_enabled=False)",
        )

    cfr = _cfr_jar_path()
    if not cfr.is_file():
        return DecompileResult(
            artifact=artifact_name,
            jar_path=str(jar_path),
            output_dir="",
            error=f"CFR JAR not found: {cfr}. Download from https://repo1.maven.org/maven2/org/benf/cfr/0.152/cfr-0.152.jar",
        )

    cache_dir = _decompile_cache_dir() / artifact_name
    if cache_dir.is_dir() and any(cache_dir.rglob("*.java")):
        java_files = sorted(str(p.relative_to(cache_dir)) for p in cache_dir.rglob("*.java"))
        logger.info("decompile_jar: cache hit for %s (%d files)", artifact_name, len(java_files))
        return DecompileResult(
            artifact=artifact_name,
            jar_path=str(jar_path),
            output_dir=str(cache_dir),
            file_count=len(java_files),
            files=java_files[:200],
            cached=True,
        )

    cache_dir.mkdir(parents=True, exist_ok=True)
    java_bin = _java_executable()
    cmd = [
        java_bin, "-jar", str(cfr),
        str(jar_path),
        "--outputdir", str(cache_dir),
        "--silent", "true",
    ]

    logger.info("decompile_jar: running CFR on %s → %s", jar_path.name, cache_dir)
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=cfg.jar_decompile_timeout
        )
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:
            pass
        return DecompileResult(
            artifact=artifact_name,
            jar_path=str(jar_path),
            output_dir=str(cache_dir),
            error=f"CFR timed out after {cfg.jar_decompile_timeout}s",
        )
    except FileNotFoundError:
        return DecompileResult(
            artifact=artifact_name,
            jar_path=str(jar_path),
            output_dir=str(cache_dir),
            error=f"java not found. Ensure Java 8+ is installed and on PATH. Tried: {java_bin}",
        )

    if proc.returncode != 0:
        err_msg = (stderr or b"").decode("utf-8", errors="replace")[:500]
        return DecompileResult(
            artifact=artifact_name,
            jar_path=str(jar_path),
            output_dir=str(cache_dir),
            error=f"CFR exited with code {proc.returncode}: {err_msg}",
        )

    java_files = sorted(str(p.relative_to(cache_dir)) for p in cache_dir.rglob("*.java"))
    logger.info("decompile_jar: done, %d java files for %s", len(java_files), artifact_name)
    return DecompileResult(
        artifact=artifact_name,
        jar_path=str(jar_path),
        output_dir=str(cache_dir),
        file_count=len(java_files),
        files=java_files[:200],
    )


def read_cached_class(artifact_name: str, class_filter: str) -> str | None:
    """从整包反编译缓存中读取指定类的源码,不启动任何子进程。

    查找范围: data/decompiled/{artifact_name}/ 下的全部 .java 文件。
    匹配优先级: 文件名精确等于 class_filter > 大小写不敏感精确 > 模糊包含。

    Args:
        artifact_name: 缓存目录名,与 decompile_jar 的 artifact 参数一致
        class_filter: 类名,如 SsoFilter

    Returns:
        命中返回源码字符串(多个命中时拼接,最多 5 个,每段带 '// File:' 头);
        缓存不存在或无命中返回 None。
    """
    target = (class_filter or "").strip()
    if not target or not artifact_name.strip():
        return None

    cache_dir = _decompile_cache_dir() / artifact_name.strip()
    if not cache_dir.is_dir():
        return None

    java_files = sorted(cache_dir.rglob("*.java"))
    if not java_files:
        return None

    hits = [p for p in java_files if p.stem == target]
    if not hits:
        lower = target.lower()
        hits = [p for p in java_files if p.stem.lower() == lower]
    if not hits:
        lower = target.lower()
        hits = [p for p in java_files if lower in p.stem.lower()]
    if not hits:
        return None

    cache_root = _decompile_cache_dir()
    parts: list[str] = []
    for p in hits[:5]:
        try:
            rel = p.relative_to(cache_root).as_posix()
        except ValueError:
            rel = p.name
        text = p.read_text(encoding="utf-8", errors="replace")
        parts.append(f"// File: {rel}\n\n{text}")
    if len(hits) > 5:
        parts.append(f"// ... {len(hits) - 5} more matching class(es) omitted")
    return "\n\n".join(parts)


async def decompile_class(jar_path: Path, class_filter: str) -> str:
    """反编译指定类,返回 Java 源码字符串。

    使用 CFR 的 --jarfilter 参数只反编译匹配的类,避免整包反编译。

    Args:
        jar_path: JAR 文件路径
        class_filter: 类名过滤,如 SsoFilter(支持模糊匹配)

    Returns:
        反编译后的 Java 源码字符串
    """
    cfg = get_config()
    if not cfg.jar_decompile_enabled:
        return "Error: JAR decompilation is disabled (jar_decompile_enabled=False)"

    cfr = _cfr_jar_path()
    if not cfr.is_file():
        return f"Error: CFR JAR not found: {cfr}"

    java_bin = _java_executable()
    cmd = [
        java_bin, "-jar", str(cfr),
        str(jar_path),
        "--jarfilter", class_filter,
        "--silent", "true",
    ]

    logger.info("decompile_class: CFR --jarfilter %s on %s", class_filter, jar_path.name)
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=cfg.jar_decompile_timeout
        )
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:
            pass
        return f"Error: CFR timed out after {cfg.jar_decompile_timeout}s"
    except FileNotFoundError:
        return f"Error: java not found. Tried: {java_bin}"

    output = (stdout or b"").decode("utf-8", errors="replace")
    if proc.returncode != 0 or not output.strip():
        err_msg = (stderr or b"").decode("utf-8", errors="replace")[:500]
        return f"Error: CFR failed (code {proc.returncode}): {err_msg}"

    return output
