"""Audit Skill 扫描/热加载/匹配注入。

对应文档 §6.4「漏洞审计 Skill 热加载」。以目录 + SKILL.md 形式存放专项审计知识,
运行时动态加载,无需重启服务即生效。

三层架构(文档 §6.4):
  层1 文件系统: data/skills/**/SKILL.md (frontmatter + body + knowledge/子文件)
  层2 SkillRegistry: scan_skills() 扫描+解析+缓存
  层3 注入: endpoint_auditor 启动时预注入(2个截断) + ReAct 中按需加载工具(完整版)

三层分工:vuln_catalog 选漏洞类型 → sink_points 机械命中危险代码 → Skill 教 AI 怎么审。
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("audit.skill_loader")

# 项目根目录(skill_loader.py 在 core/ 下,上溯一层)
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
SKILLS_DIR = _PROJECT_ROOT / "data" / "skills"
# 运行时开关(全局 + 逐个 skill),默认全关,点配置按钮才启用,热生效
RUNTIME_SETTINGS_PATH = _PROJECT_ROOT / "data" / "runtime_settings.json"
# 兜底:种子目录(首次部署未复制时)
_SEEDS_DIR = _PROJECT_ROOT / "data" / "seeds" / "skills"
_BUILTIN_DIR = "_builtin"

# frontmatter 正则
_RE_FRONTMATTER = re.compile(r"^---\s*\n(.*?)\n---\s*\n(.*)", re.DOTALL)

# name 正则(路径穿越防护)
_RE_NAME = re.compile(r"^[A-Za-z0-9][\w\-]{0,60}$")

# authority 约束文案
AUTHORITY_HINTS = {
    "expert": "⛔ 严格按 SKILL 的审计步骤和决策树执行。决策树明确写了「满足 X → 标 vulnerable」时,必须照办,不得降级为 needs_review。",
    "reference": "📖 可参考方向和思路,结合自主推理判断。",
}


@dataclass
class SkillEntry:
    """单个 Skill 的解析结果。"""

    name: str
    path: Path
    description: str = ""
    enabled: bool = True
    vuln_types: list[str] = field(default_factory=list)
    languages: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    priority: int = 5
    authority: str = ""  # expert / reference / ""
    category: str = ""
    tags: list[str] = field(default_factory=list)
    body: str = ""
    body_size: int = 0
    knowledge_files: list[str] = field(default_factory=list)
    raw_frontmatter: dict = field(default_factory=dict)
    is_builtin: bool = False


@dataclass
class SkillRegistry:
    """Skill 注册表:name → SkillEntry。"""

    skills: dict[str, SkillEntry] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.skills)

    @property
    def enabled_count(self) -> int:
        return sum(1 for s in self.skills.values() if s.enabled)


def _to_str_list(value) -> list[str]:
    """容错转换:YAML list / 单字符串 / 逗号分隔字符串 → list[str]。"""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if v]
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    return [str(value)]


def _parse_frontmatter(content: str) -> tuple[dict, str]:
    """解析 frontmatter,返回 (frontmatter_dict, body)。"""
    m = _RE_FRONTMATTER.match(content)
    if not m:
        return {}, content
    fm_text = m.group(1)
    body = m.group(2)
    # 尝试 yaml
    try:
        import yaml
        fm = yaml.safe_load(fm_text) or {}
        if not isinstance(fm, dict):
            fm = {}
        return fm, body
    except ImportError:
        # 降级:平层 key: value 解析
        fm = {}
        for line in fm_text.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                fm[k.strip()] = v.strip()
        return fm, body


def parse_skill_file(path: Path, skills_dir: Path) -> SkillEntry | None:
    """解析单个 SKILL.md。失败返回 None(不抛,单文件失败不阻塞整体)。"""
    try:
        content = path.read_text(encoding="utf-8")
    except Exception as exc:
        log.warning("读取 SKILL 失败 %s: %s", path, exc)
        return None

    fm, body = _parse_frontmatter(content)
    if not fm:
        log.warning("SKILL 无 frontmatter: %s", path)
        return None

    name = fm.get("name") or path.parent.name
    if not _RE_NAME.match(str(name)):
        log.warning("SKILL name 不合法: %s", name)
        return None

    # metadata 嵌套
    metadata = fm.get("metadata") or {}
    if not isinstance(metadata, dict):
        metadata = {}

    is_builtin = _is_builtin_path(path, skills_dir)

    entry = SkillEntry(
        name=str(name),
        path=path,
        description=str(fm.get("description", "")),
        enabled=bool(fm.get("enabled", True)),
        vuln_types=_to_str_list(fm.get("vuln_types")),
        languages=_to_str_list(fm.get("languages")),
        frameworks=_to_str_list(fm.get("frameworks")),
        priority=int(fm.get("priority", 5)),
        authority=str(metadata.get("authority", fm.get("authority", ""))),
        category=str(metadata.get("category", fm.get("category", ""))),
        tags=_to_str_list(metadata.get("tags", fm.get("tags"))),
        body=body,
        body_size=len(body),
        is_builtin=is_builtin,
    )

    # 扫描 knowledge/ 子文件
    knowledge_dir = path.parent / "knowledge"
    if knowledge_dir.is_dir():
        entry.knowledge_files = sorted(
            f.stem for f in knowledge_dir.glob("*.md")
        )

    return entry


def _is_builtin_path(path: Path, skills_dir: Path) -> bool:
    """判断 SKILL 是否在 _builtin/ 目录下。"""
    try:
        rel = path.relative_to(skills_dir)
        return _BUILTIN_DIR in rel.parts
    except ValueError:
        return False


def scan_skills(skills_dir: Path = SKILLS_DIR) -> SkillRegistry:
    """扫描 skills 目录,返回 SkillRegistry。

    - 目录不存在 → 返回空 registry(不抛)
    - 单文件失败 → 记 errors 继续
    - 同名后扫覆盖先扫(排序保证稳定)
    """
    registry = SkillRegistry()
    # 仅对默认 SKILLS_DIR 做兜底:空或不存在时回退到种子目录
    is_default_dir = skills_dir == SKILLS_DIR
    if not skills_dir.exists():
        if is_default_dir and _SEEDS_DIR.exists():
            skills_dir = _SEEDS_DIR
            log.info("data/skills 不存在,使用种子目录: %s", skills_dir)
        else:
            registry.errors.append(f"skills 目录不存在: {skills_dir}")
            log.warning("skills 目录不存在: %s", skills_dir)
            return registry
    if is_default_dir:
        skill_files_check = list(skills_dir.rglob("SKILL.md"))
        if not skill_files_check and _SEEDS_DIR.exists():
            skills_dir = _SEEDS_DIR
            log.info("data/skills 无 SKILL.md,使用种子目录: %s", skills_dir)

    # rglob 扫描,排序保证稳定
    skill_files = sorted(skills_dir.rglob("SKILL.md"))
    for path in skill_files:
        entry = parse_skill_file(path, skills_dir)
        if entry is None:
            registry.errors.append(f"解析失败: {path}")
            continue
        registry.skills[entry.name] = entry

    log.info("扫描 skills: %s 个(%s 个启用)", registry.count, registry.enabled_count)
    return registry


# ── 全局单例 + 热重载 ──

_registry: SkillRegistry | None = None


def get_registry() -> SkillRegistry:
    """懒加载单例。"""
    global _registry
    if _registry is None:
        _registry = scan_skills()
    return _registry


def reload_registry() -> SkillRegistry:
    """强制重扫,刷新单例。返回新对象(不是原地改)。"""
    global _registry
    _registry = scan_skills()
    return _registry


# ── 运行时开关(默认关闭,配置页启用,热生效)──


def load_runtime_settings() -> dict:
    """读取运行时开关。文件不存在/损坏时返回默认(全关)。"""
    try:
        if RUNTIME_SETTINGS_PATH.exists():
            data = json.loads(RUNTIME_SETTINGS_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                states = data.get("skill_states")
                return {
                    "skills_enabled": bool(data.get("skills_enabled", False)),
                    "skill_states": {str(k): bool(v) for k, v in states.items()}
                    if isinstance(states, dict) else {},
                }
    except (json.JSONDecodeError, OSError, TypeError, ValueError) as exc:
        log.warning("读取 runtime_settings 失败,按默认全关处理: %s", exc)
    return {"skills_enabled": False, "skill_states": {}}


def save_runtime_settings(settings: dict) -> None:
    try:
        RUNTIME_SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
        RUNTIME_SETTINGS_PATH.write_text(
            json.dumps(settings, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    except OSError as exc:
        log.warning("写入 runtime_settings 失败: %s", exc)


def is_skills_enabled() -> bool:
    """全局 skill 总开关。"""
    return load_runtime_settings()["skills_enabled"]


def set_skills_enabled(enabled: bool) -> dict:
    s = load_runtime_settings()
    s["skills_enabled"] = bool(enabled)
    save_runtime_settings(s)
    return s


def is_skill_enabled(name: str) -> bool:
    """单个 skill 是否生效:全局开 且 该 skill 单独开(默认关)。"""
    s = load_runtime_settings()
    if not s["skills_enabled"]:
        return False
    return bool(s["skill_states"].get(name, False))


def set_skill_enabled(name: str, enabled: bool) -> dict:
    s = load_runtime_settings()
    s["skill_states"][str(name)] = bool(enabled)
    save_runtime_settings(s)
    return s


def find_skill_path(skill_name: str) -> Path | None:
    """按 name 找 SKILL.md 路径。先查 registry,兜底 rglob。"""
    reg = get_registry()
    entry = reg.skills.get(skill_name)
    if entry:
        return entry.path
    # 兜底:rglob
    base = SKILLS_DIR / skill_name / "SKILL.md"
    if base.exists():
        return base
    return None


# ── 匹配(§6.4 frameworks 匹配)──


def match_skills(
    selected_types: list[str],
    language: str,
    tech_stack: list[str],
) -> list[SkillEntry]:
    """按 selected_types / language / tech_stack 匹配 Skill。

    条件1: vuln_types ∩ selected_types 非空
    条件2: languages 包含目标语言(或为空=全语言)
    条件3: frameworks 为空=不限框架;否则 frameworks ∩ tech_stack 非空
    返回按 priority 降序排列。
    """
    # 全局总开关关闭时直接不匹配任何 skill(默认关闭)
    if not is_skills_enabled():
        return []

    reg = get_registry()
    selected_set = set(selected_types)
    tech_set = set(tech_stack) if tech_stack else set()
    matched: list[SkillEntry] = []

    for s in reg.skills.values():
        # 逐个 skill 开关(默认关闭),未启用则跳过
        if not is_skill_enabled(s.name):
            continue
        # 条件1: vuln_types 交集
        if not set(s.vuln_types) & selected_set:
            continue
        # 条件2: 语言
        if s.languages and language.lower() not in [l.lower() for l in s.languages]:
            continue
        # 条件3: frameworks
        if s.frameworks and not set(s.frameworks) & tech_set:
            continue
        matched.append(s)

    matched.sort(key=lambda s: -s.priority)
    return matched


# ── 预注入(§6.4 两层注入机制)──

MAX_INITIAL_SKILLS = 2
HIGH_VALUE_SKILLS = {
    "sqli-jdbc", "sqli-mybatis", "sqli-jpa",
    "auth-bypass-spring", "auth-bypass-shiro",
    "idor-rest-api", "ssrf-java", "rce-java", "xxe-java",
}
MAX_BODY_LEN_HIGH = 8000
MAX_BODY_LEN_NORMAL = 5000

# body 拆分锚点(必测自检段不截断)
_CHECKLIST_ANCHORS = [
    "## ⛔ 「最低必测自检」",
    "## ⛔「最低必测自检」",
    "## ⛔ 最低必测自检",
    "## 最低必测自检",
]


def split_skill_content(content: str) -> tuple[str, str]:
    """把 SKILL body 拆成「主体」和「最低必测自检」两部分。

    主体按 max_len 截断;必测自检无截断完整保留(关键约束段)。
    """
    for anchor in _CHECKLIST_ANCHORS:
        idx = content.find(anchor)
        if idx != -1:
            return content[:idx].rstrip(), content[idx:].strip()
    return content, ""


def get_authority_hint(authority: str) -> str:
    """authority 约束文案。"""
    return AUTHORITY_HINTS.get(authority, "")


@dataclass
class InjectedSkill:
    """预注入的 Skill 内容(供 system prompt 拼接)。"""

    name: str
    content: str
    authority_hint: str


def inject_initial_skills(
    matched_skills: list[SkillEntry],
    config_max_initial: int = MAX_INITIAL_SKILLS,
) -> tuple[list[InjectedSkill], list[SkillEntry]]:
    """预注入:最多 N 个 Skill,主体截断 + 必测自检完整保留。

    返回 (已注入列表, 未注入列表)。
    未注入的在 prompt 中告知按需加载。
    """
    injected: list[InjectedSkill] = []
    injected_names: set[str] = set()

    for skill in matched_skills:  # 已按 priority 降序
        if len(injected) >= config_max_initial:
            break
        body, checklist = split_skill_content(skill.body)
        max_len = MAX_BODY_LEN_HIGH if skill.name in HIGH_VALUE_SKILLS else MAX_BODY_LEN_NORMAL
        if len(body) > max_len:
            body = body[:max_len] + f'\n\n... (已截断,调 `skill_load("{skill.name}")` 加载完整版)'

        full_content = body + ("\n\n" + checklist if checklist else "")
        authority_hint = get_authority_hint(skill.authority)

        injected.append(InjectedSkill(
            name=skill.name,
            content=full_content,
            authority_hint=authority_hint,
        ))
        injected_names.add(skill.name)

    pending = [s for s in matched_skills if s.name not in injected_names]
    return injected, pending


def format_pending_skills_hint(pending: list[SkillEntry]) -> str:
    """格式化未预注入 Skill 的提示(告知按需加载)。"""
    if not pending:
        return ""
    lines = ["以下方法论未预注入,审计中需要时调 `skill_load(\"name\")` 加载:"]
    for s in pending:
        lines.append(f'  - {s.name}: {s.description[:150]}')
    return "\n".join(lines)