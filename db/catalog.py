"""漏洞类型目录 + 引用完整性校验。

对应文档 §三「系统内置漏洞检测类型」+ §5「引用完整性校验 (D7)」。

vuln_catalog 是文件(data/vuln_catalog.json),不入库,作为“漏洞检测类型即独立扫描规则”
的来源。粗规划 LLM 产出的 selected_types 校验必须在 catalog 中(不存在则拦截/降级为全集)。
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("audit.catalog")

CATALOG_PATH = Path("data/vuln_catalog.json")


@dataclass
class CatalogEntry:
    id: str
    name: str = ""
    description: str = ""
    category: str = ""
    check_hints: list[str] = field(default_factory=list)
    maturity: str = "stable"
    mass_exploitable: bool = False

    @classmethod
    def from_dict(cls, d: dict) -> "CatalogEntry":
        return cls(
            id=d.get("id", ""),
            name=d.get("name", d.get("id", "")),
            description=d.get("description", ""),
            category=d.get("category", ""),
            check_hints=list(d.get("check_hints") or []),
            maturity=d.get("maturity", "stable"),
            mass_exploitable=bool(d.get("mass_exploitable", False)),
        )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "check_hints": self.check_hints,
            "maturity": self.maturity,
        }


@dataclass
class VulnCatalog:
    entries: dict[str, CatalogEntry] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.entries)

    def has(self, vuln_id: str) -> bool:
        return vuln_id in self.entries

    def get(self, vuln_id: str) -> CatalogEntry | None:
        return self.entries.get(vuln_id)

    def validate_ids(self, ids: list[str]) -> tuple[list[str], list[str]]:
        """校验 id 列表,返回 (valid, invalid)。"""
        valid, invalid = [], []
        for i in ids:
            (valid if i in self.entries else invalid).append(i)
        return valid, invalid


def load_catalog(path: Path = CATALOG_PATH) -> VulnCatalog:
    """从 JSON 加载漏洞类型目录。文件不存在返回空 catalog(不抛)。"""
    catalog = VulnCatalog()
    if not path.exists():
        catalog.errors.append(f"vuln_catalog 不存在: {path}")
        log.warning("vuln_catalog 不存在: %s", path)
        return catalog
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        catalog.errors.append(f"vuln_catalog 解析失败: {exc}")
        log.error("vuln_catalog 解析失败: %s", exc)
        return catalog
    items = data if isinstance(data, list) else data.get("vulnerabilities") or data.get("entries") or []
    for item in items:
        if not isinstance(item, dict) or not item.get("id"):
            catalog.errors.append(f"catalog 条目缺 id: {item}")
            continue
        entry = CatalogEntry.from_dict(item)
        catalog.entries[entry.id] = entry
    log.info("加载 vuln_catalog: %s 个漏洞类型", catalog.count)
    return catalog


_catalog: VulnCatalog | None = None


def get_catalog() -> VulnCatalog:
    global _catalog
    if _catalog is None:
        _catalog = load_catalog()
    return _catalog


def reload_catalog() -> VulnCatalog:
    """强制重载(POST /api/catalog/reload 触发)。"""
    global _catalog
    _catalog = load_catalog()
    return _catalog


def save_catalog(catalog: VulnCatalog | None = None, path: Path = CATALOG_PATH) -> None:
    catalog = get_catalog() if catalog is None else catalog
    items = [e.to_dict() for e in catalog.entries.values()]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"vulnerabilities": items}, ensure_ascii=False, indent=2), encoding="utf-8")
    log.info("Saved vuln_catalog: %d entries", len(items))


def add_catalog_entry(entry_data: dict) -> tuple[bool, str]:
    catalog = get_catalog()
    eid = (entry_data.get("id") or "").strip()
    if "severity_default" in entry_data:
        log.info("Ignoring deprecated severity_default on catalog entry %s", eid or "?")
    clean = {k: v for k, v in entry_data.items() if k != "severity_default"}
    if not eid:
        return False, "id is required"
    if eid in catalog.entries:
        return False, "Entry '" + eid + "' already exists"
    entry = CatalogEntry.from_dict(clean)
    catalog.entries[eid] = entry
    save_catalog(catalog)
    log.info("Added catalog entry: %s", eid)
    return True, eid


def delete_catalog_entry(entry_id: str) -> tuple[bool, str]:
    catalog = get_catalog()
    if entry_id not in catalog.entries:
        return False, "Entry '" + entry_id + "' not found"
    del catalog.entries[entry_id]
    save_catalog(catalog)
    log.info("Deleted catalog entry: %s", entry_id)
    return True, entry_id


def catalog_entry_to_task_dict(
    entry: CatalogEntry,
    *,
    source: str = "catalog",
) -> dict:
    """Serialize a catalog entry for task-scoped audit prompts."""
    return {
        "id": entry.id,
        "name": entry.name or entry.id,
        "description": entry.description,
        "check_hints": list(entry.check_hints or []),
        "source": source,
    }


def build_adhoc_catalog_entry(raw: str) -> dict:
    """Build a task-scoped catalog entry from user-provided text."""
    token = str(raw).strip()
    return {
        "id": token,
        "name": token,
        "description": f"用户指定检测目标: {token}",
        "check_hints": [token],
        "source": "user_input",
    }


def resolve_task_vuln_catalog(vuln_types: list[str] | str | None = None) -> list[dict]:
    """Build the task-scoped vulnerability catalog for audit.

    - No user input: full system catalog from ``data/vuln_catalog.json``.
    - User input: only requested types; known ids use catalog metadata, unknown
      ids become ad-hoc entries (not dropped).
    """
    from core.intent import normalize_vuln_types

    catalog = get_catalog()
    entries = list(catalog.entries.values())
    requested = normalize_vuln_types(vuln_types)
    if not requested:
        return [catalog_entry_to_task_dict(e) for e in entries]

    by_id = {e.id: e for e in entries}
    by_lower_id = {e.id.lower(): e for e in entries}
    selected: list[dict] = []
    adhoc: list[str] = []
    seen: set[str] = set()

    for raw in requested:
        entry = by_id.get(raw) or by_lower_id.get(str(raw).lower())
        if entry is not None:
            if entry.id in seen:
                continue
            selected.append(catalog_entry_to_task_dict(entry))
            seen.add(entry.id)
            continue

        token = str(raw).strip()
        if not token:
            continue
        dedup_key = token.lower()
        if dedup_key in seen:
            continue
        selected.append(build_adhoc_catalog_entry(token))
        adhoc.append(token)
        seen.add(dedup_key)

    if adhoc:
        log.info(
            "Task vuln_catalog includes %d user-defined type(s): %s",
            len(adhoc),
            adhoc,
        )
    return selected


def validate_audit_plan_types(selected_types: list[str]) -> tuple[list[str], list[str]]:
    """校验粗规划 selected_types 每个 id 必须在 catalog 中。

    对应 D7:不存在 → 拦截,要求 LLM 重新规划(或降级为 catalog 全集)。
    """
    catalog = get_catalog()
    valid, invalid = catalog.validate_ids(selected_types)
    if invalid:
        log.warning("audit_plan.selected_types 有 %s 个非法 id: %s", len(invalid), invalid)
    return valid, invalid