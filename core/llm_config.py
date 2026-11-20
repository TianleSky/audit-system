"""LLM 配置管理 — 三层加载 + 占位符检测 + 原子写 + 文件锁迁移。

对应文档 §10.2。优先级:
  1. data/llm_configs.json (WebUI 运行时管理,最高)
  2. .env 冷启动种子 (LLM_N_PROVIDER / LLM_N_BASE_URL / LLM_N_API_KEY / LLM_N_MODEL)
  3. 代码默认值(兜底)

首次启动:.env 有配置 → 落盘成 llm_configs.json,之后 WebUI 接管。
多 worker 并发迁移用文件锁(Windows 用 msvcrt/portalocker,跨平台降级)。
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from threading import Lock

log = logging.getLogger("audit.llm_config")

# 占位符 API Key 模式:sk-your-xxx / xxx / your-key / 纯占位词
_PLACEHOLDER_PATTERNS = [
    re.compile(r"^sk-your", re.I),
    re.compile(r"^your[-_]", re.I),
    re.compile(r"^xxx+$", re.I),
    re.compile(r"^<", re.I),
    re.compile(r"placeholder", re.I),
    re.compile(r"your[_-]?key", re.I),
    re.compile(r"example", re.I),
]

DATA_DIR = Path("data")
CONFIG_PATH = DATA_DIR / "llm_configs.json"
LOCK_PATH = DATA_DIR / "llm_configs.json.lock"

# ── 跨平台文件锁 ──
try:
    import fcntl  # type: ignore[import-not-found]

    def _flock_acquire(f) -> None:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)

    def _flock_release(f) -> None:
        fcntl.flock(f.fileno(), fcntl.LOCK_UN)

except ImportError:  # Windows
    import msvcrt  # type: ignore[import-not-found]

    def _flock_acquire(f) -> None:
        msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)

    def _flock_release(f) -> None:
        try:
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass


@dataclass
class LLMConfig:
    """单个 LLM 模型配置。"""

    provider: str = "openai"  # openai | anthropic
    base_url: str = ""
    api_key: str = ""
    model: str = ""
    # 可选:展示名 / 是否启用 / 调用方绑定
    name: str = ""
    enabled: bool = True
    # DeepSeek 思考模式等适配开关
    thinking_mode: bool = False

    @property
    def is_placeholder(self) -> bool:
        """检测 API Key 是否是占位符,占位符配置跳过不使用。"""
        key = self.api_key.strip()
        if not key:
            return True
        return any(p.search(key) for p in _PLACEHOLDER_PATTERNS)

    @property
    def is_valid(self) -> bool:
        """配置是否可用:有 provider + model + 非占位符 key。"""
        return bool(self.provider and self.model and not self.is_placeholder)

    def masked_key(self) -> str:
        """API Key 掩码:前 4 + 后 4。"""
        k = self.api_key
        if len(k) <= 8:
            return "***"
        return f"{k[:4]}...{k[-4:]}"


@dataclass
class LLMConfigStore:
    """LLM 配置集合。models 按 key 索引;active_key 当前选用的模型。"""

    models: dict[str, LLMConfig] = field(default_factory=dict)
    active_key: str = ""
    version: int = 1

    def list_models(self) -> list[tuple[str, LLMConfig]]:
        return list(self.models.items())

    def list_valid(self) -> list[tuple[str, LLMConfig]]:
        return [(k, m) for k, m in self.models.items() if m.is_valid and m.enabled]

    def get_active(self) -> LLMConfig | None:
        if self.active_key and self.active_key in self.models:
            return self.models[self.active_key]
        valid = self.list_valid()
        return valid[0][1] if valid else None

    def get(self, key: str) -> LLMConfig | None:
        return self.models.get(key)


class LLMConfigManager:
    """加载/保存/迁移 LLM 配置。进程内缓存 + 文件锁保证多 worker 一致。"""

    def __init__(self, config_path: Path = CONFIG_PATH) -> None:
        self.config_path = config_path
        self._cache: LLMConfigStore | None = None
        self._lock = Lock()

    def load(self) -> LLMConfigStore:
        """加载配置:json 存在则读 json,否则从 .env 迁移。"""
        with self._lock:
            if self._cache is not None:
                return self._cache
            self._cache = self._load_uncached()
            return self._cache

    def _load_uncached(self) -> LLMConfigStore:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        # 文件锁保证多 worker 首次迁移不竞争
        with open(LOCK_PATH, "a+b") as lockf:
            _flock_acquire(lockf)
            try:
                if self.config_path.exists():
                    store = self._read_json(self.config_path)
                else:
                    store = self._load_from_env()
                    if store.models:
                        self._write_json_atomic(self.config_path, store)
                        log.info("已从 .env 迁移 LLM 配置到 %s (%s 个模型)",
                                 self.config_path, len(store.models))
                    else:
                        log.warning("未找到 LLM 配置(.env 和 %s 均为空)", self.config_path)
            finally:
                _flock_release(lockf)
        return store

    def reload(self) -> LLMConfigStore:
        """强制重载(WebUI 保存后调用)。"""
        with self._lock:
            self._cache = self._load_uncached()
            return self._cache

    def save(self, store: LLMConfigStore) -> None:
        """WebUI 保存:原子写 + 文件锁。"""
        with self._lock:
            with open(LOCK_PATH, "a+b") as lockf:
                _flock_acquire(lockf)
                try:
                    self._write_json_atomic(self.config_path, store)
                finally:
                    _flock_release(lockf)
            self._cache = store

    def _read_json(self, path: Path) -> LLMConfigStore:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            log.error("读取 %s 失败,降级到 .env: %s", path, exc)
            return self._load_from_env()
        models: dict[str, LLMConfig] = {}
        for key, m in (data.get("models") or {}).items():
            models[key] = LLMConfig(**m)
        return LLMConfigStore(
            models=models,
            active_key=data.get("active_key", ""),
            version=data.get("version", 1),
        )

    def _write_json_atomic(self, path: Path, store: LLMConfigStore) -> None:
        """原子写:先写 .tmp 再 replace,防写入崩溃损坏。"""
        data = {
            "version": store.version,
            "active_key": store.active_key,
            "models": {k: asdict(v) for k, v in store.models.items()},
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _load_from_env(self) -> LLMConfigStore:
        """从 .env 读取 LLM_N_* (N=1..10) 种子配置。"""
        # 先把 .env 文件加载到 os.environ(pydantic-settings 只加载 AGENT_ 前缀,
        # LLM_ 前缀的变量需要手动 load_dotenv)
        try:
            from dotenv import load_dotenv
            load_dotenv(".env")
        except ImportError:
            pass
        models: dict[str, LLMConfig] = {}
        for i in range(1, 11):
            provider = os.environ.get(f"LLM_{i}_PROVIDER", "").strip()
            if not provider:
                continue
            cfg = LLMConfig(
                provider=provider.lower(),
                base_url=os.environ.get(f"LLM_{i}_BASE_URL", "").strip(),
                api_key=os.environ.get(f"LLM_{i}_API_KEY", "").strip(),
                model=os.environ.get(f"LLM_{i}_MODEL", "").strip(),
                name=os.environ.get(f"LLM_{i}_NAME", "").strip() or f"model_{i}",
            )
            key = f"model_{i}"
            models[key] = cfg
            if cfg.is_placeholder:
                log.warning("LLM_%s API Key 是占位符,已跳过: %s", i, cfg.masked_key())
        # 默认激活第一个有效模型
        active = ""
        for key, m in models.items():
            if m.is_valid:
                active = key
                break
        return LLMConfigStore(models=models, active_key=active)


_manager: LLMConfigManager | None = None


def get_llm_config_manager() -> LLMConfigManager:
    global _manager
    if _manager is None:
        _manager = LLMConfigManager()
    return _manager