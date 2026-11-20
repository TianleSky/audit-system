"""Repo-relative path normalization utilities.

Migrated from core/source_delivery.py (deleted in pipeline refactor).
"""

from __future__ import annotations

from pathlib import Path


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
