"""GitNexus client — wraps `gitnexus cypher` CLI (not GraphQL)."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

# Entry point of the gitnexus CLI, relative to an npm shim's directory.
_GITNEXUS_ENTRY = "node_modules/gitnexus/dist/cli/index.js"


def _is_apple_silicon() -> bool:
    if platform.system() != "Darwin":
        return False
    try:
        proc = subprocess.run(
            ["sysctl", "-n", "hw.optional.arm64"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout.strip() == "1":
            return True
    except Exception:
        pass
    return platform.machine().lower() in ("arm64", "aarch64")


def _resolve_gitnexus_bin() -> str:
    """
    Resolve the real gitnexus executable path.

    On Windows ``shutil.which`` returns the full path to the ``gitnexus.CMD``
    shim. We MUST keep that full path — passing the bare name ``gitnexus`` to
    subprocess fails because CreateProcess does not search PATHEXT.
    """
    override = os.environ.get("GITNEXUS_CMD", "").strip()
    if override:
        return override

    resolved = shutil.which("gitnexus")
    if resolved:
        return resolved

    return "gitnexus"


GITNEXUS_BIN = _resolve_gitnexus_bin()


def _entry_from_shim(shim_path: str) -> str | None:
    """Locate ``node_modules/gitnexus/dist/cli/index.js`` next to an npm shim."""
    base = Path(shim_path).resolve().parent
    candidate = base / _GITNEXUS_ENTRY
    return str(candidate) if candidate.exists() else None


def _base_cmd() -> list[str]:
    """
    Build the base gitnexus command as a list.

    On Windows the installed ``gitnexus`` is a ``.CMD`` shim. When Python
    invokes that shim, cmd.exe's ``%*`` expansion mangles embedded newlines in
    arguments — which breaks multi-line Cypher queries. To avoid that we bypass
    the shim and call ``node <entry>`` directly, which preserves argv verbatim.
    On Apple Silicon we prefix ``arch -arm64`` to avoid Rosetta/native-module
    mismatches.
    """
    bin_path = GITNEXUS_BIN
    is_shim = platform.system() == "Windows" and bin_path.lower().endswith((".cmd", ".bat"))

    if is_shim:
        entry = _entry_from_shim(bin_path)
        if entry:
            node_bin = shutil.which("node") or "node"
            return [node_bin, entry]

    if platform.system() == "Darwin" and _is_apple_silicon():
        return ["arch", "-arm64", bin_path]
    return [bin_path]


def _fallback_cmd() -> list[str]:
    """Fallback base command used only on architecture mismatch (macOS)."""
    if platform.system() == "Darwin":
        return ["arch", "-arm64", GITNEXUS_BIN]
    return _base_cmd()


# Backwards-compatible string (some callers may reference GITNEXUS_CMD).
GITNEXUS_CMD = " ".join(_base_cmd())


def _parse_markdown_table(markdown: str) -> list[dict[str, str]]:
    """Parse a simple GitNexus markdown table into row dicts."""
    lines = [line.strip() for line in markdown.strip().splitlines() if line.strip()]
    if len(lines) < 2:
        return []

    headers = [cell.strip() for cell in lines[0].strip("|").split("|")]
    rows: list[dict[str, str]] = []

    for line in lines[2:]:
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != len(headers):
            continue
        rows.append(dict(zip(headers, cells)))

    return rows


def _repo_label(repo_path: str | Path | None) -> str | None:
    if not repo_path:
        return None
    return Path(repo_path).name


def _with_repo_flag(args: list[str], repo_path: str | Path | None) -> list[str]:
    """Insert --repo <name> after subcommand when repo_path is given."""
    label = _repo_label(repo_path)
    if not label or not args:
        return args
    return [args[0], "--repo", label, *args[1:]]


def _exec(command: list[str], cwd: str | None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")


def run_cypher(query: str, repo_path: str | Path | None = None) -> list[dict[str, Any]]:
    """
    Execute a Cypher query via GitNexus CLI.

    Returns a list of row dicts. Raises RuntimeError on CLI / graph errors.
    """
    sub_args = _with_repo_flag(["cypher", query.strip()], repo_path)
    cwd = str(repo_path) if repo_path else None

    proc = _exec(_base_cmd() + sub_args, cwd)
    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()

    if proc.returncode != 0 and "incompatible architecture" in (stderr + stdout):
        proc = _exec(_fallback_cmd() + sub_args, cwd)
        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()

    if proc.returncode != 0:
        raise RuntimeError(stderr or stdout or f"gitnexus cypher failed (exit {proc.returncode})")

    json_lines = [line for line in stdout.splitlines() if not line.startswith('{"level":')]
    payload_text = "\n".join(json_lines).strip()

    try:
        payload = json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid gitnexus cypher JSON: {payload_text[:500]}") from exc

    if isinstance(payload, list):
        return payload

    if payload.get("error"):
        raise RuntimeError(payload["error"])

    markdown = payload.get("markdown", "")
    rows = _parse_markdown_table(markdown)

    for row in rows:
        for key, value in list(row.items()):
            if isinstance(value, str) and re.fullmatch(r"-?\d+", value):
                row[key] = int(value)

    return rows


def run_gitnexus(args: list[str], repo_path: str | Path | None = None) -> Any:
    """Run an arbitrary gitnexus CLI subcommand and parse JSON stdout."""
    sub_args = _with_repo_flag(args, repo_path)
    cwd = str(repo_path) if repo_path else None

    proc = _exec(_base_cmd() + sub_args, cwd)
    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()

    if proc.returncode != 0 and "incompatible architecture" in (stderr + stdout):
        proc = _exec(_fallback_cmd() + sub_args, cwd)
        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()

    if proc.returncode != 0:
        raise RuntimeError(stderr or stdout or f"gitnexus failed (exit {proc.returncode})")

    json_lines = [line for line in stdout.splitlines() if not line.startswith('{"level":')]
    payload_text = "\n".join(json_lines).strip()
    if not payload_text:
        return {}

    try:
        return json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid gitnexus JSON: {payload_text[:500]}") from exc

