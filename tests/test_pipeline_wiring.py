"""CI guardrails against pipeline wiring drift (dead stages, stale docs)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check_pipeline_wiring.py"


def test_pipeline_wiring_script_passes_without_errors():
    """Run static wiring checks; fail on errors, allow warnings until backlog cleared."""
    proc = subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
