"""Cancel all active/pending/retryable audit tasks in DB."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import text  # noqa: E402
from db.session import session_scope  # noqa: E402


async def main() -> None:
    async with session_scope() as s:
        rows = (
            await s.execute(
                text(
                    "SELECT id, status, retry_count, max_retries, current_phase "
                    "FROM tasks ORDER BY created_at DESC"
                )
            )
        ).all()
        print("=== ALL TASKS ===")
        for r in rows:
            print(dict(r._mapping))

        r1 = await s.execute(
            text(
                """
                UPDATE tasks SET status='cancelled', next_retry_at=NULL
                WHERE status IN (
                    'pending','preparing','recon_running','audit_running','report_running'
                )
                RETURNING id, status
                """
            )
        )
        cancelled_active = [dict(x._mapping) for x in r1.fetchall()]

        r2 = await s.execute(
            text(
                """
                UPDATE tasks SET status='cancelled', next_retry_at=NULL
                WHERE status='failed'
                  AND retry_count < COALESCE(max_retries, 2)
                RETURNING id, status, retry_count
                """
            )
        )
        cancelled_failed = [dict(x._mapping) for x in r2.fetchall()]

        r3 = await s.execute(
            text(
                """
                UPDATE tasks SET status='cancelled', next_retry_at=NULL
                WHERE status='stuck'
                RETURNING id, status
                """
            )
        )
        cancelled_stuck = [dict(x._mapping) for x in r3.fetchall()]

        print("=== CANCELLED ACTIVE ===", cancelled_active)
        print("=== CANCELLED FAILED (retry pending) ===", cancelled_failed)
        print("=== CANCELLED STUCK ===", cancelled_stuck)


if __name__ == "__main__":
    asyncio.run(main())
