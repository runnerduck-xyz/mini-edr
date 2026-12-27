"""Rebuild the processes table from stored events (idempotent).

Usage: python -m backend.enrichment.rebuild [--db PATH]
"""

from __future__ import annotations

import argparse
from pathlib import Path

from agent.schema import Event
from backend.enrichment.process_table import PROCESSES_SCHEMA, upsert_process_event
from backend.storage import db


def rebuild_processes(db_path: str | Path | None = None) -> int:
    """Drop/refill processes from events; returns number of process_exec events applied."""
    with db.connect_db(db_path) as conn:
        conn.execute(PROCESSES_SCHEMA)
        conn.execute("DELETE FROM processes")
        rows = conn.execute("SELECT event_id, raw_json FROM events ORDER BY ts ASC, rowid ASC")
        count = 0
        for row in rows:
            try:
                event = Event.model_validate_json(row["raw_json"])
            except Exception:
                continue
            if event.type == "process_exec":
                upsert_process_event(conn, event)
                count += 1
    return count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Rebuild the processes table from events")
    parser.add_argument("--db", type=Path, default=None, help="SQLite path (default: config/env)")
    args = parser.parse_args(argv)
    count = rebuild_processes(args.db)
    print(f"rebuilt processes from {count} process_exec events")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
