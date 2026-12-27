"""Process inventory table (`processes`), maintained on ingest and rebuildable.

One row per process instance (process_key), built from process_exec events. Descriptive
fields come from the latest event; first_seen/last_seen/exec_count aggregate all events.
Ordering rules are deterministic so `rebuild_processes` reproduces exactly what
incremental ingest produced.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from agent.schema import Event, event_process_key

PROCESS_COLUMNS = (
    "process_key",
    "host",
    "pid",
    "ppid",
    "start_time",
    "start_time_approx",
    "exe",
    "cmdline",
    "user",
    "exe_sha256",
    "preexisting",
    "source",
    "first_seen_ts",
    "last_seen_ts",
    "exec_count",
)

PROCESSES_SCHEMA = """
CREATE TABLE IF NOT EXISTS processes (
    process_key       TEXT PRIMARY KEY,
    host              TEXT NOT NULL,
    pid               INTEGER NOT NULL,
    ppid              INTEGER NOT NULL,
    start_time        REAL NOT NULL,
    start_time_approx INTEGER NOT NULL DEFAULT 0,
    exe               TEXT,
    cmdline           TEXT,
    user              TEXT,
    exe_sha256        TEXT,
    preexisting       INTEGER NOT NULL DEFAULT 0,
    source            TEXT,
    first_seen_ts     TEXT NOT NULL,
    last_seen_ts      TEXT NOT NULL,
    exec_count        INTEGER NOT NULL DEFAULT 1
)
"""

# Descriptive fields only overwrite when the incoming event is strictly newer, so an
# out-of-order delivery cannot replace newer command details with stale ones.
_LATEST_FIELDS = ("ppid", "start_time_approx", "exe", "cmdline", "user", "exe_sha256", "preexisting", "source")


def upsert_process_event(conn: sqlite3.Connection, event: Event) -> None:
    """Apply one process_exec event to the processes table."""
    if event.type != "process_exec" or event.process is None:
        return
    key = event_process_key(event)
    if key is None:
        return
    p = event.process
    new_values = {
        "process_key": key,
        "host": event.host,
        "pid": p.pid,
        "ppid": p.ppid,
        "start_time": p.start_time,
        "start_time_approx": int(p.start_time_approx),
        "exe": p.exe,
        "cmdline": p.cmdline,
        "user": p.user,
        "exe_sha256": p.exe_sha256,
        "preexisting": int(p.preexisting),
        "source": event.source,
        "first_seen_ts": event.ts,
        "last_seen_ts": event.ts,
        "exec_count": 1,
    }
    cols = ", ".join(PROCESS_COLUMNS)
    placeholders = ", ".join("?" for _ in PROCESS_COLUMNS)
    # `excluded` is the row proposed by INSERT; refer to it in the conflict update.
    updates = [
        "first_seen_ts = MIN(processes.first_seen_ts, excluded.first_seen_ts)",
        "last_seen_ts = MAX(processes.last_seen_ts, excluded.last_seen_ts)",
        "exec_count = processes.exec_count + 1",
    ]
    for field in _LATEST_FIELDS:
        updates.append(
            f"{field} = CASE WHEN excluded.last_seen_ts > processes.last_seen_ts "
            f"THEN excluded.{field} ELSE processes.{field} END"
        )
    conn.execute(
        f"INSERT INTO processes ({cols}) VALUES ({placeholders}) "
        f"ON CONFLICT(process_key) DO UPDATE SET {', '.join(updates)}",
        [new_values[col] for col in PROCESS_COLUMNS],
    )


def row_to_process(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    """Plain dict with booleans restored instead of SQLite 0/1."""
    data = dict(row)
    for flag in ("start_time_approx", "preexisting"):
        if flag in data:
            data[flag] = bool(data[flag])
    return data
