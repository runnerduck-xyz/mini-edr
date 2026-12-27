"""SQLite storage for normalized events (stdlib sqlite3, no ORM).

Two shapes of the same event are stored on purpose:
- flattened columns (host, ts, type, process_key, pid, exe, ...) for cheap SQL filters
  and stats;
- raw_json holding the complete Event, so later layers (detection, dashboard) can
  reconstruct it without the table schema knowing every field.

DB path resolution: explicit argument > EDR_DB_PATH env var (tests, notebook) >
config.yaml's db_path (default data/edr.db).
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from agent.config import load_config
from agent.schema import Event, event_process_key
from backend.enrichment.process_table import PROCESSES_SCHEMA, upsert_process_event

# Columns besides raw_json, in insert order. Kept as a tuple so flatten/insert/SELECT
# cannot drift apart.
EVENT_COLUMNS = (
    "event_id",
    "schema_version",
    "host",
    "ts",
    "type",
    "source",
    "process_key",
    "pid",
    "ppid",
    "exe",
    "cmdline",
    "user",
    "dst_ip",
    "dst_port",
)
INDEXED_COLUMNS = ("ts", "host", "type", "process_key")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id       TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    host           TEXT NOT NULL,
    ts             TEXT NOT NULL,
    type           TEXT NOT NULL,
    source         TEXT,
    process_key    TEXT,
    pid            INTEGER,
    ppid           INTEGER,
    exe            TEXT,
    cmdline        TEXT,
    user           TEXT,
    dst_ip         TEXT,
    dst_port       INTEGER,
    raw_json       TEXT NOT NULL
)
"""

# Column definitions used when an older database is missing a column (ALTER TABLE).
# SQLite has no "ADD COLUMN IF NOT EXISTS", so init_db compares PRAGMA table_info.
_COLUMN_DEFS = {
    "event_id": "TEXT PRIMARY KEY",
    "schema_version": "TEXT NOT NULL DEFAULT '1.0'",
    "host": "TEXT NOT NULL DEFAULT ''",
    "ts": "TEXT NOT NULL DEFAULT ''",
    "type": "TEXT NOT NULL DEFAULT ''",
    "source": "TEXT",
    "process_key": "TEXT",
    "pid": "INTEGER",
    "ppid": "INTEGER",
    "exe": "TEXT",
    "cmdline": "TEXT",
    "user": "TEXT",
    "dst_ip": "TEXT",
    "dst_port": "INTEGER",
    "raw_json": "TEXT NOT NULL DEFAULT '{}'",
}


def resolve_db_path(db_path: Path | str | None = None) -> Path:
    if db_path is not None:
        return Path(db_path)
    env_path = os.environ.get("EDR_DB_PATH")
    if env_path:
        return Path(env_path)
    return Path(load_config()["db_path"])


@contextmanager
def _connect(db_path: Path | str | None = None) -> Iterator[sqlite3.Connection]:
    """One short-lived connection per operation.

    WHY WAL: the backend writes batches while other requests read /events; WAL lets
    readers and the writer run concurrently instead of blocking each other.
    """
    path = resolve_db_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(path, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# Public alias for packages that need one transaction (enrichment, detection).
connect_db = _connect


def _migrate_columns(conn: sqlite3.Connection) -> None:
    """Add columns introduced after a database was created (schema 1.1: source).

    Existing rows keep their data; the new column is NULL for them. Done with ALTER
    TABLE ADD COLUMN so no table rebuild / data copy is needed.
    """
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(events)")}
    for column in (*EVENT_COLUMNS, "raw_json"):
        if column not in existing:
            conn.execute(f"ALTER TABLE events ADD COLUMN {column} {_COLUMN_DEFS[column]}")


def init_db(db_path: Path | str | None = None) -> None:
    """Create the table, indexes and WAL mode. Idempotent: safe to call at startup."""
    # Imported lazily: detection/correlation stores import db.connect_db, so a
    # top-level import would be circular.
    from backend.api.heartbeat import init_heartbeats_table
    from backend.correlation.store import init_incidents_table
    from backend.detection.store import init_signals_table
    from backend.policy.store import init_responses_table

    with _connect(db_path) as conn:
        conn.execute(_SCHEMA)
        _migrate_columns(conn)
        conn.execute(PROCESSES_SCHEMA)
        init_signals_table(conn)
        init_incidents_table(conn)
        init_responses_table(conn)
        init_heartbeats_table(conn)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_processes_host_pid ON processes(host, pid, start_time)"
        )
        for column in INDEXED_COLUMNS:
            conn.execute(f"CREATE INDEX IF NOT EXISTS idx_events_{column} ON events({column})")


def _flatten(event: Event) -> tuple[Any, ...]:
    """Event -> one row in EVENT_COLUMNS order, with the full event as raw_json."""
    pid = ppid = exe = cmdline = user = dst_ip = dst_port = None

    if event.process is not None:
        p = event.process
        pid, ppid, exe, cmdline, user = p.pid, p.ppid, p.exe, p.cmdline, p.user
    elif event.net is not None:
        n = event.net
        pid, dst_ip, dst_port = n.pid, n.dst_ip, n.dst_port
    elif event.file is not None:
        pid = event.file.pid

    return (
        event.event_id,
        event.schema_version,
        event.host,
        event.ts,
        event.type,
        event.source,
        event_process_key(event),
        pid,
        ppid,
        exe,
        cmdline,
        user,
        dst_ip,
        dst_port,
        event.model_dump_json(),
    )


def insert_new_events(
    events: Sequence[Event], db_path: Path | str | None = None
) -> tuple[list[Event], int]:
    """Like insert_events, but returns the newly inserted Event objects + duplicates.

    The ingest endpoint uses this to run detection only on events that were really
    stored (retries must not create duplicate signals or incidents).
    """
    if not events:
        return [], 0

    placeholders = ", ".join("?" for _ in EVENT_COLUMNS) + ", ?"
    columns = ", ".join(EVENT_COLUMNS) + ", raw_json"
    sql = f"INSERT OR IGNORE INTO events ({columns}) VALUES ({placeholders})"
    inserted_events: list[Event] = []

    with _connect(db_path) as conn:
        conn.execute(PROCESSES_SCHEMA)
        for event in events:
            cursor = conn.execute(sql, _flatten(event))
            if cursor.rowcount == 1:  # rowcount 0 means duplicate event_id: don't count twice
                inserted_events.append(event)
                upsert_process_event(conn, event)

    return inserted_events, len(events) - len(inserted_events)


def insert_events(
    events: Sequence[Event], db_path: Path | str | None = None
) -> tuple[int, int]:
    """Store events idempotently. Returns (inserted, duplicates).

    INSERT OR IGNORE makes retries safe: an event_id already in the table is skipped,
    never duplicated and never an error. That is what lets the sender retry freely.
    """
    inserted, duplicates = insert_new_events(events, db_path)
    return len(inserted), duplicates


def query_event_models(
    *,
    host: str | None = None,
    since: str | None = None,
    until: str | None = None,
    db_path: Path | str | None = None,
) -> list[Event]:
    """Reconstruct stored Events oldest first (for replay, export, ML training)."""
    clauses: list[str] = []
    params: list[Any] = []
    for column, value, operator in (("host", host, "="), ("ts", since, ">="), ("ts", until, "<=")):
        if value is not None:
            clauses.append(f"{column} {operator} ?")
            params.append(value)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT raw_json FROM events {where} ORDER BY ts ASC, rowid ASC"
    events: list[Event] = []
    with _connect(db_path) as conn:
        for row in conn.execute(sql, params):
            try:
                events.append(Event.model_validate_json(row["raw_json"]))
            except ValueError:
                continue
    return events


def query_events(
    host: str | None = None,
    type: str | None = None,
    since: str | None = None,
    until: str | None = None,
    process_key: str | None = None,
    limit: int = 100,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Return stored rows (flattened columns) oldest first, filtered and limited.

    `since`/`until` are compared as strings, which is valid only for the fixed-width
    schema format ("2026-12-14T15:04:05.123Z"); the API normalizes them before calling.
    """
    clauses: list[str] = []
    params: list[Any] = []

    for column, value, operator in (
        ("host", host, "="),
        ("type", type, "="),
        ("ts", since, ">="),
        ("ts", until, "<="),
        ("process_key", process_key, "="),
    ):
        if value is not None:
            clauses.append(f"{column} {operator} ?")
            params.append(value)

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = (
        f"SELECT {', '.join(EVENT_COLUMNS)} FROM events {where} "
        "ORDER BY ts ASC, rowid ASC LIMIT ?"
    )
    params.append(limit)

    with _connect(db_path) as conn:
        return [dict(row) for row in conn.execute(sql, params)]


def count_events(db_path: Path | str | None = None) -> int:
    with _connect(db_path) as conn:
        row = conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()
    return int(row["n"])


def stats(db_path: Path | str | None = None) -> dict[str, Any]:
    """Counts per type and host, plus the first and last event timestamps."""
    with _connect(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
        by_type = {
            row["type"]: row["n"]
            for row in conn.execute("SELECT type, COUNT(*) AS n FROM events GROUP BY type")
        }
        by_host = {
            row["host"]: row["n"]
            for row in conn.execute("SELECT host, COUNT(*) AS n FROM events GROUP BY host")
        }
        span = conn.execute("SELECT MIN(ts) AS first_ts, MAX(ts) AS last_ts FROM events").fetchone()

    return {
        "total": int(total),
        "by_type": by_type,
        "by_host": by_host,
        "first_ts": span["first_ts"],
        "last_ts": span["last_ts"],
    }
