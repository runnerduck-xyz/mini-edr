"""Agent heartbeat endpoint: stores last_seen and health stats per host."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from backend.api.ingest import require_api_key
from backend.storage import db

router = APIRouter(dependencies=[Depends(require_api_key)])

HEARTBEATS_SCHEMA = """
CREATE TABLE IF NOT EXISTS heartbeats (
    host          TEXT PRIMARY KEY,
    last_seen     TEXT NOT NULL,
    agent_ts      TEXT,
    event_rate    REAL NOT NULL DEFAULT 0,
    spool_size    INTEGER NOT NULL DEFAULT 0,
    sensor_stats  TEXT NOT NULL DEFAULT '{}'
)
"""

# Append-only history so baseline quality reports can find heartbeat gaps, while
# the `heartbeats` table stays the latest snapshot used by the API/dashboard.
HEARTBEAT_HISTORY_SCHEMA = """
CREATE TABLE IF NOT EXISTS heartbeat_history (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    ts   TEXT NOT NULL
)
"""


class HeartbeatPayload(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    event_rate: float = Field(default=0.0, ge=0.0)
    spool_size: int = Field(default=0, ge=0)
    sensor_stats: dict[str, Any] = Field(default_factory=dict)
    agent_ts: str | None = None


def init_heartbeats_table(conn: sqlite3.Connection) -> None:
    conn.execute(HEARTBEATS_SCHEMA)
    conn.execute(HEARTBEAT_HISTORY_SCHEMA)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_heartbeat_history_host_ts "
        "ON heartbeat_history(host, ts)"
    )


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _row_to_heartbeat(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    try:
        data["sensor_stats"] = json.loads(data.get("sensor_stats") or "{}")
    except (TypeError, ValueError):
        data["sensor_stats"] = {}
    return data


def heartbeat_now() -> str:
    return _now_iso()


@router.post("/heartbeat")
def post_heartbeat(payload: HeartbeatPayload) -> dict[str, Any]:
    now = _now_iso()
    with db.connect_db() as conn:
        init_heartbeats_table(conn)
        conn.execute(
            "INSERT INTO heartbeats (host, last_seen, agent_ts, event_rate, spool_size, sensor_stats) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(host) DO UPDATE SET last_seen = excluded.last_seen, "
            "agent_ts = excluded.agent_ts, event_rate = excluded.event_rate, "
            "spool_size = excluded.spool_size, sensor_stats = excluded.sensor_stats",
            (
                payload.host,
                now,
                payload.agent_ts,
                float(payload.event_rate),
                int(payload.spool_size),
                json.dumps(payload.sensor_stats, sort_keys=True),
            ),
        )
        conn.execute(
            "INSERT INTO heartbeat_history (host, ts) VALUES (?, ?)",
            (payload.host, now),
        )
    return {
        "ok": True,
        "host": payload.host,
        "last_seen": now,
        "event_rate": payload.event_rate,
        "spool_size": payload.spool_size,
    }


def list_heartbeats(
    *, host: str | None = None, db_path: str | None = None
) -> list[dict[str, Any]]:
    with db.connect_db(db_path) as conn:
        init_heartbeats_table(conn)
        if host is not None:
            rows = conn.execute(
                "SELECT * FROM heartbeats WHERE host = ?", (host,)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM heartbeats ORDER BY last_seen DESC, host ASC"
            ).fetchall()
        return [_row_to_heartbeat(row) for row in rows]


@router.get("/heartbeats")
def get_heartbeats(host: str | None = None) -> dict[str, Any]:
    rows = list_heartbeats(host=host)
    return {"count": len(rows), "heartbeats": rows}


def list_heartbeat_history(
    *,
    host: str | None = None,
    since: str | None = None,
    until: str | None = None,
    db_path: str | Path | None = None,
) -> list[str]:
    """Recorded heartbeat timestamps (oldest first) for quality/gap reports."""
    clauses: list[str] = []
    params: list[Any] = []
    for column, value, operator in (
        ("host", host, "="),
        ("ts", since, ">="),
        ("ts", until, "<="),
    ):
        if value is not None:
            clauses.append(f"{column} {operator} ?")
            params.append(value)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT ts FROM heartbeat_history {where} ORDER BY ts ASC, id ASC"
    with db.connect_db(db_path) as conn:
        init_heartbeats_table(conn)
        return [str(row["ts"]) for row in conn.execute(sql, params)]
