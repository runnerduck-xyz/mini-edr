"""SQLite storage for incidents and their state transitions."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Sequence

from backend.detection.base import Signal

INCIDENTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id  TEXT PRIMARY KEY,
    host         TEXT NOT NULL,
    tree_root    TEXT NOT NULL,
    first_ts     TEXT NOT NULL,
    last_ts      TEXT NOT NULL,
    process_keys TEXT NOT NULL,
    signals      TEXT NOT NULL,
    risk_score   REAL NOT NULL,
    techniques   TEXT NOT NULL,
    summary      TEXT NOT NULL,
    state        TEXT NOT NULL DEFAULT 'open',
    created_ts   TEXT,
    updated_ts   TEXT
)
"""

INCIDENT_COLUMNS = (
    "incident_id",
    "host",
    "tree_root",
    "first_ts",
    "last_ts",
    "process_keys",
    "signals",
    "risk_score",
    "techniques",
    "summary",
    "state",
    "created_ts",
    "updated_ts",
)


def init_incidents_table(conn: sqlite3.Connection) -> None:
    conn.execute(INCIDENTS_SCHEMA)
    for column in ("host", "state", "last_ts", "tree_root"):
        conn.execute(f"CREATE INDEX IF NOT EXISTS idx_incidents_{column} ON incidents({column})")


def row_to_incident(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    data["process_keys"] = json.loads(data.get("process_keys") or "[]")
    data["signals"] = json.loads(data.get("signals") or "[]")
    data["techniques"] = json.loads(data.get("techniques") or "[]")
    data["risk_score"] = float(data["risk_score"])
    return data


def write_incident(conn: sqlite3.Connection, incident: dict[str, Any]) -> None:
    init_incidents_table(conn)
    values = [
        json.dumps(incident["process_keys"]) if col == "process_keys" else
        json.dumps(incident["signals"]) if col == "signals" else
        json.dumps(incident["techniques"]) if col == "techniques" else
        incident[col]
        for col in INCIDENT_COLUMNS
    ]
    placeholders = ", ".join("?" for _ in INCIDENT_COLUMNS)
    updates = ", ".join(f"{c} = excluded.{c}" for c in INCIDENT_COLUMNS if c != "incident_id")
    conn.execute(
        f"INSERT INTO incidents ({', '.join(INCIDENT_COLUMNS)}) VALUES ({placeholders}) "
        f"ON CONFLICT(incident_id) DO UPDATE SET {updates}",
        values,
    )


def get_incident_row(conn: sqlite3.Connection, incident_id: str) -> dict[str, Any] | None:
    init_incidents_table(conn)
    row = conn.execute(
        f"SELECT {', '.join(INCIDENT_COLUMNS)} FROM incidents WHERE incident_id = ?",
        (incident_id,),
    ).fetchone()
    return row_to_incident(row) if row is not None else None


def signal_dicts(signals: Sequence[Signal | dict[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for signal in signals:
        if isinstance(signal, Signal):
            result.append(signal.model_dump(mode="json"))
        else:
            result.append(dict(signal))
    return result
