"""SQLite storage for detection signals."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from backend.detection.base import Signal
from backend.storage import db

SIGNALS_SCHEMA = """
CREATE TABLE IF NOT EXISTS signals (
    signal_id          TEXT PRIMARY KEY,
    layer              TEXT NOT NULL,
    rule_id            TEXT,
    host               TEXT NOT NULL,
    ts                 TEXT NOT NULL,
    process_key        TEXT NOT NULL,
    tree_root          TEXT,
    incident_id        TEXT,
    score              REAL NOT NULL,
    technique_id       TEXT,
    reason             TEXT NOT NULL,
    evidence_event_ids TEXT NOT NULL,
    created_ts         TEXT
)
"""

SIGNAL_COLUMNS = (
    "signal_id",
    "layer",
    "rule_id",
    "host",
    "ts",
    "process_key",
    "tree_root",
    "incident_id",
    "score",
    "technique_id",
    "reason",
    "evidence_event_ids",
    "created_ts",
)


def init_signals_table(conn: sqlite3.Connection) -> None:
    conn.execute(SIGNALS_SCHEMA)
    for column in ("ts", "host", "layer", "process_key", "incident_id", "tree_root"):
        conn.execute(f"CREATE INDEX IF NOT EXISTS idx_signals_{column} ON signals({column})")


def insert_signals(
    signals: Sequence[Signal],
    *,
    tree_roots: dict[str, str] | None = None,
    db_path: str | Path | None = None,
) -> list[Signal]:
    """Insert signals idempotently; return only the ones that were newly stored."""
    if not signals:
        return []
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    roots = tree_roots or {}
    inserted: list[Signal] = []
    placeholders = ", ".join("?" for _ in SIGNAL_COLUMNS)
    sql = (
        f"INSERT OR IGNORE INTO signals ({', '.join(SIGNAL_COLUMNS)}) VALUES ({placeholders})"
    )
    with db.connect_db(db_path) as conn:
        init_signals_table(conn)
        for signal in signals:
            values = (
                signal.signal_id,
                signal.layer,
                signal.rule_id,
                signal.host,
                signal.ts,
                signal.process_key,
                roots.get(signal.signal_id, roots.get(signal.process_key)),
                None,
                signal.score,
                signal.technique_id,
                signal.reason,
                json.dumps(signal.evidence_event_ids),
                now,
            )
            cursor = conn.execute(sql, values)
            if cursor.rowcount == 1:
                inserted.append(signal)
    return inserted


def _decode_id_list(raw: Any) -> list[str]:
    """Decode the JSON-text evidence list (tolerates rows already decoded)."""
    if raw is None:
        return []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "[]")
        except (TypeError, ValueError):
            return []
    if not isinstance(raw, list):
        return []
    return [str(item) for item in raw]


def row_to_signal(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    data["score"] = float(data["score"])
    data["evidence_event_ids"] = _decode_id_list(data.get("evidence_event_ids"))
    return data


def query_signals(
    *,
    layer: str | None = None,
    rule_id: str | None = None,
    host: str | None = None,
    process_key: str | None = None,
    incident_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = 1000,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    for column, value, op in (
        ("layer", layer, "="),
        ("rule_id", rule_id, "="),
        ("host", host, "="),
        ("process_key", process_key, "="),
        ("incident_id", incident_id, "="),
        ("ts", since, ">="),
        ("ts", until, "<="),
    ):
        if value is not None:
            clauses.append(f"{column} {op} ?")
            params.append(value)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = (
        f"SELECT {', '.join(SIGNAL_COLUMNS)} FROM signals {where} "
        "ORDER BY ts ASC, rowid ASC LIMIT ?"
    )
    params.append(limit)
    with db.connect_db(db_path) as conn:
        init_signals_table(conn)
        return [row_to_signal(row) for row in conn.execute(sql, params)]


def signal_from_row(row: dict[str, Any]) -> Signal:
    """Rebuild the contract Signal (internal storage columns are dropped)."""
    return Signal(
        signal_id=row["signal_id"],
        layer=row["layer"],
        rule_id=row.get("rule_id"),
        host=row["host"],
        ts=row["ts"],
        process_key=row["process_key"],
        score=float(row["score"]),
        technique_id=row.get("technique_id"),
        reason=row["reason"],
        # Stored as JSON text; decoding here stops evidence ids becoming characters
        # when a pending signal is rebuilt into an incident.
        evidence_event_ids=_decode_id_list(row.get("evidence_event_ids")),
    )
