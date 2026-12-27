"""SQLite storage for the response log and command queue."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.storage import db

RESPONSES_SCHEMA = """
CREATE TABLE IF NOT EXISTS responses (
    response_id   TEXT PRIMARY KEY,
    incident_id   TEXT NOT NULL,
    host          TEXT NOT NULL,
    action        TEXT NOT NULL,
    target        TEXT,
    params        TEXT NOT NULL,
    status        TEXT NOT NULL,
    reason        TEXT NOT NULL,
    approver      TEXT,
    result        TEXT,
    detail        TEXT,
    created_ts    TEXT NOT NULL,
    updated_ts    TEXT NOT NULL,
    approved_ts   TEXT,
    dispatched_ts TEXT,
    completed_ts  TEXT
)
"""

RESPONSE_COLUMNS = (
    "response_id",
    "incident_id",
    "host",
    "action",
    "target",
    "params",
    "status",
    "reason",
    "approver",
    "result",
    "detail",
    "created_ts",
    "updated_ts",
    "approved_ts",
    "dispatched_ts",
    "completed_ts",
)

RESPONSE_STATUSES = (
    "suppressed",
    "pending_approval",
    "queued",
    "dispatched",
    "dry_run",
    "completed",
    "failed",
)

RESULT_STATUSES = ("completed", "failed", "dry_run")
_RESPONSE_NAMESPACE = uuid.UUID("6f6d706c-6564-7265-6400-000000000002")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def response_id_for(incident_id: str, action: str, target: str) -> str:
    """Deterministic id so replay/policy re-evaluation never duplicates an action."""
    return str(uuid.uuid5(_RESPONSE_NAMESPACE, f"{incident_id}|{action}|{target}"))


def init_responses_table(conn: sqlite3.Connection) -> None:
    conn.execute(RESPONSES_SCHEMA)
    for column in ("host", "incident_id", "status", "action"):
        conn.execute(
            f"CREATE INDEX IF NOT EXISTS idx_responses_{column} ON responses({column})"
        )


def row_to_response(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    try:
        data["params"] = json.loads(data.get("params") or "{}")
    except (TypeError, ValueError):
        data["params"] = {}
    raw_result = data.get("result")
    if raw_result:
        try:
            data["result"] = json.loads(raw_result)
        except (TypeError, ValueError):
            data["result"] = raw_result
    else:
        data["result"] = None
    return data


def create_response(
    conn: sqlite3.Connection,
    *,
    incident_id: str,
    host: str,
    action: str,
    target: str,
    params: dict[str, Any],
    status: str,
    reason: str,
) -> tuple[dict[str, Any], bool]:
    """Insert a response if absent; return (response, created)."""
    if status not in RESPONSE_STATUSES:
        raise ValueError(f"unknown response status: {status!r}")
    init_responses_table(conn)
    response_id = response_id_for(incident_id, action, target)
    existing = conn.execute(
        f"SELECT {', '.join(RESPONSE_COLUMNS)} FROM responses WHERE response_id = ?",
        (response_id,),
    ).fetchone()
    if existing is not None:
        return row_to_response(existing), False
    ts = now_iso()
    values = (
        response_id,
        incident_id,
        host,
        action,
        target,
        json.dumps(params, sort_keys=True),
        status,
        reason,
        None,
        None,
        None,
        ts,
        ts,
        None,
        None,
        None,
    )
    placeholders = ", ".join("?" for _ in RESPONSE_COLUMNS)
    conn.execute(
        f"INSERT INTO responses ({', '.join(RESPONSE_COLUMNS)}) VALUES ({placeholders})",
        values,
    )
    row = conn.execute(
        f"SELECT {', '.join(RESPONSE_COLUMNS)} FROM responses WHERE response_id = ?",
        (response_id,),
    ).fetchone()
    return row_to_response(row), True


def _fetch_response(conn: sqlite3.Connection, response_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        f"SELECT {', '.join(RESPONSE_COLUMNS)} FROM responses WHERE response_id = ?",
        (response_id,),
    ).fetchone()
    return row_to_response(row) if row is not None else None


def get_response(response_id: str, *, db_path: str | Path | None = None) -> dict[str, Any] | None:
    with db.connect_db(db_path) as conn:
        init_responses_table(conn)
        return _fetch_response(conn, response_id)


def list_responses(
    *,
    host: str | None = None,
    incident_id: str | None = None,
    status: str | None = None,
    action: str | None = None,
    limit: int = 200,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    for column, value in (
        ("host", host),
        ("incident_id", incident_id),
        ("status", status),
        ("action", action),
    ):
        if value is not None:
            clauses.append(f"{column} = ?")
            params.append(value)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = (
        f"SELECT {', '.join(RESPONSE_COLUMNS)} FROM responses {where} "
        "ORDER BY created_ts DESC, response_id LIMIT ?"
    )
    params.append(limit)
    with db.connect_db(db_path) as conn:
        init_responses_table(conn)
        return [row_to_response(row) for row in conn.execute(sql, params)]


def pending_responses(
    *, host: str | None = None, db_path: str | Path | None = None
) -> list[dict[str, Any]]:
    return list_responses(host=host, status="pending_approval", db_path=db_path)


def approve_response(
    response_id: str,
    *,
    approver: str | None = None,
    db_path: str | Path | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Move pending_approval -> queued. Returns (response, error)."""
    with db.connect_db(db_path) as conn:
        init_responses_table(conn)
        response = _fetch_response(conn, response_id)
        if response is None:
            return None, "response not found"
        if response["status"] != "pending_approval":
            return response, f"response is {response['status']}, not pending_approval"
        ts = now_iso()
        conn.execute(
            "UPDATE responses SET status = 'queued', approver = ?, approved_ts = ?, "
            "updated_ts = ? WHERE response_id = ?",
            (approver, ts, ts, response_id),
        )
        return _fetch_response(conn, response_id), None


def take_commands(
    host: str, *, limit: int = 50, db_path: str | Path | None = None
) -> list[dict[str, Any]]:
    """Return queued responses for `host` and mark them dispatched atomically."""
    with db.connect_db(db_path) as conn:
        init_responses_table(conn)
        rows = conn.execute(
            f"SELECT {', '.join(RESPONSE_COLUMNS)} FROM responses "
            "WHERE host = ? AND status = 'queued' ORDER BY created_ts ASC, response_id LIMIT ?",
            (host, limit),
        ).fetchall()
        responses = [row_to_response(row) for row in rows]
        if responses:
            ts = now_iso()
            for response in responses:
                conn.execute(
                    "UPDATE responses SET status = 'dispatched', dispatched_ts = ?, "
                    "updated_ts = ? WHERE response_id = ?",
                    (ts, ts, response["response_id"]),
                )
                response["status"] = "dispatched"
                response["dispatched_ts"] = ts
        return responses


def record_result(
    response_id: str,
    *,
    status: str | None,
    result: dict[str, Any] | None,
    detail: str | None = None,
    db_path: str | Path | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Store an agent execution result. Status is inferred when omitted."""
    payload = result or {}
    resolved_status = status
    if resolved_status is None:
        if payload.get("dry_run"):
            resolved_status = "dry_run"
        elif payload.get("success") is True:
            resolved_status = "completed"
        else:
            resolved_status = "failed"
    if resolved_status not in RESULT_STATUSES:
        return None, f"status must be one of {', '.join(RESULT_STATUSES)}"
    with db.connect_db(db_path) as conn:
        init_responses_table(conn)
        response = _fetch_response(conn, response_id)
        if response is None:
            return None, "response not found"
        ts = now_iso()
        conn.execute(
            "UPDATE responses SET status = ?, result = ?, detail = ?, completed_ts = ?, "
            "updated_ts = ? WHERE response_id = ?",
            (
                resolved_status,
                json.dumps(payload, sort_keys=True),
                detail if detail is not None else payload.get("detail"),
                ts,
                ts,
                response_id,
            ),
        )
        return _fetch_response(conn, response_id), None
