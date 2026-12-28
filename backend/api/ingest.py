"""Data endpoints: ingest events, list stored events, show stats.

All three need the shared API key (X-API-Key header == EDR_API_KEY env var).
Ingest validates each event on its own, so one bad event in a batch never drops the
valid ones.
"""

from __future__ import annotations

import os
import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Query
from pydantic import ValidationError

from agent.schema import Event, EventType
from backend.detection.pipeline import run_detection
from backend.enrichment import processes as enrichment
from backend.storage import db

MAX_BATCH = 1000
MAX_STRING_FIELD_CHARS = 16384

router = APIRouter()


def require_api_key(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
    """Reject missing/wrong keys with 401. /health is mounted without this dependency."""
    expected = os.environ.get("EDR_API_KEY", "")
    if not expected:
        # create_app() already refuses to start without it; belt and braces if env changes.
        raise HTTPException(status_code=500, detail="EDR_API_KEY is not configured")
    if x_api_key is None or not secrets.compare_digest(x_api_key, expected):
        raise HTTPException(status_code=401, detail="missing or invalid X-API-Key")


def _format_validation_error(exc: ValidationError) -> str:
    """Short, readable reason: first few field errors of a rejected event."""
    parts: list[str] = []
    for error in exc.errors()[:3]:
        location = ".".join(str(part) for part in error["loc"]) or "event"
        parts.append(f"{location}: {error['msg']}")
    return "; ".join(parts)


def _oversized_string(value: Any, path: str = "event") -> str | None:
    """Find the first string field over MAX_STRING_FIELD_CHARS, with its path."""
    if isinstance(value, str):
        if len(value) > MAX_STRING_FIELD_CHARS:
            return f"{path}: string too long ({len(value)} > {MAX_STRING_FIELD_CHARS})"
        return None
    if isinstance(value, dict):
        for key, item in value.items():
            problem = _oversized_string(item, f"{path}.{key}")
            if problem is not None:
                return problem
        return None
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            problem = _oversized_string(item, f"{path}[{index}]")
            if problem is not None:
                return problem
    return None


def _normalize_ts(name: str, value: str | None) -> str | None:
    """Convert any ISO-8601 timestamp to the fixed-width schema format.

    WHY: SQLite compares ts as text. "15:00:00Z" and "15:00:00.123Z" do not sort the way
    you expect, so both bounds and stored values must use the same shape.
    """
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"{name} must be ISO-8601: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return (
        parsed.astimezone(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


@router.post("/ingest", dependencies=[Depends(require_api_key)])
def ingest(payload: list[dict[str, Any]], background_tasks: BackgroundTasks) -> dict[str, Any]:
    """Store a batch of events. Returns accepted (inserted), duplicates, rejected."""
    if len(payload) > MAX_BATCH:
        raise HTTPException(
            status_code=413, detail=f"batch too large: {len(payload)} > {MAX_BATCH} events"
        )

    events: list[Event] = []
    rejected: list[dict[str, Any]] = []
    for index, item in enumerate(payload):
        oversized = _oversized_string(item)
        if oversized is not None:
            rejected.append({"index": index, "error": oversized})
            continue
        try:
            events.append(Event.model_validate(item))
        except ValidationError as exc:
            rejected.append({"index": index, "error": _format_validation_error(exc)})

    new_events, duplicates = db.insert_new_events(events)
    if new_events:
        # Detection runs after the response: one slow layer must not delay ingest.
        background_tasks.add_task(run_detection, new_events)
    return {"accepted": len(new_events), "duplicates": duplicates, "rejected": rejected}


@router.get("/events", dependencies=[Depends(require_api_key)])
def list_events(
    host: str | None = None,
    event_type: EventType | None = Query(default=None, alias="type"),
    since: str | None = None,
    until: str | None = None,
    process_key: str | None = None,
    enriched: bool = False,
    limit: int = Query(default=100, ge=1, le=MAX_BATCH),
) -> dict[str, Any]:
    """Newest rows come last; use `since`/`limit` to page through long collections."""
    rows = db.query_events(
        host=host,
        type=event_type,
        since=_normalize_ts("since", since),
        until=_normalize_ts("until", until),
        process_key=process_key,
        limit=limit,
    )
    if enriched:
        enriched_rows = []
        with db.connect_db() as conn:
            host_cache: dict[str, list[dict[str, Any]]] = {}
            for row in rows:
                raw = conn.execute(
                    "SELECT raw_json FROM events WHERE event_id = ?", (row["event_id"],)
                ).fetchone()
                event = Event.model_validate_json(raw["raw_json"])
                if row["host"] not in host_cache:
                    host_cache[row["host"]] = enrichment.list_host_processes(conn, row["host"])
                result = dict(row)
                result["enriched"] = enrichment.enrich_row(host_cache[row["host"]], event).to_dict()
                enriched_rows.append(result)
        return {"count": len(enriched_rows), "events": enriched_rows}
    return {"count": len(rows), "events": rows}


@router.get("/stats", dependencies=[Depends(require_api_key)])
def get_stats() -> dict[str, Any]:
    return db.stats()
