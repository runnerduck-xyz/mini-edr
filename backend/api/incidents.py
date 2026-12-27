"""Incident endpoints (read-only, API-key protected)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.api.ingest import require_api_key
from backend.correlation import engine

router = APIRouter(dependencies=[Depends(require_api_key)])


@router.get("/incidents")
def list_incidents(
    host: str | None = None,
    state: str | None = None,
    limit: int = Query(default=100, ge=1, le=1000),
) -> dict[str, Any]:
    rows = engine.list_incidents(host=host, state=state, limit=limit)
    return {"count": len(rows), "incidents": rows}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str) -> dict[str, Any]:
    incident = engine.get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    return incident
