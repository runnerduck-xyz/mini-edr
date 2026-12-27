"""Read-only detection signals endpoint (API-key protected)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query

from backend.api.ingest import require_api_key, _normalize_ts
from backend.detection.store import query_signals

router = APIRouter(dependencies=[Depends(require_api_key)])


@router.get("/signals")
def list_signals(
    layer: str | None = None,
    rule_id: str | None = None,
    host: str | None = None,
    process_key: str | None = None,
    incident_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = Query(default=1000, ge=1, le=5000),
) -> dict[str, Any]:
    rows = query_signals(
        layer=layer,
        rule_id=rule_id,
        host=host,
        process_key=process_key,
        incident_id=incident_id,
        since=_normalize_ts("since", since),
        until=_normalize_ts("until", until),
        limit=limit,
    )
    return {"count": len(rows), "signals": rows}
