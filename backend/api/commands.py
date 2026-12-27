"""Agent command polling endpoint: hands queued response actions to the host agent."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query

from backend.api.ingest import require_api_key
from backend.policy import store as response_store

router = APIRouter(dependencies=[Depends(require_api_key)])


@router.get("/commands")
def poll_commands(
    host: str = Query(..., min_length=1),
    limit: int = Query(default=50, ge=1, le=500),
) -> dict[str, Any]:
    commands = response_store.take_commands(host, limit=limit)
    return {"host": host, "count": len(commands), "commands": commands}
